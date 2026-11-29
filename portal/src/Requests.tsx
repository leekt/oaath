/**
 * App access asked for by a member that does not own the account.
 *
 * - In the sign-in popup the member reviews the dapp's request and sends it to
 *   the owner (`AskOwner`); once the relay records the pending request, the
 *   popup shows the live request link/QR and a named Return button
 *   (`RequestSent`) that navigates to the accepted callback without repeating
 *   the decision.
 * - The owner approves or rejects from the members view (`PendingRequests`)
 *   or from the link the member shares (`/requests/{id}`, `RequestPage`).
 *   Approving is the same one root signature as a direct grant.
 *
 * @author taek <leekt216@gmail.com>
 */
import { useCallback, useEffect, useRef, useState } from "react";
import {
  type GrantDetail,
  type PendingRequest,
  type PortalAccount,
  PortalApiError,
  type PortalTransaction,
  portalApi,
} from "./api.js";
import { GrantTerms, grantFailure, when } from "./GrantReview.js";
import { enableNonce, reviewedRequest, signGrantApproval } from "./root-signing.js";
import { Button as SchematicAction } from "./schematic/components";
import {
  CancelButton,
  ChangeAccountButton,
  Frame,
  message,
  Notice,
  QrCode,
  SignerStep,
} from "./shared.js";
import { type RememberedSigner, shortAddress, signerDetail } from "./signers.js";

const PENDING_REQUEST_HINT_PREFIX = "oaath.pending-request-hint/v1:";

function requestUrl(
  requestId: string,
  origin = typeof location === "object" ? location.origin : "",
): string {
  return `${origin}/requests/${requestId}`;
}

export function markPendingRequestSent(transactionId: string): void {
  try {
    sessionStorage.setItem(`${PENDING_REQUEST_HINT_PREFIX}${transactionId}`, "1");
  } catch {
    // Restricted storage: 409 recovery on resend still recovers from the relay.
  }
}

export function hasPendingRequestHint(transactionId: string): boolean {
  try {
    return sessionStorage.getItem(`${PENDING_REQUEST_HINT_PREFIX}${transactionId}`) === "1";
  } catch {
    return false;
  }
}

export function clearPendingRequestHint(transactionId: string): void {
  try {
    sessionStorage.removeItem(`${PENDING_REQUEST_HINT_PREFIX}${transactionId}`);
  } catch {
    // Ignore restricted storage cleanup errors.
  }
}

export function isAcceptedRequestRedirect(redirect: string, expectedOrigin: string): boolean {
  try {
    const url = new URL(redirect);
    return (
      url.origin === expectedOrigin &&
      Boolean(url.searchParams.get("code")) &&
      !url.searchParams.has("error")
    );
  } catch {
    return false;
  }
}

export interface AcceptedApprovalRequest {
  readonly redirect: string;
  readonly status: PendingRequest["status"];
}

/**
 * Verifies with the authoritative relay that a pending request exists and has
 * an accepted code redirect for the registered origin. Fails closed to null.
 */
export async function recoverApprovalRequest({
  transactionId,
  redirectOrigin,
  api = portalApi,
}: {
  transactionId: string;
  redirectOrigin: string;
  api?: Pick<typeof portalApi, "pendingRequest" | "redirect">;
}): Promise<AcceptedApprovalRequest | null> {
  try {
    const [pending, recovered] = await Promise.all([
      api.pendingRequest(transactionId),
      api.redirect(transactionId),
    ]);
    if (
      pending.request_id !== transactionId ||
      pending.redirect_origin !== redirectOrigin ||
      !isAcceptedRequestRedirect(recovered.redirect, redirectOrigin)
    )
      return null;
    return { redirect: recovered.redirect, status: pending.status };
  } catch {
    return null;
  }
}

/**
 * Records `request_approval` and returns the accepted redirect only after the
 * relay confirms it. Recovers on lost reply or `relay_already_decided` only if
 * the relay confirms both the pending request and an accepted code redirect.
 */
export async function submitApprovalRequest({
  transactionId,
  redirectOrigin,
  signerId,
  accountId,
  api = portalApi,
}: {
  transactionId: string;
  redirectOrigin: string;
  signerId: string;
  accountId: string;
  api?: Pick<typeof portalApi, "decide" | "redirect" | "pendingRequest">;
}): Promise<AcceptedApprovalRequest> {
  try {
    const { redirect } = await api.decide(transactionId, {
      outcome: "request_approval",
      signer_id: signerId,
      account_id: accountId,
    });
    if (!isAcceptedRequestRedirect(redirect, redirectOrigin)) {
      throw new PortalApiError(502, "relay_invalid_redirect");
    }
    return { redirect, status: "pending" };
  } catch (failure) {
    const recoverable =
      failure instanceof PortalApiError &&
      (failure.code === "network_unavailable" ||
        failure.code === "relay_already_decided" ||
        failure.status === 409);
    if (!recoverable) throw failure;
    const recovered = await recoverApprovalRequest({ transactionId, redirectOrigin, api });
    if (recovered) return recovered;
    throw failure;
  }
}

function askMessage(error: unknown): string {
  const code = error instanceof PortalApiError ? error.code : (error as { code?: string })?.code;
  switch (code) {
    case "relay_expired":
      return "This sign-in request has expired. Return to the app and start again.";
    case "relay_already_decided":
      return "This request was already decided.";
    case "relay_forbidden":
      return "This signer can't send an approval request for this account.";
    case "relay_invalid_redirect":
      return "OAAth returned an unexpected redirect for this request. Please try again.";
    default:
      return message(error);
  }
}

function requestMessage(error: unknown): string {
  const code = error instanceof PortalApiError ? error.code : (error as { code?: string })?.code;
  switch (code) {
    case "relay_forbidden":
      return "Only the account's owner can decide this request.";
    case "relay_already_decided":
      return "This request was already decided.";
    case "relay_expired":
      return "This request has expired. The app has to ask again.";
    case "relay_not_found":
      return "This request doesn't exist.";
    case "network_unavailable":
      return message(error);
    default:
      return grantFailure(error);
  }
}

/** The owner's one signature over the relay's composed request, as it was shown. */
async function approveRequest(
  view: PendingRequest,
  signer: RememberedSigner,
  account: PortalAccount,
): Promise<PendingRequest> {
  // Nothing is read: a request awaiting the root carries no app nonce.
  const nonce = enableNonce(account, undefined);
  const prepared = await portalApi.preparePending(view.request_id, nonce);
  const request = reviewedRequest({
    prepared,
    detail: {
      signer: view.permission_request.operatorCredential,
      policy: view.permission_request.policy,
    },
    signer,
    account,
  });
  const artifact = await signGrantApproval({
    request,
    prepared,
    chainId: view.chains[0],
    signer,
    account,
    ...(nonce === undefined ? {} : { enableNonce: nonce }),
  });
  return portalApi.approvePending(view.request_id, artifact);
}

/** The popup step for a member before sending: reviews the request without exposing an uncreated link. */
export function AskOwner({
  transaction,
  detail,
  signer,
  account,
  onAsk,
  onCancel,
  onChangeAccount,
}: {
  transaction: PortalTransaction;
  detail: GrantDetail;
  signer: RememberedSigner;
  account: PortalAccount;
  /** May first sign the member in (a request bound by the app's login). */
  onAsk: () => void | Promise<void>;
  onCancel: () => void;
  onChangeAccount?: (() => void) | undefined;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => heading.current?.focus(), []);
  async function ask() {
    setBusy(true);
    setError(null);
    try {
      await onAsk();
    } catch (failure) {
      setError(askMessage(failure));
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="ask-heading">
      <h1 id="ask-heading" ref={heading} tabIndex={-1}>
        Ask the owner
      </h1>
      <p className="quiet">
        {signer.label} is a member of <span className="mono">{shortAddress(account.address)}</span>,
        not its owner. {transaction.client_name} gets access once the owner approves.
      </p>
      <GrantTerms
        credential={detail.signer}
        policy={detail.policy}
        chains={detail.chains}
        expiresAt={detail.expires_at}
      />
      <p className="quiet">
        Send this request to create a link you can share with the owner. They can also approve it in
        OAAth Accounts.
      </p>
      <div className="actions">
        <SchematicAction
          type="button"
          variant="primary"
          className="primary"
          disabled={busy}
          onClick={ask}
        >
          {busy ? "Sending request…" : "Send request to the owner"}
        </SchematicAction>
        <ChangeAccountButton onChangeAccount={onChangeAccount} disabled={busy} />
      </div>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <CancelButton onCancel={onCancel} disabled={busy} />
    </section>
  );
}

const SENT_HEADING: Readonly<Record<PendingRequest["status"], string>> = {
  pending: "Approval pending",
  approved: "Approval complete",
  rejected: "Request declined",
  expired: "Request expired",
};

/** Shown only after the relay accepts `request_approval`: offers the live link/QR and named Return action. */
export function RequestSent({
  transaction,
  status,
  onReturn,
  portalOrigin,
}: {
  transaction: PortalTransaction;
  status: PendingRequest["status"];
  onReturn: () => void;
  portalOrigin?: string;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  useEffect(() => heading.current?.focus(), []);
  const url = requestUrl(transaction.transaction_id, portalOrigin);
  return (
    <section aria-labelledby="ask-sent-heading">
      <h1 id="ask-sent-heading" ref={heading} tabIndex={-1}>
        {SENT_HEADING[status]}
      </h1>
      <p className="quiet" role="status">
        {status === "pending" &&
          `The request is ready for the owner. Share this link so they can approve access for ${transaction.client_name}. They can also find it in OAAth Accounts.`}
        {status === "approved" &&
          `The owner approved this request. Return to ${transaction.client_name} to continue.`}
        {status === "rejected" &&
          `The owner declined this request. Return to ${transaction.client_name} to continue.`}
        {status === "expired" &&
          `This request expired before the owner decided. Return to ${transaction.client_name} and start again.`}
      </p>
      {status === "pending" && (
        <>
          <QrCode text={url} label="Request link QR code" />
          <p className="mono link-url" id="request-url">
            {url}
          </p>
        </>
      )}
      <div className="actions">
        <SchematicAction type="button" variant="primary" className="primary" onClick={onReturn}>
          Return to {transaction.client_name}
        </SchematicAction>
        {status === "pending" && (
          <SchematicAction
            type="button"
            variant="secondary"
            className="secondary"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(url);
                setCopied(true);
                setCopyFailed(false);
              } catch {
                setCopied(false);
                setCopyFailed(true);
              }
            }}
          >
            {copied ? "Copied" : "Copy link"}
          </SchematicAction>
        )}
      </div>
      {copyFailed && (
        <p className="error" role="alert">
          Couldn't copy automatically. Copy the link above manually.
        </p>
      )}
    </section>
  );
}

function RequestSummary({ view }: { view: PendingRequest }) {
  return (
    <>
      <p className="quiet">
        {view.client_name} (<span className="mono">{view.redirect_origin}</span>) asks for access to{" "}
        <span className="mono">{shortAddress(view.address)}</span>, requested by member{" "}
        <span className="mono">{signerDetail(view.member.profile)}</span> on {when(view.created_at)}
        .
      </p>
      <GrantTerms
        credential={view.permission_request.operatorCredential}
        policy={view.permission_request.policy}
        chains={view.chains}
        expiresAt={view.permission_request.expiresAt}
      />
    </>
  );
}

/** `/accounts`: the owner's undecided member requests for one account. */
export function PendingRequests({
  account,
  signer,
  onDecided,
}: {
  account: PortalAccount;
  signer: RememberedSigner;
  /** An approval adds the dapp signer as a member. */
  onDecided: () => void;
}) {
  const [requests, setRequests] = useState<readonly PendingRequest[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    () =>
      portalApi.pendingRequests(account.account_id).then(
        (response) => setRequests(response.requests),
        (failure: unknown) => setError(requestMessage(failure)),
      ),
    [account.account_id],
  );
  useEffect(() => {
    load();
  }, [load]);

  async function run(work: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await work();
      onDecided();
    } catch (failure) {
      setError(requestMessage(failure));
    }
    await load();
    setBusy(false);
  }

  if (requests.length === 0 && !error) return null;
  return (
    <section aria-labelledby="requests-heading" className="members">
      <h2 id="requests-heading">Pending requests</h2>
      <ul className="ds-choice-list">
        {requests.map((view) => (
          <li key={view.request_id} className="request">
            <RequestSummary view={view} />
            <div className="actions">
              <SchematicAction
                type="button"
                variant="primary"
                className="primary"
                disabled={busy}
                aria-label={`Approve ${view.client_name}`}
                onClick={() => run(() => approveRequest(view, signer, account))}
              >
                Approve and sign
              </SchematicAction>
              <SchematicAction
                type="button"
                variant="secondary"
                className="secondary"
                disabled={busy}
                aria-label={`Reject ${view.client_name}`}
                onClick={() => run(() => portalApi.rejectPending(view.request_id))}
              >
                Reject
              </SchematicAction>
            </div>
          </li>
        ))}
      </ul>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

const STATUS_TEXT: Readonly<Record<PendingRequest["status"], string>> = {
  pending: "Waiting for the owner's approval.",
  approved: "The owner approved this request.",
  rejected: "The owner declined this request.",
  expired: "This request expired.",
};

/** `/requests/{id}`: the link a member shares with the account's owner. */
export function RequestPage({ requestId }: { requestId: string }) {
  const [signer, setSigner] = useState<RememberedSigner | null>(null);
  const [view, setView] = useState<PendingRequest | null>(null);
  const [account, setAccount] = useState<PortalAccount | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!signer) return;
    setFailure(null);
    Promise.all([portalApi.pendingRequest(requestId), portalApi.signerAccounts(signer.signer_id)])
      .then(([loaded, accounts]) => {
        setView(loaded);
        setAccount(
          accounts.accounts.find(
            (entry) => entry.account_id === loaded.account_id && entry.role === "root",
          ) ?? null,
        );
      })
      .catch((cause: unknown) => setFailure(requestMessage(cause)));
  }, [requestId, signer]);

  const changeSigner = () => {
    portalApi.signOut().catch(() => {});
    setView(null);
    setFailure(null);
    setSigner(null);
  };

  async function run(work: () => Promise<PendingRequest>) {
    setBusy(true);
    setError(null);
    try {
      setView(await work());
    } catch (cause) {
      setError(requestMessage(cause));
    }
    setBusy(false);
  }

  return (
    <Frame>
      <header className="client">
        <p className="context-title">App access request</p>
      </header>
      {!signer && (
        <>
          <p className="quiet">Sign in as the account's owner to review this request.</p>
          <SignerStep onChosen={setSigner} />
        </>
      )}
      {signer && failure && (
        <section role="status">
          <p className="error" role="alert">
            {failure}
          </p>
          <SchematicAction type="button" variant="ghost" className="link" onClick={changeSigner}>
            Use another signer
          </SchematicAction>
        </section>
      )}
      {signer && !failure && !view && (
        <p className="quiet" aria-live="polite">
          Loading request…
        </p>
      )}
      {signer && view && !account && (
        <Notice title="Waiting for the owner">
          {view.status === "pending"
            ? "Share this page's link with the account's owner."
            : STATUS_TEXT[view.status]}
        </Notice>
      )}
      {signer && view && account && (
        <section aria-labelledby="request-heading">
          <h1 id="request-heading">Review app access</h1>
          <RequestSummary view={view} />
          <p className="quiet" aria-live="polite" id="request-status">
            {STATUS_TEXT[view.status]}
          </p>
          {view.status === "pending" && (
            <div className="actions">
              <SchematicAction
                type="button"
                variant="primary"
                className="primary"
                disabled={busy}
                onClick={() => run(() => approveRequest(view, signer, account))}
              >
                Approve and sign
              </SchematicAction>
              <SchematicAction
                type="button"
                variant="secondary"
                className="secondary"
                disabled={busy}
                onClick={() => run(() => portalApi.rejectPending(view.request_id))}
              >
                Reject
              </SchematicAction>
            </div>
          )}
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
        </section>
      )}
    </Frame>
  );
}
