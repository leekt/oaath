/**
 * The "Login with OAAth" popup: sign in with a signer, then choose an account,
 * then return to the dapp. Signing in proves the signer (a passkey assertion
 * or a wallet's Sign-In with Ethereum message) and approves nothing. A grant
 * adds one review in which the account root signs the dapp's request; a
 * member that is not the root sends the request to the root instead
 * (`Requests.tsx`). A signer without an account may ask an existing account's owner to add it
 * (`/link/{id}`, `Links.tsx`).
 *
 * @author taek <leekt216@gmail.com>
 */
import { ArrowRight, Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
import { lazy, type ReactNode, Suspense, useCallback, useEffect, useRef, useState } from "react";
import {
  type DecisionRequest,
  type GrantDetail,
  type OperationDetail,
  type PendingRequest,
  type PortalAccount,
  PortalApiError,
  type PortalTransaction,
  portalApi,
  type TransactionDetail,
  transactionIdFromRequestUri,
} from "./api.js";
import { Developers } from "./Developers.js";
import { GrantReview } from "./GrantReview.js";
import { Join } from "./Join.js";
import { LinkApproval, LinkRequest, ManageAccounts } from "./Links.js";
import { OperationReview } from "./OperationReview.js";
import {
  AskOwner,
  clearPendingRequestHint,
  hasPendingRequestHint,
  markPendingRequestSent,
  RequestPage,
  RequestSent,
  recoverApprovalRequest,
  submitApprovalRequest,
} from "./Requests.js";
import { Button as SchematicAction } from "./schematic/components";
import { signInPasskey, signInWallet } from "./session.js";
import { CancelButton, Frame, message, Notice, SignerStep } from "./shared.js";
import {
  type RememberedSigner,
  rememberedSigners,
  rememberSigner,
  shortAddress,
} from "./signers.js";
import { TransactionReview } from "./TransactionReview.js";

/** Module discovery loads only when an account is imported. */
const ImportAccount = lazy(() =>
  import("./ImportAccount.js").then((module) => ({ default: module.ImportAccount })),
);

type Step =
  | { readonly name: "signer" }
  | { readonly name: "account"; readonly signer: RememberedSigner }
  /**
   * A grant transaction: the account root reviews and signs the dapp's request.
   * `bound`: the app's login chose the signer and account; nothing else is asked.
   */
  | {
      readonly name: "review";
      readonly signer: RememberedSigner;
      readonly account: PortalAccount;
      readonly bound?: true;
    }
  /** A grant chosen by a member that is not the root: the root decides later. */
  | {
      readonly name: "ask";
      readonly signer: RememberedSigner;
      readonly account: PortalAccount;
      readonly bound?: true;
    }
  /** The relay recorded `request_approval`; hold the live link/QR until the member returns. */
  | {
      readonly name: "requested";
      readonly redirect: string;
      readonly status: PendingRequest["status"];
      readonly bound?: true;
    }
  /** The login's signer cannot sign this here, e.g. a passkey on another device. */
  | { readonly name: "unavailable"; readonly signer: RememberedSigner | null }
  | { readonly name: "returning" };

/**
 * Where a request the app's login bound opens: straight on the signature for
 * that signer and account, or on why it cannot be signed in this browser.
 * Null when nothing is bound and the user chooses as usual.
 */
function boundStep(transaction: PortalTransaction): Step | null {
  const { bound } = transaction;
  const grant = transaction.authorization_details.some((detail) => detail.type === "oaath_grant");
  const operation = transaction.authorization_details.some(
    (detail) => detail.type === "oaath_operation",
  );
  if (!bound || (!grant && !operation)) return null;
  // Signing needs this browser's own record of the signer: its passkey or wallet.
  const signer = rememberedSigners().find((entry) => entry.signer_id === bound.signer_id) ?? null;
  const { account } = bound;
  if (!signer || account.status !== "active") return { name: "unavailable", signer };
  if (account.role === "root") return { name: "review", signer, account, bound: true };
  // Only an account's root signs an owner operation.
  if (operation) return { name: "unavailable", signer };
  return { name: "ask", signer, account, bound: true };
}

export function App() {
  if (location.pathname === "/join") return <Join />;
  const params = new URLSearchParams(location.search);
  const link = /^\/link\/([A-Za-z0-9._~-]{1,256})$/u.exec(location.pathname)?.[1];
  if (link) return <LinkApproval linkId={link} />;
  const request = /^\/requests\/([A-Za-z0-9._~-]{1,256})$/u.exec(location.pathname)?.[1];
  if (request) return <RequestPage requestId={request} />;
  if (location.pathname === "/developers") return <Developers />;
  if (location.pathname === "/accounts") return <ManageAccounts />;
  if (location.pathname !== "/authorize") return <Landing />;
  const transactionId = transactionIdFromRequestUri(params.get("request_uri"));
  if (!transactionId || !params.get("client_id"))
    return (
      <AuthorizationNotice title="This sign-in link is incomplete">
        Return to the app you came from and start again.
      </AuthorizationNotice>
    );
  return <Authorize transactionId={transactionId} />;
}

function AuthorizationNotice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Frame>
      <Notice title={title}>{children}</Notice>
      <a href="/">Back to OAAth</a>
    </Frame>
  );
}

function Landing() {
  return (
    <Frame variant="landing">
      <section className="home-intro">
        <div>
          <h1>
            Your account.
            <br />
            Your way in.
          </h1>
          <p className="lede">
            One account for every app. Sign in with a passkey or a wallet, and choose what each app
            can do.
          </p>
          <a className="ds-button home-action" href="/accounts">
            Manage your accounts <ArrowRight size={18} aria-hidden="true" />
          </a>
        </div>
        <aside className="home-start">
          <KeyRound size={32} aria-hidden="true" />
          <h2>Here to sign in to an app?</h2>
          <p>
            Start from the app's “Login with OAAth” button. You'll return to the app after choosing
            your account.
          </p>
          <p>
            <a href="https://oaath-demo.taek.tech">Try the demo app</a>
          </p>
          <p className="small">Signing in proves it's you. It approves nothing.</p>
        </aside>
      </section>
      <section className="home-guide" aria-labelledby="home-guide-heading">
        <h2 id="home-guide-heading">
          A familiar way in.
          <br />A clear say in what happens next.
        </h2>
        <ol>
          <li>
            <Fingerprint aria-hidden="true" />
            <div>
              <h3>Choose your signer</h3>
              <p>Use a passkey or connect a wallet to confirm it's you.</p>
            </div>
          </li>
          <li>
            <KeyRound aria-hidden="true" />
            <div>
              <h3>Choose your account</h3>
              <p>Select an account, create one, or link to an existing account.</p>
            </div>
          </li>
          <li>
            <ShieldCheck aria-hidden="true" />
            <div>
              <h3>Review any requested access</h3>
              <p>
                If an app asks for a permission or an operation, review exactly what your signature
                approves.
              </p>
            </div>
          </li>
        </ol>
      </section>
    </Frame>
  );
}

function Authorize({ transactionId }: { transactionId: string }) {
  const [transaction, setTransaction] = useState<PortalTransaction | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [step, setStep] = useState<Step>({ name: "signer" });

  useEffect(() => {
    let active = true;
    portalApi.transaction(transactionId).then(
      async (loaded) => {
        if (!active) return;
        const initial = boundStep(loaded) ?? { name: "signer" };
        if (hasPendingRequestHint(transactionId)) {
          const recovered = await recoverApprovalRequest({
            transactionId,
            redirectOrigin: loaded.redirect_origin,
          });
          if (!active) return;
          if (recovered) {
            setTransaction(loaded);
            setStep({
              name: "requested",
              redirect: recovered.redirect,
              status: recovered.status,
              ...("bound" in initial && initial.bound ? { bound: true } : {}),
            });
            return;
          }
          setFailure(
            "This approval request was sent, but its status couldn't be read. Reload to check it again.",
          );
          return;
        }
        setTransaction(loaded);
        setStep(initial);
      },
      (error: unknown) => {
        if (!active) return;
        setFailure(
          error instanceof PortalApiError && error.status === 404
            ? "This sign-in request has expired or was already used."
            : message(error),
        );
      },
    );
    return () => {
      active = false;
    };
  }, [transactionId]);

  async function decide(decision: DecisionRequest) {
    setStep({ name: "returning" });
    try {
      const { redirect } = await portalApi
        .decide(transactionId, decision)
        // A lost reply or an already-recorded decision recovers the sealed redirect.
        .catch(() => portalApi.redirect(transactionId));
      location.assign(redirect);
    } catch (error) {
      setFailure(message(error));
    }
  }

  function finish(signer: RememberedSigner, account: PortalAccount, artifact?: string) {
    rememberSigner({ ...signer, lastUsedAt: Date.now() });
    return decide({
      outcome: "approved",
      signer_id: signer.signer_id,
      account_id: account.account_id,
      ...(artifact === undefined ? {} : { artifact }),
    });
  }

  // The dapp's redirect then carries error=access_denied.
  const cancel = () => decide({ outcome: "cancelled" });

  async function ask(signer: RememberedSigner, account: PortalAccount, bound?: true) {
    if (!transaction) return;
    rememberSigner({ ...signer, lastUsedAt: Date.now() });
    const accepted = await submitApprovalRequest({
      transactionId,
      redirectOrigin: transaction.redirect_origin,
      signerId: signer.signer_id,
      accountId: account.account_id,
    });
    markPendingRequestSent(transactionId);
    setStep({
      name: "requested",
      redirect: accepted.redirect,
      status: accepted.status,
      ...(bound ? { bound: true } : {}),
    });
  }

  /** A bound member's request is not signed, so its signer signs in to send it. */
  async function signInAndAsk(signer: RememberedSigner, account: PortalAccount) {
    if (signer.profile.kind === "ecdsa")
      await signInWallet(signer.signer_id, signer.profile.address, null, signer.rdns);
    else await signInPasskey(signer.signer_id, signer);
    await ask(signer, account, true);
  }

  function returnToApp(redirect: string) {
    clearPendingRequestHint(transactionId);
    setStep({ name: "returning" });
    location.assign(redirect);
  }

  if (failure)
    return <AuthorizationNotice title="We couldn't continue">{failure}</AuthorizationNotice>;
  if (!transaction)
    return (
      <Frame>
        <p className="quiet" aria-live="polite">
          Loading sign-in…
        </p>
      </Frame>
    );
  const grant = transaction.authorization_details.find(
    (detail): detail is GrantDetail => detail.type === "oaath_grant",
  );
  const operation = transaction.authorization_details.find(
    (detail): detail is OperationDetail => detail.type === "oaath_operation",
  );
  const sendable = transaction.authorization_details.find(
    (detail): detail is TransactionDetail => detail.type === "oaath_transaction",
  );
  const bound = "bound" in step && step.bound === true;
  if (
    step.name !== "requested" &&
    step.name !== "returning" &&
    transaction.expires_at * 1000 <= Date.now()
  )
    return (
      <AuthorizationNotice title="This sign-in request has expired">
        Return to {transaction.client_name} and start again.
      </AuthorizationNotice>
    );
  return (
    <Frame>
      <header className="client">
        <KeyRound className="intro-icon" size={32} aria-hidden="true" />
        <p className="context-title">{bound ? "Approve with OAAth" : "Sign in with OAAth"}</p>
        <p>
          to continue to <strong>{transaction.client_name}</strong>
        </p>
        {!bound && (
          <ol className="flow-progress" aria-label="Sign-in progress">
            <li aria-current={step.name === "signer" ? "step" : undefined}>Sign-in method</li>
            <li aria-current={step.name === "account" ? "step" : undefined}>Account</li>
            {(grant || operation || sendable) && (
              <li
                aria-current={
                  step.name === "review" || step.name === "ask" || step.name === "requested"
                    ? "step"
                    : undefined
                }
              >
                Review
              </li>
            )}
          </ol>
        )}
        {transaction.scopes.length > 0 && (
          <p className="quiet small">
            Also asks for access to:{" "}
            {transaction.scopes.map((scope, index) => (
              <span key={scope}>
                {index > 0 && ", "}
                <span className="mono">{scope}</span>
              </span>
            ))}
          </p>
        )}
        <details className="connection-details">
          <summary>Connection details</summary>
          <p className="quiet small">
            Returns to <span className="mono">{transaction.redirect_origin}</span>
          </p>
        </details>
      </header>
      {step.name === "signer" && (
        <SignerStep onChosen={(signer) => setStep({ name: "account", signer })} onCancel={cancel} />
      )}
      {step.name === "account" && (
        <AccountStep
          signer={step.signer}
          onBack={() => {
            // Best effort: the session also expires on its own.
            portalApi.signOut().catch(() => {});
            setStep({ name: "signer" });
          }}
          rootOnly={operation !== undefined}
          only={operation?.request.userOperation.sender}
          onChosen={(account) =>
            grant && account.role !== "root"
              ? setStep({ name: "ask", signer: step.signer, account })
              : grant || operation || sendable
                ? setStep({ name: "review", signer: step.signer, account })
                : finish(step.signer, account)
          }
          onCancel={cancel}
        />
      )}
      {step.name === "review" && grant && (
        <GrantReview
          transaction={transaction}
          detail={grant}
          signer={step.signer}
          account={step.account}
          onApproved={(artifact) => finish(step.signer, step.account, artifact)}
          onCancel={cancel}
        />
      )}
      {step.name === "ask" && grant && (
        <AskOwner
          transaction={transaction}
          detail={grant}
          signer={step.signer}
          account={step.account}
          onAsk={() =>
            step.bound ? signInAndAsk(step.signer, step.account) : ask(step.signer, step.account)
          }
          onCancel={cancel}
        />
      )}
      {step.name === "requested" && (
        <RequestSent
          transaction={transaction}
          status={step.status}
          onReturn={() => returnToApp(step.redirect)}
        />
      )}
      {step.name === "unavailable" && (
        <section aria-labelledby="unavailable-heading">
          <h1 id="unavailable-heading">Use another signer</h1>
          <p className="quiet">
            {step.signer
              ? `${step.signer.label} can't sign this request for the account you signed in with.`
              : "The signer you signed in with isn't available in this browser, for example a passkey on another device."}
          </p>
          <div className="actions">
            <SchematicAction
              type="button"
              variant="primary"
              className="primary"
              onClick={() => setStep({ name: "signer" })}
            >
              Use a different signer
            </SchematicAction>
          </div>
          <CancelButton onCancel={cancel} disabled={false} />
        </section>
      )}
      {step.name === "review" && operation && (
        <OperationReview
          clientName={transaction.client_name}
          request={operation.request}
          signer={step.signer}
          account={step.account}
          onApproved={(artifact) => finish(step.signer, step.account, artifact)}
          onCancel={cancel}
        />
      )}
      {step.name === "review" && sendable && (
        <TransactionReview
          clientName={transaction.client_name}
          request={sendable.request}
          signer={step.signer}
          onApproved={(hash) => finish(step.signer, step.account, hash)}
          onCancel={cancel}
        />
      )}
      {step.name === "returning" && (
        <p className="quiet" aria-live="polite">
          Returning to {transaction.client_name}…
        </p>
      )}
    </Frame>
  );
}

const ROLE_LABEL: Readonly<Record<PortalAccount["role"], string>> = {
  root: "Owner",
  permission: "Signer",
};

function AccountStep({
  signer,
  rootOnly,
  only,
  onBack,
  onChosen,
  onCancel,
}: {
  signer: RememberedSigner;
  /** An owner operation is signed by an account's root: other memberships are not offered. */
  rootOnly: boolean;
  /** An owner operation names its one account: no other is offered. */
  only?: string | undefined;
  onBack: () => void;
  onChosen: (account: PortalAccount) => void;
  onCancel: () => void;
}) {
  const [accounts, setAccounts] = useState<readonly PortalAccount[] | null>(null);
  const [linking, setLinking] = useState(false);
  const [importing, setImporting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => heading.current?.focus(), []);
  /** Reloaded when a link is approved, so the newly joined account appears. */
  const load = useCallback(
    () =>
      portalApi.signerAccounts(signer.signer_id).then(
        (response) =>
          setAccounts(
            response.accounts.filter(
              (account) =>
                (!rootOnly || account.role === "root") &&
                (only === undefined || account.address === only),
            ),
          ),
        (failure: unknown) => setError(message(failure)),
      ),
    [signer.signer_id, rootOnly, only],
  );
  useEffect(() => {
    load();
  }, [load]);
  const linked = useCallback(() => {
    setLinking(false);
    load();
  }, [load]);

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const body = {
        root_signer_id: signer.signer_id,
        creation_key: Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
          byte.toString(16).padStart(2, "0"),
        ).join(""),
      };
      // A lost reply is retried once with the same key: it answers the same
      // account, never a second one.
      const created = await portalApi
        .createAccount(body)
        .catch((failure: unknown) =>
          failure instanceof PortalApiError && failure.code === "network_unavailable"
            ? portalApi.createAccount(body)
            : Promise.reject(failure),
        );
      setAccounts((current) => [
        ...(current ?? []).filter((account) => account.account_id !== created.account_id),
        { ...created, role: "root", status: "active" },
      ]);
    } catch (failure) {
      setError(message(failure));
    }
    setBusy(false);
  }

  return (
    <section aria-labelledby="account-heading">
      <h1 id="account-heading" ref={heading} tabIndex={-1}>
        Choose an account
      </h1>
      <p className="quiet">
        Signing in as {signer.label}{" "}
        <SchematicAction type="button" variant="ghost" className="link" onClick={onBack}>
          Change
        </SchematicAction>
      </p>
      {accounts === null && !error && (
        <p className="quiet" aria-live="polite">
          Loading accounts…
        </p>
      )}
      {accounts?.length === 0 && (
        <p className="quiet">
          {rootOnly
            ? "This signer owns no account yet. Only an account's owner can sign this."
            : "This signer has no account yet."}
        </p>
      )}
      {accounts && accounts.length > 0 && (
        <ul className="ds-choice-list">
          {accounts.map((account) => (
            <li key={account.account_id}>
              <SchematicAction
                type="button"
                variant="choice"
                // The owner suspended this signer: it cannot sign in as the account.
                disabled={busy || account.status === "suspended"}
                aria-label={`Smart account ${account.address}, ${ROLE_LABEL[account.role]}${
                  account.status === "suspended" ? ", suspended" : ""
                }`}
                onClick={() => onChosen(account)}
              >
                <span className="badge badge-account" aria-hidden="true" />
                <span className="ds-choice-copy">
                  <span className="ds-choice-title mono">{shortAddress(account.address)}</span>
                  <span className="ds-choice-description">
                    Smart account · {ROLE_LABEL[account.role]}
                    {"address" in account.profile && " · Imported"}
                    {account.status === "suspended" && " · Suspended by the owner"}
                  </span>
                </span>
              </SchematicAction>
            </li>
          ))}
        </ul>
      )}
      <div className="actions">
        <SchematicAction
          type="button"
          className={
            accounts?.some((account) => account.status === "active") ? "secondary" : "primary"
          }
          disabled={busy}
          onClick={create}
        >
          Create account
        </SchematicAction>
        {!rootOnly && (
          <SchematicAction
            type="button"
            variant="secondary"
            className="secondary"
            aria-expanded={linking}
            aria-controls="link-request"
            disabled={busy}
            onClick={() => setLinking(!linking)}
          >
            Link to an existing account
          </SchematicAction>
        )}
        <SchematicAction
          type="button"
          variant="secondary"
          className="secondary"
          aria-expanded={importing}
          aria-controls="import-account"
          disabled={busy}
          onClick={() => setImporting(!importing)}
        >
          Import an existing account
        </SchematicAction>
      </div>
      {linking && <LinkRequest signer={signer} onApproved={linked} />}
      {importing && (
        <Suspense fallback={<p className="quiet">Loading…</p>}>
          <ImportAccount
            signer={signer}
            onImported={() => {
              setImporting(false);
              load();
            }}
          />
        </Suspense>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <CancelButton onCancel={onCancel} disabled={busy} />
    </section>
  );
}
