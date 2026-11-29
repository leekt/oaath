/**
 * Removing an invalidated grant's permission on chain: the account root signs
 * one owner operation that uninstalls it, and OAAth submits it (or the dapp
 * does, when it opted in). The portal signs only an uninstall of exactly this
 * grant's install packages on the chosen account.
 *
 * @author taek <leekt216@gmail.com>
 */
import {
  encodeKernelInstallNonceInvalidationCall,
  encodeKernelPermissionUninstallCalls,
} from "@oaath/protocol";
import { ECDSA_VALIDATOR, kernelKey } from "@oaath/sdk/kernel";
import { useCallback, useEffect, useRef, useState } from "react";
import { type PortalAccount, PortalApiError, portalApi, type RevocationView } from "./api.js";
import { reviewedOperation, signOperation } from "./operation-signing.js";
import { RootSigningError } from "./root-signing.js";
import { Button as SchematicAction, Input as SchematicInput } from "./schematic/components";
import { message } from "./shared.js";
import { type RememberedSigner, shortAddress } from "./signers.js";

export const REVOCATION_POLL_MS = 3_000;
/** Status reads while an operation is on its way; each may spend one bundler request. */
export const REVOCATION_MAX_POLLS = 20;

const STATUS: Readonly<Record<RevocationView["status"], string>> = {
  not_installed: "Not installed on chain: nothing to revoke.",
  pending_signature: "Still installed on chain.",
  submitted: "Revocation submitted; waiting for inclusion…",
  delivered: "Signed; the app submits the revocation.",
  included: "Revocation included; waiting for finality…",
  finalized: "Revoked on chain.",
  failed: "The revocation did not go through.",
};

export function isObservableRevocationStatus(status: RevocationView["status"]): boolean {
  return status === "submitted" || status === "delivered" || status === "included";
}

export interface RevocationObservationState {
  readonly view: RevocationView | null;
  readonly polls: number;
  readonly checking: boolean;
  readonly error: string | null;
}

export const INITIAL_REVOCATION_OBSERVATION: RevocationObservationState = {
  view: null,
  polls: 0,
  checking: true,
  error: null,
};

export function beginRevocationCheck(
  state: RevocationObservationState,
  automatic: boolean,
): RevocationObservationState {
  return {
    ...state,
    checking: true,
    error: null,
    polls: automatic ? state.polls : 0,
  };
}

export function finishRevocationCheck(
  state: RevocationObservationState,
  view: RevocationView,
  automatic: boolean,
): RevocationObservationState {
  return {
    view,
    checking: false,
    error: null,
    polls: automatic ? state.polls + 1 : 0,
  };
}

export function failRevocationCheck(
  state: RevocationObservationState,
  errorMessage: string,
): RevocationObservationState {
  return {
    ...state,
    checking: false,
    error: errorMessage,
  };
}

export function revocationObservationView(state: RevocationObservationState): {
  readonly statusLine: string;
  readonly pausedNotice: string | null;
  readonly canCheckStatus: boolean;
  readonly shouldSchedulePoll: boolean;
} {
  const observable = state.view !== null && isObservableRevocationStatus(state.view.status);
  const pollLimitReached = observable && state.polls >= REVOCATION_MAX_POLLS;
  const failedRead = state.error !== null && !state.checking;
  const shouldSchedulePoll =
    observable && !state.checking && !failedRead && state.polls < REVOCATION_MAX_POLLS;
  const canCheckStatus =
    !state.checking && (pollLimitReached || (failedRead && (state.view === null || observable)));
  const statusLine = state.view
    ? state.view.status === "not_installed" && state.view.action === "invalidate"
      ? "Not installed, but its approval could still install it."
      : STATUS[state.view.status]
    : state.checking
      ? "Checking on chain…"
      : "Status unavailable.";
  const pausedNotice = pollLimitReached
    ? "Automatic checks paused; revocation is still in progress."
    : observable && failedRead
      ? "Automatic checks paused because status couldn't be read. Revocation may still be in progress."
      : null;
  return { statusLine, pausedNotice, canCheckStatus, shouldSchedulePoll };
}

/** Read-only status fetch used for initial load, bounded auto-polls, and manual Check status. */
export async function runReadOnlyRevocationCheck({
  grantId,
  state,
  readRevocation = portalApi.revocation,
  automatic = false,
}: {
  grantId: string;
  state: RevocationObservationState;
  readRevocation?: (id: string) => Promise<RevocationView>;
  automatic?: boolean;
}): Promise<RevocationObservationState> {
  const started = beginRevocationCheck(state, automatic);
  try {
    return finishRevocationCheck(started, await readRevocation(grantId), automatic);
  } catch (cause) {
    return failRevocationCheck(started, failure(cause));
  }
}

function failure(error: unknown): string {
  const code =
    error instanceof RootSigningError || error instanceof PortalApiError
      ? error.code
      : (error as { code?: string })?.code;
  switch (code) {
    case "request-mismatch":
    case "request-invalid":
    case "calls-mismatch":
      return "OAAth sent an operation that doesn't match this grant. Nothing was signed.";
    case "relay_insufficient_funds":
      return "This account needs ETH on Arbitrum Sepolia to deploy and invalidate the approval. Fund the account, then try again. Nothing was signed.";
    case "relay_chain_unavailable":
      return "The chain or the bundler is unavailable. Try again later.";
    case "relay_request_budget_exhausted":
      return "This revocation has used its request budget.";
    default:
      return message(error);
  }
}

export function RevocationStatusDisplay({
  grantId,
  state,
  busy,
  onCheckStatus,
}: {
  grantId: string;
  state: RevocationObservationState;
  busy: boolean;
  onCheckStatus: () => void;
}) {
  const derived = revocationObservationView(state);
  return (
    <>
      <p
        className="ds-choice-description"
        aria-live="polite"
        data-revocation={state.view?.status ?? ""}
      >
        Grant <span className="mono">{shortAddress(grantId)}</span>: {derived.statusLine}
      </p>
      {derived.pausedNotice && (
        <p className="ds-choice-description" role="status">
          {derived.pausedNotice}
        </p>
      )}
      {derived.canCheckStatus && (
        <SchematicAction
          type="button"
          variant="secondary"
          className="secondary"
          disabled={busy || state.checking}
          onClick={onCheckStatus}
        >
          Check status
        </SchematicAction>
      )}
    </>
  );
}

/** One grant's on-chain revocation: its status, and the root's one signature. */
export function RevokeOnChain({
  grantId,
  account,
  signer,
}: {
  grantId: string;
  account: PortalAccount;
  signer: RememberedSigner;
}) {
  const [observation, setObservation] = useState<RevocationObservationState>(
    INITIAL_REVOCATION_OBSERVATION,
  );
  const [confirming, setConfirming] = useState(false);
  /** For a dapp-delivered revocation: OAAth submits it now as well. */
  const [submitFromOaath, setSubmitFromOaath] = useState(false);
  const [busy, setBusy] = useState(false);
  const [signError, setSignError] = useState<string | null>(null);
  const requestSeq = useRef(0);

  const load = useCallback(
    (automatic: boolean) => {
      const seq = requestSeq.current + 1;
      requestSeq.current = seq;
      setSignError(null);
      setObservation((current) => beginRevocationCheck(current, automatic));
      portalApi.revocation(grantId).then(
        (loaded) => {
          if (requestSeq.current !== seq) return;
          setObservation((current) => finishRevocationCheck(current, loaded, automatic));
        },
        (cause: unknown) => {
          if (requestSeq.current !== seq) return;
          setObservation((current) => failRevocationCheck(current, failure(cause)));
        },
      );
    },
    [grantId],
  );
  useEffect(() => {
    setObservation(INITIAL_REVOCATION_OBSERVATION);
    load(false);
    return () => {
      requestSeq.current += 1;
    };
  }, [load]);

  // Bounded polling while the operation travels.
  useEffect(() => {
    if (busy || !revocationObservationView(observation).shouldSchedulePoll) return;
    const timer = setTimeout(() => load(true), REVOCATION_POLL_MS);
    return () => clearTimeout(timer);
  }, [busy, observation, load]);

  async function revoke() {
    setBusy(true);
    setSignError(null);
    try {
      const estimation = kernelKey({
        credential: signer.profile,
        validator: signer.profile.kind === "ecdsa" ? ECDSA_VALIDATOR : null,
      }).dummySignature;
      const prepared = await portalApi.prepareRevocation(grantId, estimation);
      if (prepared.status !== "pending_signature" || !prepared.request || !prepared.action) {
        requestSeq.current += 1;
        setObservation((current) => finishRevocationCheck(current, prepared, false));
      } else {
        const request = reviewedOperation({ request: prepared.request, signer, account });
        const expected =
          prepared.action === "invalidate"
            ? [
                encodeKernelInstallNonceInvalidationCall({
                  account: account.address,
                  installNonce: prepared.install_nonce,
                }),
              ]
            : encodeKernelPermissionUninstallCalls({
                account: account.address,
                packages: prepared.packages as never,
              });
        if (JSON.stringify(request.calls) !== JSON.stringify(expected))
          throw new RootSigningError("calls-mismatch");
        const signature = await signOperation(request, signer);
        const signed = await portalApi.signRevocation(grantId, signature, submitFromOaath);
        requestSeq.current += 1;
        setObservation((current) => finishRevocationCheck(current, signed, false));
      }
    } catch (cause) {
      setSignError(failure(cause));
    }
    setConfirming(false);
    setBusy(false);
  }

  const view = observation.view;
  const error = signError ?? observation.error;
  const actionable =
    view?.status === "pending_signature" ||
    (view?.status === "not_installed" && view.action === "invalidate");
  return (
    <div className="member-actions">
      <RevocationStatusDisplay
        grantId={grantId}
        state={observation}
        busy={busy}
        onCheckStatus={() => load(false)}
      />
      {actionable && !confirming && (
        <SchematicAction
          type="button"
          variant="secondary"
          className="secondary"
          disabled={busy}
          onClick={() => setConfirming(true)}
        >
          {view?.action === "invalidate" ? "Invalidate on chain" : "Revoke on chain"}
        </SchematicAction>
      )}
      {view && actionable && confirming && (
        <>
          <p className="ds-choice-description">
            {view.action === "invalidate"
              ? "You sign one operation that makes this grant's approval unusable on the account."
              : "You sign one operation that removes this permission from the account."}
            {view.delivery === "dapp" && !submitFromOaath
              ? " The app submits it."
              : " OAAth submits it."}
          </p>
          {view.delivery === "dapp" && (
            <label className="ds-choice-description">
              <SchematicInput
                type="checkbox"
                checked={submitFromOaath}
                disabled={busy}
                onChange={(event) => setSubmitFromOaath(event.target.checked)}
              />{" "}
              Submit this revocation from OAAth now
            </label>
          )}
          <SchematicAction
            type="button"
            variant="destructive"
            className="danger"
            disabled={busy}
            onClick={revoke}
          >
            Confirm and sign
          </SchematicAction>
          <SchematicAction
            type="button"
            variant="ghost"
            className="link"
            disabled={busy}
            onClick={() => setConfirming(false)}
          >
            Not now
          </SchematicAction>
        </>
      )}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
