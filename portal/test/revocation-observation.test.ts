import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { PortalApiError, type RevocationView } from "../src/api.js";
import {
  beginRevocationCheck,
  failRevocationCheck,
  finishRevocationCheck,
  INITIAL_REVOCATION_OBSERVATION,
  isObservableRevocationStatus,
  REVOCATION_MAX_POLLS,
  RevocationStatusDisplay,
  revocationObservationView,
  runReadOnlyRevocationCheck,
} from "../src/Revocation.js";

function revocation(status: RevocationView["status"]): RevocationView {
  return {
    grant_id: "grant-0123456789abcdef",
    status,
    delivery: "relay",
    action: status === "pending_signature" ? "uninstall" : null,
    install_nonce: "1",
    relay_submits: true,
    packages: [],
    request: null,
    user_operation_hash: `0x${"aa".repeat(32)}`,
    transaction_hash:
      status === "included" || status === "finalized" ? `0x${"bb".repeat(32)}` : null,
  };
}

describe("F3 on-chain revocation observation", () => {
  it("treats only submitted, delivered, and included as non-terminal observable statuses", () => {
    expect(isObservableRevocationStatus("submitted")).toBe(true);
    expect(isObservableRevocationStatus("delivered")).toBe(true);
    expect(isObservableRevocationStatus("included")).toBe(true);
    expect(isObservableRevocationStatus("not_installed")).toBe(false);
    expect(isObservableRevocationStatus("pending_signature")).toBe(false);
    expect(isObservableRevocationStatus("finalized")).toBe(false);
    expect(isObservableRevocationStatus("failed")).toBe(false);
  });

  it("shows unavailable status and read-only Check status when initial status read fails", () => {
    const failed = failRevocationCheck(
      beginRevocationCheck(INITIAL_REVOCATION_OBSERVATION, false),
      "The chain or the bundler is unavailable. Try again later.",
    );
    const derived = revocationObservationView(failed);
    expect(derived.shouldSchedulePoll).toBe(false);
    expect(derived.canCheckStatus).toBe(true);
    expect(derived.statusLine).toBe("Status unavailable.");

    const html = renderToStaticMarkup(
      createElement(RevocationStatusDisplay, {
        grantId: "grant-0123456789abcdef",
        state: failed,
        busy: false,
        onCheckStatus: () => {},
      }),
    );
    expect(html).toContain("Status unavailable.");
    expect(html).not.toContain("Checking on chain");
    expect(html).toContain("Check status");
  });

  it("stops automatic polling at MAX_POLLS on included, shows paused status and Check status, then transitions to finalized on manual check", async () => {
    let state = finishRevocationCheck(
      beginRevocationCheck(INITIAL_REVOCATION_OBSERVATION, false),
      revocation("included"),
      false,
    );
    expect(state.polls).toBe(0);
    expect(revocationObservationView(state).shouldSchedulePoll).toBe(true);
    expect(revocationObservationView(state).canCheckStatus).toBe(false);

    // Exhaust the bounded automatic poll budget while status remains included.
    for (let i = 0; i < REVOCATION_MAX_POLLS; i += 1) {
      expect(revocationObservationView(state).shouldSchedulePoll).toBe(true);
      state = beginRevocationCheck(state, true);
      state = finishRevocationCheck(state, revocation("included"), true);
    }

    expect(state.polls).toBe(REVOCATION_MAX_POLLS);
    const pausedView = revocationObservationView(state);
    expect(pausedView.shouldSchedulePoll).toBe(false);
    expect(pausedView.canCheckStatus).toBe(true);
    expect(pausedView.pausedNotice).toBe(
      "Automatic checks paused; revocation is still in progress.",
    );

    const pausedHtml = renderToStaticMarkup(
      createElement(RevocationStatusDisplay, {
        grantId: "grant-0123456789abcdef",
        state,
        busy: false,
        onCheckStatus: () => {},
      }),
    );
    expect(pausedHtml).toContain("Revocation included; waiting for finality");
    expect(pausedHtml).toContain("Automatic checks paused; revocation is still in progress.");
    expect(pausedHtml).toContain("Check status");

    // Manual Check status calls only read-only GET revocation, never prepare/sign.
    const getRevocation = vi.fn().mockResolvedValue(revocation("finalized"));
    const checked = await runReadOnlyRevocationCheck({
      grantId: "grant-0123456789abcdef",
      state,
      readRevocation: getRevocation,
    });
    expect(getRevocation).toHaveBeenCalledTimes(1);
    expect(getRevocation).toHaveBeenCalledWith("grant-0123456789abcdef");
    expect(checked.view?.status).toBe("finalized");
    expect(checked.polls).toBe(0);
    expect(checked.error).toBeNull();
    const finalView = revocationObservationView(checked);
    expect(finalView.shouldSchedulePoll).toBe(false);
    expect(finalView.canCheckStatus).toBe(false);
    expect(finalView.pausedNotice).toBeNull();
  });

  it("preserves last confirmed status and pauses auto-polling when a status read fails mid-observation", async () => {
    const included = finishRevocationCheck(
      beginRevocationCheck(INITIAL_REVOCATION_OBSERVATION, false),
      revocation("included"),
      false,
    );
    const readRevocation = vi
      .fn()
      .mockRejectedValue(new PortalApiError(503, "relay_chain_unavailable"));
    const afterFailure = await runReadOnlyRevocationCheck({
      grantId: "grant-0123456789abcdef",
      state: included,
      readRevocation,
      automatic: true,
    });
    expect(afterFailure.view?.status).toBe("included");
    expect(afterFailure.view?.user_operation_hash).toBe(included.view?.user_operation_hash);
    expect(afterFailure.error).toContain("unavailable");
    const derived = revocationObservationView(afterFailure);
    expect(derived.shouldSchedulePoll).toBe(false);
    expect(derived.canCheckStatus).toBe(true);
    expect(derived.pausedNotice).toBe(
      "Automatic checks paused because status couldn't be read. Revocation may still be in progress.",
    );
  });

  it("stops polling with no Check status on terminal failed revocation", () => {
    const failed = finishRevocationCheck(
      beginRevocationCheck(INITIAL_REVOCATION_OBSERVATION, false),
      revocation("failed"),
      false,
    );
    const derived = revocationObservationView(failed);
    expect(derived.shouldSchedulePoll).toBe(false);
    expect(derived.canCheckStatus).toBe(false);
    expect(derived.pausedNotice).toBeNull();
    expect(derived.statusLine).toBe("The revocation did not go through.");
  });
});
