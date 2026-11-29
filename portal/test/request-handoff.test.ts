import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  type GrantDetail,
  type PendingRequest,
  type PortalAccount,
  PortalApiError,
  type PortalTransaction,
} from "../src/api.js";
import {
  AskOwner,
  isAcceptedRequestRedirect,
  RequestSent,
  recoverApprovalRequest,
  submitApprovalRequest,
} from "../src/Requests.js";
import type { RememberedSigner } from "../src/signers.js";

const ORIGIN = "https://dapp.example";
const PORTAL_ORIGIN = "https://oaath.example";

const TRANSACTION: PortalTransaction = {
  transaction_id: "par-member-1",
  client_id: "client-1",
  client_name: "Example Dapp",
  redirect_origin: ORIGIN,
  authorization_details: [],
  scopes: [],
  expires_at: 2_000,
  bound: null,
};

const DETAIL: GrantDetail = {
  type: "oaath_grant",
  signer: {
    version: "oaath.operator-credential-profile/v1",
    kind: "ecdsa",
    address: `0x${"d1".repeat(20)}`,
  },
  policy: {
    version: "oaath.grant-policy/v1",
    calls: [
      {
        target: `0x${"aa".repeat(20)}`,
        selector: "0xa9059cbb",
        valueLimit: "0",
        argumentEquals: [],
      },
    ],
    validAfter: 1_000,
    validUntil: 1_599,
    perChainOperationLimit: null,
  },
  chains: [8453],
  expires_at: 1_600,
  device_id: "device-1",
};

const SIGNER: RememberedSigner = {
  signer_id: "signer-member",
  kind: "passkey",
  label: "Member Passkey",
  profile: {
    version: "oaath.owner-credential-profile/v1",
    kind: "ecdsa",
    address: `0x${"22".repeat(20)}`,
  },
  credentialId: null,
  rdns: null,
  lastUsedAt: 1,
};

const ACCOUNT: PortalAccount = {
  account_id: "account-1",
  address: `0x${"ab".repeat(20)}`,
  role: "permission",
  status: "active",
  profile: {
    version: "oaath.kernel-account-profile/v1",
    kind: "kernel",
    accountIndex: "0",
    kernelVersion: "0.4.0",
    factoryRoute: "kernel_factory",
    entryPoint: { version: "0.9" },
    ownerCredential: SIGNER.profile,
  },
};

const PENDING_VIEW: PendingRequest = {
  request_id: TRANSACTION.transaction_id,
  status: "pending",
  account_id: ACCOUNT.account_id,
  address: ACCOUNT.address,
  client_name: TRANSACTION.client_name,
  redirect_origin: ORIGIN,
  member: {
    signer_id: SIGNER.signer_id,
    kind: SIGNER.profile.kind,
    profile: SIGNER.profile,
  },
  permission_request: {
    version: "oaath.permission-request/v1",
    requestId: TRANSACTION.transaction_id,
    context: {
      version: "oaath.workspace-account-context/v1",
      workspaceId: "w",
      workspaceKind: "personal",
      accountId: ACCOUNT.account_id,
    },
    application: {
      applicationId: "client-1",
      clientId: "client-1",
      origin: ORIGIN,
      deviceId: "device-1",
    },
    chainScope: "all",
    logicalAccount: ACCOUNT.profile,
    operatorCredential: DETAIL.signer,
    policy: DETAIL.policy,
    requestedAt: 1_000,
    expiresAt: 1_600,
    sessionSigner: null,
  },
  chains: [8453],
  created_at: 1_000,
  expires_at: 1_600,
};

describe("F2 member request handoff", () => {
  it("never exposes a request link, QR code, or Copy link before acceptance", () => {
    const html = renderToStaticMarkup(
      createElement(AskOwner, {
        transaction: TRANSACTION,
        detail: DETAIL,
        signer: SIGNER,
        account: ACCOUNT,
        onAsk: async () => {},
        onCancel: () => {},
      }),
    );
    expect(html).toContain("Send request to the owner");
    expect(html).not.toContain(`/requests/${TRANSACTION.transaction_id}`);
    expect(html).not.toContain('id="request-url"');
    expect(html).not.toContain("Request link QR code");
    expect(html).not.toContain("Copy link");
    expect(html).not.toContain(`Return to ${TRANSACTION.client_name}`);
  });

  it("shows pending status, live link/QR, Copy link, and named Return action only after acceptance", () => {
    const html = renderToStaticMarkup(
      createElement(RequestSent, {
        transaction: TRANSACTION,
        status: "pending",
        portalOrigin: PORTAL_ORIGIN,
        onReturn: () => {},
      }),
    );
    expect(html).toContain("Approval pending");
    expect(html).toContain(`${PORTAL_ORIGIN}/requests/${TRANSACTION.transaction_id}`);
    expect(html).toContain('id="request-url"');
    expect(html).toContain("Request link QR code");
    expect(html).toContain("Copy link");
    expect(html).toContain(`Return to ${TRANSACTION.client_name}`);
    expect(html).not.toContain("Send request to the owner");
    expect(html).not.toContain("Cancel and return to the app");
  });

  it("accepts only code redirects matching the registered origin without error", () => {
    expect(isAcceptedRequestRedirect(`${ORIGIN}/cb?code=c1&state=s`, ORIGIN)).toBe(true);
    expect(isAcceptedRequestRedirect(`${ORIGIN}/cb?error=access_denied&state=s`, ORIGIN)).toBe(
      false,
    );
    expect(isAcceptedRequestRedirect("https://evil.example/cb?code=c1", ORIGIN)).toBe(false);
    expect(isAcceptedRequestRedirect(`${ORIGIN}/cb?state=s`, ORIGIN)).toBe(false);
    expect(isAcceptedRequestRedirect("not-a-url", ORIGIN)).toBe(false);
  });

  it("fails closed when submission is rejected and does not consult redirect", async () => {
    const decide = vi.fn().mockRejectedValue(new PortalApiError(403, "relay_forbidden"));
    const redirect = vi.fn();
    const pendingRequest = vi.fn();
    await expect(
      submitApprovalRequest({
        transactionId: TRANSACTION.transaction_id,
        redirectOrigin: ORIGIN,
        signerId: SIGNER.signer_id,
        accountId: ACCOUNT.account_id,
        api: { decide, redirect, pendingRequest },
      }),
    ).rejects.toMatchObject({ code: "relay_forbidden" });
    expect(redirect).not.toHaveBeenCalled();
    expect(pendingRequest).not.toHaveBeenCalled();
  });

  it("refuses a cancelled redirect when recovering from a lost reply or 409", async () => {
    const decide = vi.fn().mockRejectedValue(new PortalApiError(409, "relay_already_decided"));
    const redirect = vi
      .fn()
      .mockResolvedValue({ redirect: `${ORIGIN}/cb?error=access_denied&state=s` });
    const pendingRequest = vi.fn().mockRejectedValue(new PortalApiError(404, "relay_not_found"));
    await expect(
      submitApprovalRequest({
        transactionId: TRANSACTION.transaction_id,
        redirectOrigin: ORIGIN,
        signerId: SIGNER.signer_id,
        accountId: ACCOUNT.account_id,
        api: { decide, redirect, pendingRequest },
      }),
    ).rejects.toMatchObject({ code: "relay_already_decided" });
  });

  it("recovers an already-recorded pending request on network loss when relay confirms both pending request and code redirect", async () => {
    const decide = vi.fn().mockRejectedValue(new PortalApiError(0, "network_unavailable"));
    const redirect = vi.fn().mockResolvedValue({ redirect: `${ORIGIN}/cb?code=abc&state=s` });
    const pendingRequest = vi.fn().mockResolvedValue(PENDING_VIEW);
    const result = await submitApprovalRequest({
      transactionId: TRANSACTION.transaction_id,
      redirectOrigin: ORIGIN,
      signerId: SIGNER.signer_id,
      accountId: ACCOUNT.account_id,
      api: { decide, redirect, pendingRequest },
    });
    expect(result).toEqual({
      redirect: `${ORIGIN}/cb?code=abc&state=s`,
      status: "pending",
    });
  });

  it("fails closed on reload recovery if either pending request or accepted redirect is missing", async () => {
    expect(
      await recoverApprovalRequest({
        transactionId: TRANSACTION.transaction_id,
        redirectOrigin: ORIGIN,
        api: {
          pendingRequest: vi.fn().mockResolvedValue(PENDING_VIEW),
          redirect: vi.fn().mockResolvedValue({ redirect: `${ORIGIN}/cb?error=access_denied` }),
        },
      }),
    ).toBeNull();
    expect(
      await recoverApprovalRequest({
        transactionId: TRANSACTION.transaction_id,
        redirectOrigin: ORIGIN,
        api: {
          pendingRequest: vi.fn().mockRejectedValue(new PortalApiError(404, "relay_not_found")),
          redirect: vi.fn().mockResolvedValue({ redirect: `${ORIGIN}/cb?code=abc` }),
        },
      }),
    ).toBeNull();
    expect(
      await recoverApprovalRequest({
        transactionId: TRANSACTION.transaction_id,
        redirectOrigin: ORIGIN,
        api: {
          pendingRequest: vi.fn().mockResolvedValue({ ...PENDING_VIEW, status: "approved" }),
          redirect: vi.fn().mockResolvedValue({ redirect: `${ORIGIN}/cb?code=abc` }),
        },
      }),
    ).toEqual({
      redirect: `${ORIGIN}/cb?code=abc`,
      status: "approved",
    });
  });
});
