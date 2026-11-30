/**
 * Canonical permission request -> Kernel signing request -> grant artifact.
 * Preparation uses public credentials only. The one owner signature comes from
 * whoever holds the owner key, through a key profile passed to `sign`. No
 * signer, submission, or durable state is retained here.
 *
 * @author taek <leekt216@gmail.com>
 */
import {
  type ApprovePermissionDecision,
  type Eip712OwnerSigningRequest,
  hashCanonicalEip712TypedData,
  hashOwnerSigningRequest,
  hashPermissionRequest,
  isKernelExistingAccountProfile,
  type KernelExistingAccountProfile,
  OAATH_OWNER_SIGNING_REQUEST_VERSION,
  OAATH_PERMISSION_DECISION_VERSION,
  type PermissionRequest,
  parseKernelReplayableInstallOwnerSigningRequest,
  parseOwnerSigningRequest,
  parsePermissionRequest,
} from "@oaath/protocol";
import { hashTypedData } from "cetane/utils";
import {
  kernelV4Deployment,
  kernelV4ReplayableInstallDigest,
  kernelV4ReplayableInstallTypedData,
} from "../../kernel-v4.js";
import { createKernelRuntime } from "../create-kernel-runtime.js";
import {
  detectKernelAccountDeployment,
  type KernelAccountDescriptor,
  type KernelReadRequest,
  type KernelReads,
  type KernelVersion,
  kernelDeployment,
} from "../deployment/account.js";
import type { KernelDeployment } from "../deployment/profile.js";
import { ECDSA_VALIDATOR } from "../deployment/v33.js";
import {
  captureInput,
  captureKeyProfile,
  exactCaptured,
  exactInput,
  inputAddress,
  inputInvalid,
  runtimeFail,
} from "../internal.js";
import { credentialKey } from "../key/credential.js";
import { ownerOperator } from "../operator/owner.js";
import { sessionOperator } from "../operator/session.js";
import type { KernelRuntime, KeyProfile, OperatorProfile } from "../types.js";
import {
  approveKernelPermission,
  type KernelGrantApproval,
  type KernelPermissionEnableTypedData,
  kernelGrantCapabilityHash,
  kernelPermissionEnableTypedData,
  kernelPermissionNonce,
} from "./approval.js";
import { kernelPermissionInstallNonce } from "./install-nonce.js";
import { approveKernelPermissionAllChain } from "./materialize.js";
import { deriveSessionPolicyProfiles } from "./profiles.js";
import { approveKernelV33PermissionScope, kernelV33PermissionEnableTypedData } from "./v33.js";

export interface PrepareKernelPermissionApprovalInput {
  readonly request: Readonly<PermissionRequest>;
  /** Configured chain used to bind the account; the resulting approval covers every chain. */
  readonly chainId: number;
  readonly reads: KernelReads;
}

/** The existing decision and separately owned install approval consumed by createOAAth. */
export interface KernelPermissionDecision extends ApprovePermissionDecision {
  readonly installApproval: Readonly<KernelGrantApproval>;
}

export interface PreparedKernelPermissionApproval {
  readonly request: Readonly<PermissionRequest>;
  /**
   * The exact `kernel-enable` owner signing request. For a Kernel `0.4.0`
   * account it is the replayable install request.
   */
  readonly signingRequest: Readonly<Eip712OwnerSigningRequest>;
  /**
   * Takes the one signature from a key profile for the request's owner
   * credential, wherever that key lives, and assembles a decision. The decision
   * time and owner key are checked before the owner is asked. Submits nothing.
   */
  sign(owner: Readonly<KeyProfile>, decidedAt: number): Promise<Readonly<KernelPermissionDecision>>;
}

/** One configured chain an existing account is bound on. */
export interface ExistingAccountApprovalChain {
  readonly chainId: number;
  readonly reads: Readonly<{
    read(request: KernelReadRequest, signal?: AbortSignal): Promise<unknown>;
  }>;
}

export interface PrepareExistingAccountPermissionApprovalInput {
  /** The existing Kernel account's address, the same on every chain. */
  readonly account: `0x${string}`;
  /** The account's root owner key; a public `kernelKey({ credential })` suffices. */
  readonly owner: Readonly<KeyProfile>;
  /** The session operator whose permission is approved, from `sessionOperator`. */
  readonly operator: Readonly<OperatorProfile>;
  readonly chains: readonly Readonly<ExistingAccountApprovalChain>[];
  /**
   * A unique 32-byte hash for this approval. It seeds a Kernel `0.4.0` install
   * nonce; a Kernel `0.3.3` account's validation nonce is read onchain.
   */
  readonly requestHash: `0x${string}`;
  /** Defaults to detecting the deployment on every chain. The versions must match. */
  readonly kernelVersion?: KernelVersion;
}

/** The one enable approval an existing account binds on every given chain. */
export interface ExistingAccountApproval {
  /** The first chain's session runtime; the approval is identical on every chain. */
  readonly runtime: Readonly<KernelRuntime>;
  readonly account: Readonly<KernelAccountDescriptor>;
  readonly nonce: string;
  /** The exact EIP-712 value the owner signs, from the account's deployment. */
  readonly typedData: KernelPermissionEnableTypedData;
  readonly digest: `0x${string}`;
}

/**
 * Binds an existing account on each given chain and derives the one enable
 * approval its root owner signs. The owner key is proven as the account's
 * onchain root owner on every chain first. Chains whose effective enable nonces
 * differ fail with `kernel_runtime_nonce_mismatch`; any other difference in the
 * approved permission fails with `kernel_runtime_binding_mismatch`. The owner
 * key may be public-only: this never signs.
 */
export async function prepareExistingAccountPermissionApproval(
  value: PrepareExistingAccountPermissionApprovalInput,
): Promise<Readonly<ExistingAccountApproval>> {
  const captured = captureInput(value, "Kernel existing-account approval", new WeakSet());
  const input = exactCaptured(
    captured,
    [
      "account",
      "owner",
      "operator",
      "chains",
      "requestHash",
      ...(Object.hasOwn(captured, "kernelVersion") ? ["kernelVersion"] : []),
    ],
    "Kernel existing-account approval",
  ) as unknown as PrepareExistingAccountPermissionApprovalInput;
  const address = inputAddress(input.account, "Kernel existing account");
  const owner = captureKeyProfile(input.owner);
  if (!Array.isArray(input.chains) || input.chains.length === 0)
    return inputInvalid("approval requires at least one chain");
  const cancellation = new AbortController();
  const signal = cancellation.signal;
  let detectedVersion = input.kernelVersion;
  let scope: Readonly<{ nonce: string; permission: string }> | undefined;
  try {
    const [first] = await Promise.all(
      input.chains.map(async ({ chainId, reads: chainReads }) => {
        const reads: KernelReads = {
          read(request) {
            signal.throwIfAborted();
            return chainReads.read(request, signal);
          },
        };
        const kernelVersion =
          input.kernelVersion ??
          (await detectKernelAccountDeployment({ chainId, address, reads })).kernelVersion;
        detectedVersion ??= kernelVersion;
        if (detectedVersion !== kernelVersion)
          return runtimeFail(
            "kernel_runtime_deployment_mismatch",
            "configured chains run different Kernel deployments",
          );
        const options: Readonly<{ deployment: Readonly<KernelDeployment>; reads: KernelReads }> = {
          deployment: kernelDeployment({ chainId, kernelVersion }),
          reads,
        };
        await createKernelRuntime({
          ...options,
          operator: ownerOperator({ key: owner }),
        }).bindAccount({ address });
        const runtime = createKernelRuntime({ ...options, operator: input.operator });
        const account = await runtime.bindAccount({ address });
        if (runtime.validation.kind !== "permission")
          return runtimeFail(
            "kernel_runtime_binding_mismatch",
            "session runtime has no permission",
          );
        const nonce = await kernelPermissionNonce({
          runtime,
          account,
          reads,
          requestHash: input.requestHash,
        });
        const permission = JSON.stringify({
          permissionId: runtime.validation.permissionId,
          packages: runtime.packages,
        });
        scope ??= { permission, nonce };
        if (scope.permission !== permission)
          return runtimeFail(
            "kernel_runtime_binding_mismatch",
            "configured chains require different permission approvals",
          );
        if (scope.nonce !== nonce)
          return runtimeFail(
            "kernel_runtime_nonce_mismatch",
            "configured chains have different effective enable nonces",
          );
        return { runtime, account, nonce };
      }),
    );
    if (!first) return inputInvalid("approval requires at least one chain");
    const typedData = kernelPermissionEnableTypedData(first);
    return Object.freeze({
      ...first,
      typedData,
      digest: hashTypedData(typedData as Parameters<typeof hashTypedData>[0]),
    });
  } catch (error) {
    cancellation.abort();
    throw error;
  }
}

/** The existing-account approval one captured permission request binds. */
export function prepareExistingAccountApproval(input: {
  readonly request: Readonly<PermissionRequest>;
  readonly owner: Readonly<KeyProfile>;
  readonly session: Readonly<KeyProfile>;
  readonly chains: readonly Readonly<ExistingAccountApprovalChain>[];
}): Promise<Readonly<ExistingAccountApproval>> {
  const { request } = input;
  if (!isKernelExistingAccountProfile(request.logicalAccount))
    return runtimeFail("kernel_runtime_unsupported", "the request names no existing account");
  return prepareExistingAccountPermissionApproval({
    account: request.logicalAccount.address,
    owner: input.owner,
    operator: sessionOperator({
      key: input.session,
      policies: deriveSessionPolicyProfiles(request.policy),
    }),
    chains: input.chains,
    requestHash: hashPermissionRequest(request),
    kernelVersion: request.logicalAccount.kernelVersion,
  });
}

/** Kernel 0.3.3's enable domain, in the protocol's canonical EIP-712 order. */
const V33_ENABLE_DOMAIN = Object.freeze([
  { name: "name", type: "string" },
  { name: "version", type: "string" },
  { name: "chainId", type: "uint256" },
  { name: "verifyingContract", type: "address" },
]);

/** The owner signing request for one existing account's prepared approval. */
function existingSigningRequest(
  account: Readonly<KernelExistingAccountProfile>,
  approval: Readonly<ExistingAccountApproval>,
): Readonly<Eip712OwnerSigningRequest> {
  const signer = { account: account.address, ownerCredential: account.ownerCredential };
  const replay = { nonce: approval.nonce, deadline: null };
  if (account.kernelVersion === "0.4.0")
    return parseKernelReplayableInstallOwnerSigningRequest({
      version: OAATH_OWNER_SIGNING_REQUEST_VERSION,
      kind: "eip712",
      purpose: "kernel-enable",
      signer,
      typedData: approval.typedData,
      expectedDigest: approval.digest,
      replay,
    });
  // Kernel 0.3.3's typed data carries numeric fields; the canonical form states
  // them as decimal strings and names its domain type, and must hash the same.
  const typedData = JSON.parse(
    JSON.stringify({
      ...approval.typedData,
      types: { EIP712Domain: V33_ENABLE_DOMAIN, ...approval.typedData.types },
    }),
    (_key, value) => (typeof value === "number" ? String(value) : value),
  );
  const request = parseOwnerSigningRequest({
    version: OAATH_OWNER_SIGNING_REQUEST_VERSION,
    kind: "eip712",
    purpose: "kernel-enable",
    signer,
    typedData,
    expectedDigest: approval.digest,
    replay,
  }) as Readonly<Eip712OwnerSigningRequest>;
  if (hashCanonicalEip712TypedData(request.typedData) !== approval.digest)
    return runtimeFail("kernel_runtime_evidence_invalid", "enable typed data does not hash");
  return request;
}

/** The owner and session keys a captured request names. */
function requestKeys(request: Readonly<PermissionRequest>) {
  const ownerCredential = request.logicalAccount.ownerCredential;
  return {
    ownerKey: credentialKey({
      credential: ownerCredential,
      validator: ownerCredential.kind === "ecdsa" ? ECDSA_VALIDATOR : null,
    }),
    sessionKey: credentialKey({ credential: request.operatorCredential, validator: null }),
  };
}

/** Session packages are pinned modules: deriving them reads no chain. */
const NO_READS: KernelReads = Object.freeze({
  read: async () =>
    runtimeFail("kernel_runtime_unsupported", "offline approval preparation reads no chain"),
});

/** The replayable install a factory-derived account's root signs, for `account`. */
function derivedApproval(
  request: Readonly<PermissionRequest>,
  chainId: number,
  account: `0x${string}`,
): Readonly<PreparedKernelPermissionApproval> {
  const { ownerKey, sessionKey } = requestKeys(request);
  const installNonce = kernelPermissionInstallNonce(hashPermissionRequest(request));
  const sessionRuntime = createKernelRuntime({
    deployment: kernelV4Deployment(chainId),
    operator: sessionOperator({
      key: sessionKey,
      policies: deriveSessionPolicyProfiles(request.policy),
    }),
    reads: NO_READS,
  });
  const scope = Object.freeze({ account, nonce: installNonce, packages: sessionRuntime.packages });
  const signingRequest = parseKernelReplayableInstallOwnerSigningRequest({
    version: OAATH_OWNER_SIGNING_REQUEST_VERSION,
    kind: "eip712",
    purpose: "kernel-enable",
    signer: { account, ownerCredential: request.logicalAccount.ownerCredential },
    typedData: kernelV4ReplayableInstallTypedData(scope),
    expectedDigest: kernelV4ReplayableInstallDigest(scope),
    replay: { nonce: installNonce, deadline: null },
  });
  return preparedApproval(request, ownerKey, signingRequest, (owner) =>
    approveKernelPermissionAllChain({
      owner,
      account,
      installNonce,
      packages: sessionRuntime.packages,
    }),
  );
}

/**
 * Prepares the owner's Kernel approval from one captured request. Account and
 * permission packages come from createKernelRuntime; the owner never needs an
 * application session key, and preparation cannot sign.
 * Recreate with the same request to obtain the same signing request. Each
 * Kernel `0.4.0` request selects its own install key at sequence zero; see
 * kernelPermissionInstallNonce for the account's global-minimum constraint. A
 * Kernel `0.3.3` request binds the account's current enable nonce.
 *
 * Supported: an existing Kernel `0.3.3` or `0.4.0` account with its root
 * owner proven onchain, and a Kernel `0.4.0` account derived through the
 * Kernel factory whose single root is its ECDSA (through `ECDSA_VALIDATOR`),
 * raw P-256, or WebAuthn owner credential. Any other request fails with
 * `kernel_runtime_unsupported` before any signing.
 */
export async function prepareKernelPermissionApproval(
  value: PrepareKernelPermissionApprovalInput,
): Promise<Readonly<PreparedKernelPermissionApproval>> {
  const input = exactInput(
    value,
    ["request", "chainId", "reads"],
    "Kernel permission approval preparation",
    new WeakSet(),
  );
  const request = parsePermissionRequest(input.request);
  const account = request.logicalAccount;
  const existing = isKernelExistingAccountProfile(account);
  if (!existing && account.factoryRoute !== "kernel_factory") {
    return runtimeFail(
      "kernel_runtime_unsupported",
      "Kernel approval preparation requires an existing account or a factory-derived Kernel 0.4.0 account",
    );
  }
  if (typeof input.chainId !== "number") return inputInvalid("approval chain is invalid");
  const reads = input.reads as KernelReads;
  const { ownerKey, sessionKey } = requestKeys(request);
  if (!existing) {
    // The account binding is proven onchain before its address is signed.
    const owner = createKernelRuntime({
      deployment: kernelV4Deployment(input.chainId),
      operator: ownerOperator({ key: ownerKey }),
      reads,
    });
    const descriptor = await owner.bindAccount({
      accountIndex: account.accountIndex,
      initialPackages: owner.packages,
    });
    return derivedApproval(request, input.chainId, descriptor.account);
  }
  const approval = await prepareExistingAccountApproval({
    request,
    owner: ownerKey,
    session: sessionKey,
    chains: [{ chainId: input.chainId, reads }],
  });
  return preparedApproval(request, ownerKey, existingSigningRequest(account, approval), (owner) =>
    approveKernelPermission({
      owner,
      runtime: approval.runtime,
      account: approval.account,
      nonce: approval.nonce,
    }),
  );
}

export interface PrepareExistingAccountPermissionApprovalOfflineInput {
  readonly request: Readonly<PermissionRequest>;
  /** Selects the deployment the permission packages derive from; the approval covers every chain. */
  readonly chainId: number;
  /**
   * A Kernel `0.3.3` account's effective enable nonce, decimal, as the app
   * read it. Omitted, it is `KERNEL_FRESH_ENABLE_NONCE`: an undeployed
   * account's. Ignored for Kernel `0.4.0`, whose nonce derives from the
   * request. A wrong nonce installs nothing: it fails at execution, never here.
   */
  readonly enableNonce?: string;
}

/**
 * The effective enable nonce of a Kernel `0.3.3` account with no validation
 * installed since `initialize`, which sets `currentNonce` to 1: every
 * undeployed (counterfactual) account's.
 */
export const KERNEL_FRESH_ENABLE_NONCE = "1";

/**
 * The approval for an existing (imported) account with no chain reads: the
 * account's version and address come from the request, a Kernel `0.3.3`
 * nonce from the caller. Nothing is read, bound, or proven onchain here.
 */
export function prepareExistingAccountPermissionApprovalOffline(
  value: PrepareExistingAccountPermissionApprovalOfflineInput,
): Readonly<PreparedKernelPermissionApproval> {
  const input = exactInput(
    value,
    ["request", "chainId", ...(Object.hasOwn(value ?? {}, "enableNonce") ? ["enableNonce"] : [])],
    "Kernel existing-account offline approval",
    new WeakSet(),
  );
  const request = parsePermissionRequest(input.request);
  const account = request.logicalAccount;
  if (!isKernelExistingAccountProfile(account))
    return runtimeFail("kernel_runtime_unsupported", "the request names no existing account");
  if (typeof input.chainId !== "number") return inputInvalid("approval chain is invalid");
  if (account.kernelVersion === "0.4.0")
    return derivedApproval(request, input.chainId, account.address);
  const nonce = input.enableNonce ?? KERNEL_FRESH_ENABLE_NONCE;
  if (typeof nonce !== "string" || !/^[1-9][0-9]{0,9}$/u.test(nonce) || Number(nonce) > 0xffff_ffff)
    return inputInvalid("Kernel 0.3.3 enable nonce is invalid");
  const { ownerKey, sessionKey } = requestKeys(request);
  const runtime = createKernelRuntime({
    deployment: kernelDeployment({ chainId: input.chainId, kernelVersion: "0.3.3" }),
    operator: sessionOperator({
      key: sessionKey,
      policies: deriveSessionPolicyProfiles(request.policy),
    }),
    reads: NO_READS,
  });
  if (runtime.validation.kind !== "permission")
    return runtimeFail("kernel_runtime_binding_mismatch", "session runtime has no permission");
  const scope = Object.freeze({
    chainScope: "all" as const,
    account: account.address,
    nonce,
    permissionId: runtime.validation.permissionId,
    packages: runtime.packages,
  });
  const typedData = kernelV33PermissionEnableTypedData(scope);
  const approval = {
    nonce,
    typedData,
    digest: hashTypedData(typedData as Parameters<typeof hashTypedData>[0]),
  } as unknown as Readonly<ExistingAccountApproval>;
  return preparedApproval(request, ownerKey, existingSigningRequest(account, approval), (owner) =>
    approveKernelV33PermissionScope(owner, scope),
  );
}

export interface PrepareDerivedAccountPermissionApprovalInput {
  readonly request: Readonly<PermissionRequest>;
  /** Selects the deployment the permission packages derive from; the approval covers every chain. */
  readonly chainId: number;
  /**
   * The request's factory-derived account address, derived by the caller
   * offline (the OAAth registry does). It is the signed EIP-712
   * `verifyingContract`, so an approval for any other address installs
   * nothing on this account.
   */
  readonly account: `0x${string}`;
}

/**
 * The same approval `prepareKernelPermissionApproval` prepares for a
 * factory-derived Kernel `0.4.0` account, for a caller that already holds the
 * counterfactual address and has no chain reads: nothing is read, bound, or
 * proven onchain here. Existing accounts need `prepareKernelPermissionApproval`.
 */
export function prepareDerivedAccountPermissionApproval(
  value: PrepareDerivedAccountPermissionApprovalInput,
): Readonly<PreparedKernelPermissionApproval> {
  const input = exactInput(
    value,
    ["request", "chainId", "account"],
    "Kernel derived-account approval preparation",
    new WeakSet(),
  );
  const request = parsePermissionRequest(input.request);
  const account = request.logicalAccount;
  if (isKernelExistingAccountProfile(account) || account.factoryRoute !== "kernel_factory")
    return runtimeFail(
      "kernel_runtime_unsupported",
      "offline approval preparation requires a factory-derived Kernel 0.4.0 account",
    );
  if (typeof input.chainId !== "number") return inputInvalid("approval chain is invalid");
  return derivedApproval(
    request,
    input.chainId,
    inputAddress(input.account, "Kernel derived account"),
  );
}

/** The decision assembly every preparation shares once its signing request is fixed. */
function preparedApproval(
  request: Readonly<PermissionRequest>,
  ownerKey: Readonly<KeyProfile>,
  signingRequest: Readonly<Eip712OwnerSigningRequest>,
  approve: (owner: Readonly<KeyProfile>) => Promise<Readonly<KernelGrantApproval>>,
): Readonly<PreparedKernelPermissionApproval> {
  const requestHash = hashPermissionRequest(request);

  function requireDecisionTime(decidedAt: number): void {
    if (
      !Number.isSafeInteger(decidedAt) ||
      decidedAt < request.requestedAt ||
      decidedAt >= request.expiresAt ||
      (request.policy.validUntil !== null && decidedAt > request.policy.validUntil)
    ) {
      inputInvalid("approval decision is outside the request or policy lifetime");
    }
  }

  async function decide(owner: Readonly<KeyProfile>, decidedAt: number) {
    const installApproval = await approve(owner);
    return Object.freeze({
      version: OAATH_PERMISSION_DECISION_VERSION,
      kind: "approve" as const,
      requestId: request.requestId,
      requestHash,
      decidedAt,
      approvedPolicy: request.policy,
      capabilityHash: kernelGrantCapabilityHash(installApproval),
      installApproval,
    });
  }

  return Object.freeze({
    request,
    signingRequest,
    async sign(value: Readonly<KeyProfile>, decidedAt: number) {
      requireDecisionTime(decidedAt);
      const owner = captureKeyProfile(value);
      // Refuse another credential before it is prompted.
      if (owner.kind !== ownerKey.kind || owner.publicMaterial !== ownerKey.publicMaterial)
        return runtimeFail(
          "kernel_runtime_binding_mismatch",
          "approval owner key does not match the request's owner credential",
        );
      return decide(owner, decidedAt);
    },
  });
}
