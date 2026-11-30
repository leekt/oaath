import { p256 } from "@noble/curves/nist.js";
import { OAATH_OWNER_CREDENTIAL_PROFILE_VERSION } from "@oaath/protocol";
import { IDBFactory } from "fake-indexeddb";
import { bytesToHex, hashTypedData, keccak256 } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createOAAth, type OaathWalletApprovalReview } from "../src/index.js";
import { KERNEL_ENTRY_POINT_V07, kernelV33Deployment } from "../src/kernel/deployment/v33.js";
import {
  KERNEL_P256_VERIFIER,
  KERNEL_P256_VERIFIER_RUNTIME_CODE_HASH,
  OAATH_KERNEL_V4_VALIDITY_POLICY,
  OAATH_KERNEL_V4_VALIDITY_POLICY_RUNTIME_CODE_HASH,
} from "../src/kernel/modules.js";
import { kernelKey } from "../src/kernel.js";

import { createMemoryOperationStoreAdapter } from "../src/persistence/memory/stores.js";
import { CALL_DATA, createChainFixture, permissionInput, TARGET } from "./support/browser.js";

const address = "0xc3a56de6dfc1dcef5113927ec09513918e8c44aa";
function fixture(verifier = false) {
  const account = privateKeyToAccount(generatePrivateKey());
  const deployment = kernelV33Deployment(143);
  const chain = createChainFixture({ chainId: 143 });
  const signTypedData = vi.fn(async (value: Parameters<typeof account.signTypedData>[0]) =>
    account.signTypedData(value),
  );
  const owner = { account, signMessage: vi.fn(account.signMessage), signTypedData };
  const read = vi.fn(async (request: { type: string; address?: string }) => {
    switch (request.type) {
      case "chain_id":
        return 143;
      case "code":
        return "0x6000";
      case "runtime_code_hash":
        if (verifier && request.address === KERNEL_P256_VERIFIER)
          return KERNEL_P256_VERIFIER_RUNTIME_CODE_HASH;
        return request.address === OAATH_KERNEL_V4_VALIDITY_POLICY
          ? OAATH_KERNEL_V4_VALIDITY_POLICY_RUNTIME_CODE_HASH
          : KERNEL_ENTRY_POINT_V07.runtimeCodeHash;
      case "kernel_account_implementation":
        return deployment.implementation;
      case "kernel_account_version":
        return "kernel.advanced.v0.3.3";
      case "kernel_account_entrypoint":
        return deployment.entryPoint.address;
      case "kernel_account_root_validator":
        return `0x01${deployment.ecdsaValidator.slice(2)}`;
      case "kernel_ecdsa_owner":
        return account.address.toLowerCase();
      case "kernel_v33_permission_nonce":
        return "1";
      default:
        throw new Error("unexpected read");
    }
  });
  const input = {
    approvals: { kind: "wallet" as const, owner },
    account: address as `0x${string}`,
    chains: [{ ...chain.capability, reads: { read } }],
    origin: "https://app.example",
  };
  return { input, owner, account, read, chain };
}

afterEach(() => vi.unstubAllGlobals());

const credentialId = "AAECAwQFBgcICQoLDA0ODw";
const passkeySession = Object.freeze({
  kind: "webauthn" as const,
  credential: {
    version: OAATH_OWNER_CREDENTIAL_PROFILE_VERSION,
    kind: "webauthn" as const,
    publicKey: bytesToHex(p256.getPublicKey(p256.utils.randomPrivateKey(), false)),
    authenticatorIdHash: keccak256("0x000102030405060708090a0b0c0d0e0f"),
  },
  credentialId,
  rpId: "app.example",
  origin: "https://app.example",
  authenticate: async () => {
    throw new Error("approval must not use the passkey");
  },
});

describe("local wallet realm", () => {
  it("applies rpcOptions to descriptor-based account detection", async () => {
    const { input, owner } = fixture();
    const methods: string[] = [];
    const realm = createOAAth({
      ...input,
      chains: {
        143: {
          transport: {
            async request({ method }) {
              methods.push(method);
              return "0x8f";
            },
          },
        },
      },
      rpcOptions: { maxRequests: 1 },
      stores: { kind: "memory" },
    });
    try {
      await expect(realm.connect()).rejects.toMatchObject({
        code: "oaath_client_internal",
        source: "kernel_runtime_read_unavailable",
      });
      expect(methods).toEqual(["eth_chainId"]);
      expect(owner.signTypedData).not.toHaveBeenCalled();
    } finally {
      await realm.close();
    }
  });

  it("does not create a Grant after a rejected wallet prompt or sign again automatically", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, owner, chain } = fixture();
    const rejection = { code: 4001, message: "User rejected" };
    owner.signTypedData.mockRejectedValueOnce(rejection);
    const realm = createOAAth(input);
    const connection = await realm.connect();
    const error = await connection
      .requestPermission(permissionInput())
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "oaath_client_decision_unavailable" });
    expect((error as Error).cause).toBe(rejection);
    expect(await connection.resume()).toBeNull();
    expect(owner.signTypedData).toHaveBeenCalledTimes(1);
    expect(owner.signMessage).not.toHaveBeenCalled();
    expect(chain.sends).toHaveLength(0);
    await realm.close();
  });

  it("keeps an owner key's wallet rejection as cause through the client error", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, account, chain } = fixture();
    const rejection = { code: 4001, message: "User rejected" };
    const signMessage = vi.fn(async () => {
      throw rejection;
    });
    const owner = kernelKey({
      wallet: { account: { address: account.address }, signMessage },
      validator: kernelV33Deployment(143).ecdsaValidator,
    });
    const realm = createOAAth({ ...input, approvals: { kind: "wallet" as const, owner } });
    const connection = await realm.connect();
    const error = await connection
      .requestPermission(permissionInput())
      .catch((caught: unknown) => caught);
    expect(error).toMatchObject({
      code: "oaath_client_signing_failed",
      source: "kernel_runtime_signing_failed",
    });
    expect((error as Error).cause).toBe(rejection);
    expect(signMessage).toHaveBeenCalledTimes(1);
    expect(chain.sends).toHaveLength(0);
    await realm.close();
  });

  it("refuses a signature from another wallet without activating the Grant", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, owner } = fixture();
    const other = privateKeyToAccount(generatePrivateKey());
    owner.signTypedData.mockImplementation((typedData) => other.signTypedData(typedData));
    const realm = createOAAth(input);
    const connection = await realm.connect();
    await expect(connection.requestPermission(permissionInput())).rejects.toMatchObject({
      code: "oaath_client_signing_failed",
    });
    expect(owner.signTypedData).toHaveBeenCalledTimes(1);
    expect(await connection.resume()).toBeNull();
    await realm.close();
  });

  it("checks the actual account owner before asking the wallet to approve", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, owner, read } = fixture();
    const original = read.getMockImplementation()!;
    read.mockImplementation((request) =>
      request.type === "kernel_ecdsa_owner"
        ? Promise.resolve("0x1111111111111111111111111111111111111111")
        : original(request),
    );
    const realm = createOAAth(input);
    await expect(
      (await realm.connect()).requestPermission(permissionInput()),
    ).rejects.toBeDefined();
    expect(owner.signTypedData).not.toHaveBeenCalled();
    await realm.close();
  });

  it("reads a ready chain while a slow chain keeps the combined connection pending", async () => {
    const { input, read } = fixture();
    let release!: () => void;
    const slowChain = new Promise<void>((resolve) => {
      release = resolve;
    });
    let ready = false;
    let connected = false;
    const chains = [143, 480].map((chainId) => ({
      ...input.chains[0]!,
      chainId,
      reads: {
        async read(request: Parameters<typeof read>[0]) {
          expect(request.type).toBe("kernel_account_implementation");
          if (chainId === 143) await slowChain;
          const result = await read(request);
          if (chainId === 480) ready = true;
          return result;
        },
      },
    }));
    const realm = createOAAth({ ...input, chains, stores: { kind: "memory" } });
    const connection = realm.connect().then(() => {
      connected = true;
    });
    try {
      await vi.waitFor(() => expect(ready).toBe(true));
      expect(connected).toBe(false);
    } finally {
      release();
      await connection;
      await realm.close();
    }
    expect(connected).toBe(true);
  });

  it("refuses mismatched all-chain nonces before prompting", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, owner, read } = fixture();
    const second = {
      ...input.chains[0]!,
      chainId: 480,
      reads: {
        read: async (request: Parameters<typeof read>[0]) =>
          request.type === "chain_id"
            ? 480
            : request.type === "kernel_v33_permission_nonce"
              ? "2"
              : read(request),
      },
    };
    const realm = createOAAth({ ...input, chains: [...input.chains, second] });
    await expect(
      (await realm.connect()).requestPermission(permissionInput()),
    ).rejects.toMatchObject({ code: "oaath_client_state_conflict" });
    expect(owner.signTypedData).not.toHaveBeenCalled();
    await realm.close();
  });

  it("lets the application cancel policy display before any wallet signature", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const { input, owner } = fixture();
    const realm = createOAAth({
      ...input,
      approvals: {
        ...input.approvals,
        onApproval: async () => {
          throw new Error("cancelled");
        },
      },
    });
    const connection = await realm.connect();
    await expect(connection.requestPermission(permissionInput())).rejects.toMatchObject({
      code: "oaath_client_decision_unavailable",
    });
    expect(owner.signTypedData).not.toHaveBeenCalled();
    expect(await connection.resume()).toBeNull();
    await realm.close();
  });

  it("refuses an unsupported session kind before opening storage", () => {
    const { input } = fixture();
    expect(() => createOAAth({ ...input, session: { kind: "p256" } } as never)).toThrowError(
      expect.objectContaining({ code: "oaath_client_input_invalid" }),
    );
  });

  it("refuses remote session custody under wallet approvals before opening storage", () => {
    const { input } = fixture();
    expect(() =>
      createOAAth({ ...input, session: { custody: "application-backend" } }),
    ).toThrowError(
      expect.objectContaining({
        code: "oaath_client_capability_unsupported",
        source: "session_custody_unsupported",
      }),
    );
  });

  it.each([false, true])(
    "binds a caller-supplied passkey session only where its verifier exists (%s)",
    async (verifier) => {
      vi.stubGlobal("indexedDB", new IDBFactory());
      const { input, owner } = fixture(verifier);
      const onApproval = vi.fn(async () => undefined);
      const open = () =>
        createOAAth({
          ...input,
          session: passkeySession,
          approvals: { ...input.approvals, onApproval },
        });
      let realm = open();
      const request = (await realm.connect()).requestPermission(permissionInput());
      if (!verifier) {
        // Fail closed before the owner reviews or signs anything.
        await expect(request).rejects.toMatchObject({
          code: "oaath_client_capability_unsupported",
        });
        expect(onApproval).not.toHaveBeenCalled();
        expect(owner.signTypedData).not.toHaveBeenCalled();
        await realm.close();
        return;
      }
      expect((await request).state).toBe("active");
      expect(realm.binding.operatorCredential).toMatchObject({
        kind: "webauthn",
        publicKey: passkeySession.credential.publicKey,
      });
      const identity = realm.binding;
      await realm.close();
      realm = open();
      expect((await (await realm.connect()).resume())?.state).toBe("active");
      expect(realm.binding).toEqual(identity);
      expect(owner.signTypedData).toHaveBeenCalledTimes(1);
      await realm.close();
    },
  );

  it("approves once, shows the bound policy, and restores the same Grant without any issuer fetch", async () => {
    vi.stubGlobal("indexedDB", new IDBFactory());
    const fetch = vi.fn(() => {
      throw new Error("no issuer is allowed");
    });
    vi.stubGlobal("fetch", fetch);
    const { input, owner } = fixture();
    const onApproval = vi.fn(async (_review: Readonly<OaathWalletApprovalReview>) => undefined);
    let realm = createOAAth({ ...input, approvals: { ...input.approvals, onApproval } });
    let connection = await realm.connect();
    const grant = await connection.requestPermission(permissionInput());
    const identity = realm.binding;
    expect(grant.state).toBe("active");
    expect(owner.signTypedData).toHaveBeenCalledTimes(1);
    expect(owner.signMessage).not.toHaveBeenCalled();
    expect(onApproval).toHaveBeenCalledOnce();
    const review = onApproval.mock.calls[0];
    if (!review) throw new Error("missing review");
    expect(review[0].policy.perChainOperationLimit).toEqual({ count: 10, intervalSeconds: null });
    expect(hashTypedData(review[0].typedData)).toBe(
      hashTypedData(owner.signTypedData.mock.calls[0]![0]),
    );
    await realm.close();
    realm = createOAAth(input);
    connection = await realm.connect();
    const resumed = await connection.resume();
    expect(resumed?.state).toBe("active");
    expect(realm.binding).toEqual(identity);
    expect(owner.signTypedData).toHaveBeenCalledTimes(1);
    expect(fetch).not.toHaveBeenCalled();
    await realm.close();
  });

  it('runs wallet approvals and a sent operation outside a browser on stores: { kind: "memory" }', async () => {
    vi.stubGlobal("indexedDB", undefined);
    const { input, chain } = fixture();
    const realm = createOAAth({ ...input, stores: { kind: "memory" } });
    const grant = await (await realm.connect()).requestPermission(permissionInput());
    expect(grant.state).toBe("active");
    const operation = await grant.sendCalls({
      chain: 143,
      calls: [{ target: TARGET, value: "0", data: CALL_DATA }],
    });
    expect((await operation.wait()).status).toBe("finalized");
    expect(chain.sends).toHaveLength(1);
    await realm.close();
  });

  it("journals operations in an override adapter and closes it with the realm", async () => {
    vi.stubGlobal("indexedDB", undefined);
    const { input } = fixture();
    const journal = createMemoryOperationStoreAdapter();
    const operations = {
      ...journal,
      compareAndSwap: vi.fn(journal.compareAndSwap),
      close: vi.fn(journal.close),
    };
    const realm = createOAAth({ ...input, stores: { kind: "memory", operations } });
    const grant = await (await realm.connect()).requestPermission(permissionInput());
    const operation = await grant.sendCalls({
      chain: 143,
      calls: [{ target: TARGET, value: "0", data: CALL_DATA }],
    });
    const journaled = operations.compareAndSwap.mock.calls.map(([write]) =>
      JSON.stringify(write, (_key, value) => (typeof value === "bigint" ? `${value}` : value)),
    );
    expect(journaled.some((write) => write.includes(operation.id))).toBe(true);
    await realm.close();
    expect(operations.close).toHaveBeenCalledOnce();
  });

  it("restores a Grant from a named IndexedDB backend after recreating every instance", async () => {
    vi.stubGlobal("indexedDB", undefined);
    const factory = new IDBFactory();
    const { input } = fixture();
    const open = (name: string) =>
      createOAAth({ ...input, stores: { kind: "indexeddb", factory, name } });
    let realm = open("oaath-a");
    expect((await (await realm.connect()).requestPermission(permissionInput())).state).toBe(
      "active",
    );
    const identity = realm.binding;
    await realm.close();
    realm = open("oaath-a");
    expect((await (await realm.connect()).resume())?.state).toBe("active");
    expect(realm.binding).toEqual(identity);
    await realm.close();
    realm = open("oaath-b");
    expect(await (await realm.connect()).resume()).toBeNull();
    await realm.close();
  });

  it("refuses an unknown stores backend or a store it does not own", () => {
    const { input } = fixture();
    for (const stores of [
      {},
      { kind: "sqlite" },
      { kind: "memory", name: "x" },
      { kind: "memory", relay: {} },
      { kind: "memory", operations: {} },
    ])
      expect(() => createOAAth({ ...input, stores } as never)).toThrowError(
        expect.objectContaining({ name: "OaathClientError" }),
      );
  });
});
