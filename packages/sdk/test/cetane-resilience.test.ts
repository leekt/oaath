import { encodeAbiParameters, encodeEventTopics } from "viem";
import { entryPoint07Abi } from "viem/account-abstraction";
import { describe, expect, it } from "vitest";
import { createCetaneChainPorts } from "../src/cetane.js";
import { prepareUserOperation } from "../src/kernel.js";
import { KERNEL_V4_ENTRY_POINT_V09 as entryPoint } from "../src/kernel-v4.js";

const sender = `0x${"11".repeat(20)}` as const;
const blockHash = `0x${"22".repeat(32)}` as const;
const transactionHash = `0x${"33".repeat(32)}` as const;
const zero = `0x${"00".repeat(20)}` as const;
const prepared = prepareUserOperation({
  kind: "execution",
  grantId: "test",
  chainId: 143,
  entryPoint: { version: "0.9", address: entryPoint },
  userOperation: {
    sender,
    nonce: "7",
    callData: "0x",
    factory: null,
    paymaster: null,
    callGasLimit: "100000",
    verificationGasLimit: "200000",
    preVerificationGas: "50000",
    maxFeePerGas: "100",
    maxPriorityFeePerGas: "1",
  },
});
const rpc = (id: number, result: unknown) => Response.json({ jsonrpc: "2.0", id, result });
const publicRpcUrls = ["https://public.test"];
const bundlerUrls = ["https://bundler-a.test", "https://bundler-b.test"];
const receiptRequest = {
  type: "user_operation_receipt" as const,
  chainId: 143,
  userOperationHash: prepared.userOperationHash,
  binding: { entryPoint, account: sender, nonce: "7" },
};

describe("multiple ERC-4337 endpoints", () => {
  it("tries an alternate paymaster without changing the service identity", async () => {
    const hosts: string[] = [];
    const [chain] = createCetaneChainPorts(
      { 143: { publicRpcUrls, paymasterUrls: ["https://pm-a.test", "https://pm-b.test"] } },
      {
        fetch: async (request) => {
          const { id, method } = await request.json();
          expect(method).toBe("pm_getPaymasterStubData");
          const host = new URL(request.url).hostname;
          hosts.push(host);
          return host === "pm-a.test"
            ? new Response(null, { status: 429 })
            : rpc(id, { paymaster: zero });
        },
      },
    );
    const sponsorship = chain!.sponsorship;
    if (sponsorship?.kind !== "erc7677") throw new Error("missing paymaster");
    expect(sponsorship.url).toBe("https://pm-a.test");
    await expect(
      sponsorship.request({ method: "pm_getPaymasterStubData", params: [] } as never),
    ).resolves.toEqual({ paymaster: zero });
    expect(hosts).toEqual(["pm-a.test", "pm-b.test"]);
  });

  it.each(["rejection", "timeout", "network", "server", "non-json", "internal-error"])(
    "only tries the next bundler after a conclusive rejection (%s)",
    async (answer) => {
      const attempts: { host: string; params: unknown }[] = [];
      const [chain] = createCetaneChainPorts(
        { 143: { publicRpcUrls, bundlerUrls } },
        {
          timeoutMs: 40,
          fetch: async (request) => {
            const host = new URL(request.url).hostname;
            const { id, method, params } = await request.json();
            if (method === "eth_chainId") return rpc(id, "0x8f");
            expect(method).toBe("eth_sendUserOperation");
            attempts.push({ host, params });
            if (host === "bundler-b.test") return rpc(id, prepared.userOperationHash);
            if (answer === "timeout") return new Promise<Response>(() => {});
            if (answer === "network") throw new Error("fixture network error");
            if (answer === "non-json") return new Response("unexpected response");
            return Response.json(
              {
                jsonrpc: "2.0",
                id,
                error: { code: answer === "internal-error" ? -32603 : -32500, message: "fixture" },
              },
              { status: answer === "server" ? 503 : 200 },
            );
          },
        },
      );
      const session = (await chain!.submission.open({
        prepared,
        signature: "0x01",
        route: "erc4337-bundler",
        feePayer: null,
      })) as { send(): Promise<unknown>; close(): Promise<void> };
      const first = session.send();
      expect(session.send()).toBe(first);
      if (answer === "rejection") {
        await expect(first).resolves.toMatchObject({
          userOperationHash: prepared.userOperationHash,
        });
        expect(attempts.map(({ host }) => host)).toEqual(["bundler-a.test", "bundler-b.test"]);
        expect(attempts[1]?.params).toEqual(attempts[0]?.params);
      } else {
        await expect(first).rejects.toMatchObject({ name: "OaathRpcError" });
        expect(attempts.map(({ host }) => host)).toEqual(["bundler-a.test"]);
      }
      await session.close();
    },
  );

  it("continues probe, estimation, and receipt reads past unusable results", async () => {
    const methods: string[] = [];
    const [chain] = createCetaneChainPorts(
      { 143: { publicRpcUrls, bundlerUrls, paymasterUrls: ["https://paymaster.test"] } },
      {
        retry: { attempts: 1 },
        fetch: async (request) => {
          const host = new URL(request.url).hostname;
          const { id, method } = await request.json();
          if (method === "eth_chainId") return rpc(id, "0x8f");
          methods.push(`${host}:${method}`);
          if (host === "bundler-a.test") return rpc(id, false);
          if (method === "eth_supportedEntryPoints") return rpc(id, [entryPoint]);
          if (method === "eth_estimateUserOperationGas")
            return rpc(id, {
              callGasLimit: "0x1",
              verificationGasLimit: "0x2",
              preVerificationGas: "0x3",
            });
          expect(method).toBe("eth_getUserOperationReceipt");
          return rpc(id, null);
        },
      },
    );
    const route = chain!.routes?.[0];
    const sponsorship = chain!.sponsorship;
    if (route?.kind !== "erc4337-bundler" || sponsorship?.kind !== "erc7677")
      throw new Error("missing configured services");
    const results = await Promise.all([
      route.bundler.probe({ chainId: 143, entryPoint }),
      sponsorship.estimate({ prepared, userOperation: {} } as never),
      chain!.observation.read(receiptRequest),
    ]);
    expect(results).toEqual([
      { accepting: true, chainId: 143, supportedEntryPoints: [entryPoint] },
      { callGasLimit: "1", verificationGasLimit: "2", preVerificationGas: "3" },
      null,
    ]);
    expect(methods).toHaveLength(6);
  });
});

describe("public receipt lookup", () => {
  it.each([
    "no-bundler",
    "unavailable",
    "timed-out-bundler",
    "empty",
    "unreadable",
    "wrong-nonce",
    "wrong-hash",
    "wrong-block",
  ])("binds a bounded EntryPoint log lookup to the operation (%s)", async (scenario) => {
    const log = {
      address: entryPoint,
      topics: encodeEventTopics({
        abi: entryPoint07Abi,
        eventName: "UserOperationEvent",
        args: {
          userOpHash: scenario === "wrong-hash" ? blockHash : prepared.userOperationHash,
          sender,
          paymaster: zero,
        },
      }),
      data: encodeAbiParameters(
        [{ type: "uint256" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }],
        [scenario === "wrong-nonce" ? 8n : 7n, true, 9n, 10n],
      ),
      removed: false,
      blockHash,
      transactionHash,
      blockNumber: scenario === "wrong-block" ? "0x1" : "0x1388",
    };
    const [chain] = createCetaneChainPorts(
      {
        143:
          scenario === "unavailable" || scenario === "timed-out-bundler"
            ? { publicRpcUrls, bundlerUrls }
            : { publicRpcUrls },
      },
      {
        retry: { attempts: 1 },
        timeoutMs: 40,
        fetch: async (request) => {
          const { id, method, params } = await request.json();
          if (method === "eth_chainId") return rpc(id, "0x8f");
          if (method === "eth_getUserOperationReceipt") {
            if (scenario === "timed-out-bundler") return new Promise<Response>(() => {});
            return new Response(null, { status: 503 });
          }
          expect(new URL(request.url).hostname).toBe("public.test");
          if (method === "eth_blockNumber") return rpc(id, "0x1388");
          expect(method).toBe("eth_getLogs");
          expect(params).toEqual([
            {
              address: entryPoint,
              topics: [log.topics[0], prepared.userOperationHash],
              fromBlock: "0xfa1",
              toBlock: "0x1388",
            },
          ]);
          if (scenario === "unreadable") return new Response(null, { status: 403 });
          return rpc(id, scenario === "empty" ? [] : [log]);
        },
      },
    );
    const result = chain!.observation.read(receiptRequest);
    if (scenario === "empty") await expect(result).resolves.toBeNull();
    else if (scenario === "unreadable")
      await expect(result).rejects.toMatchObject({ code: "oaath_rpc_unavailable" });
    else if (scenario.startsWith("wrong-"))
      await expect(result).rejects.toMatchObject({ code: "oaath_rpc_evidence_invalid" });
    else
      await expect(result).resolves.toMatchObject({
        sender,
        entryPoint,
        nonce: "0x7",
        transactionHash,
        blockHash,
        blockNumber: "0x1388",
      });
  });

  it("uses a custom public transport under the chain check and request budget", async () => {
    const calls: string[] = [];
    const transport = {
      async request({ method }: { method: string }) {
        calls.push(method);
        return method === "eth_chainId" ? "0x8f" : "0x6000";
      },
    };
    const chains = { 143: { transport } };
    const options = {
      maxRequests: 2,
      fetch: async () => {
        throw new Error("unexpected HTTP");
      },
    };
    const [chain] = createCetaneChainPorts(chains, options);
    const read = () => chain!.reads.read({ type: "code", chainId: 143, address: sender });
    await expect(read()).resolves.toBe("0x6000");
    await expect(read()).rejects.toMatchObject({ code: "oaath_rpc_budget_exhausted" });
    expect(calls).toEqual(["eth_chainId", "eth_getCode"]);
  });
});
