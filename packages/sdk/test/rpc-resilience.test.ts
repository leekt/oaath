import { describe, expect, it, vi } from "vitest";
import { rpcOwner } from "../src/cetane/rpc.js";

const endpoints = ["https://primary.test", "https://backup.test"];
const rpc = (id: number, result: unknown) => Response.json({ jsonrpc: "2.0", id, result });
const code = (id: number, code: number, data?: unknown) =>
  Response.json({ jsonrpc: "2.0", id, error: { code, message: "fixture-detail", data } });

describe("bounded RPC reads", () => {
  it.each([undefined, 25])(
    "hedges after the configured or default delay (%s) and aborts the slower request",
    async (hedgeDelayMs) => {
      vi.useFakeTimers();
      try {
        const started: string[] = [];
        const signals = new Map<string, AbortSignal>();
        const read = rpcOwner({
          ...(hedgeDelayMs === undefined ? {} : { hedgeDelayMs }),
          retry: { attempts: 1 },
          fetch: async (request) => {
            const host = new URL(request.url).hostname;
            const { id, method } = await request.json();
            if (method === "eth_chainId") return rpc(id, "0x8f");
            started.push(host);
            signals.set(host, request.signal);
            if (host === "backup.test") return rpc(id, "0x6000");
            return new Promise<Response>(() => {});
          },
        }).pool(endpoints, 143, ["eth_getCode"]);
        const pending = read("eth_getCode");
        await vi.advanceTimersByTimeAsync((hedgeDelayMs ?? 150) - 1);
        expect(started).toEqual(["primary.test"]);
        await vi.advanceTimersByTimeAsync(1);
        await expect(pending).resolves.toBe("0x6000");
        expect(started).toEqual(["primary.test", "backup.test"]);
        expect(signals.get("primary.test")?.aborted).toBe(true);
        expect(signals.get("backup.test")?.aborted).toBe(false);
        expect(vi.getTimerCount()).toBe(0);
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it("queues within one chain, cancels queued work, and serves another chain independently", async () => {
    let release!: () => void;
    let start!: () => void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    const started = new Promise<void>((resolve) => {
      start = resolve;
    });
    const requested: string[] = [];
    const stop = new AbortController();
    const owner = rpcOwner({
      maxConcurrency: 1,
      maxRequests: 3,
      fetch: async (request) => {
        const { id, params } = await request.json();
        requested.push(params[0]);
        if (params[0] === "held") {
          start();
          await hold;
        }
        return rpc(id, "0x6000");
      },
    });
    const chain = owner.pool(endpoints, 143, ["eth_getCode"], false);
    const other = owner.pool(endpoints, 1, ["eth_getCode"], false);
    const first = chain("eth_getCode", ["held"]);
    await started;
    const cancelled = chain("eth_getCode", ["cancelled"], true, { signal: stop.signal });
    const next = chain("eth_getCode", ["queued"]);
    try {
      await expect(other("eth_getCode", ["other-chain"])).resolves.toBe("0x6000");
      expect(requested).toEqual(["held", "other-chain"]);
      stop.abort();
      await expect(cancelled).rejects.toMatchObject({ code: "oaath_rpc_aborted" });
    } finally {
      release();
    }
    await expect(first).resolves.toBe("0x6000");
    await expect(next).resolves.toBe("0x6000");
    await expect(other("eth_getCode", ["over-budget"])).rejects.toMatchObject({
      code: "oaath_rpc_budget_exhausted",
    });
    expect(requested).toEqual(["held", "other-chain", "queued"]);
  });

  it("deprioritizes a failing endpoint and can use it again after cooldown", async () => {
    vi.useFakeTimers();
    try {
      const hosts: string[] = [];
      let healthy = false;
      const read = rpcOwner({
        retry: { attempts: 1 },
        fetch: async (request) => {
          const { id } = await request.json();
          const host = new URL(request.url).hostname;
          hosts.push(host);
          return host === "primary.test" && !healthy
            ? new Response(null, { status: 503 })
            : rpc(id, "0x8f");
        },
      }).pool(endpoints, 143, ["eth_chainId"]);
      await expect(read("eth_chainId")).resolves.toBe("0x8f");
      await expect(read("eth_chainId")).resolves.toBe("0x8f");
      expect(hosts).toEqual(["primary.test", "backup.test", "backup.test"]);
      healthy = true;
      vi.setSystemTime(Date.now() + 60_000);
      await expect(read("eth_chainId")).resolves.toBe("0x8f");
      expect(hosts.at(-1)).toBe("primary.test");
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([401, 403, 408, 429, 503, -32000, -32005, -32016, -32603, -32601])(
    "fails over %s and tries every configured endpoint even with one attempt configured",
    async (failure) => {
      const hosts: string[] = [];
      const read = rpcOwner({
        retry: { attempts: 1 },
        fetch: async (request) => {
          const { id, method } = await request.json();
          const host = new URL(request.url).hostname;
          if (method === "eth_chainId") return rpc(id, host === "wrong.test" ? "0x1" : "0x8f");
          hosts.push(host);
          if (host === "backup.test") return rpc(id, "0x6000");
          return failure > 0 ? new Response(null, { status: failure }) : code(id, failure);
        },
      }).pool(["https://wrong.test", ...endpoints], 143, ["eth_getCode"]);
      await expect(read("eth_getCode")).resolves.toBe("0x6000");
      expect(hosts).toEqual(["primary.test", "backup.test"]);
    },
  );

  it("preserves a contract revert and redacts URL and provider details from the attempt summary", async () => {
    const seen: string[] = [];
    const read = rpcOwner({
      fetch: async (request) => {
        const { id } = await request.json();
        seen.push(new URL(request.url).hostname);
        return code(id, -32000, { originalError: { data: "0x08c379a0" } });
      },
    }).pool(
      ["https://primary.test/fixture-path?tag=fixture-query", ...endpoints.slice(1)],
      143,
      ["eth_call"],
      false,
      { "x-fixture": "fixture-header" },
    );
    const error = await read("eth_call").catch((error: unknown) => error);
    expect(error).toMatchObject({
      code: "oaath_rpc_rejected",
      attempts: [{ host: "primary.test", code: "oaath_rpc_rejected", rpcCode: -32000 }],
    });
    expect(`${String(error)} ${JSON.stringify(error)}`).not.toMatch(/fixture-|08c379a0/u);
    expect(seen).toEqual(["primary.test"]);
  });
});
