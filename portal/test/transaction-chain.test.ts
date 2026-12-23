/**
 * The portal sends an owner transaction on a chain the wallet does not know
 * by adding it from the request's own metadata, exactly once, then switching.
 */
import { parseOwnerTransactionRequest } from "@oaath/protocol";
import { describe, expect, it } from "vitest";
import type { Eip1193Provider } from "../src/signers.js";
import { failure, sendOnChain } from "../src/TransactionReview.js";

const HASH = `0x${"7a".repeat(32)}`;
const base = {
  version: "oaath.owner-transaction-request/v1",
  chainId: 4242,
  from: `0x${"11".repeat(20)}`,
  to: `0x${"22".repeat(20)}`,
  value: "0",
  data: "0x",
};
const chain = {
  name: "Example Chain",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: ["https://rpc.example.org/"],
};

/** A wallet that does not know chain 4242 until it is added. */
function wallet(
  switchError: unknown = Object.assign(new Error("unrecognized chain"), { code: 4902 }),
) {
  const calls: { method: string; params?: unknown }[] = [];
  let known = false;
  const provider: Eip1193Provider = {
    async request(args) {
      calls.push(args);
      if (args.method === "wallet_switchEthereumChain" && !known) throw switchError;
      if (args.method === "wallet_addEthereumChain") known = true;
      return args.method === "eth_sendTransaction" ? HASH : null;
    },
  };
  return { provider, calls };
}

describe("sendOnChain", () => {
  it("adds an unknown chain once from the request's metadata, switches, then sends", async () => {
    const { provider, calls } = wallet();
    const request = parseOwnerTransactionRequest({ ...base, chain });
    expect(await sendOnChain(provider, request)).toBe(HASH);
    expect(calls.map((call) => call.method)).toEqual([
      "wallet_switchEthereumChain",
      "wallet_addEthereumChain",
      "wallet_switchEthereumChain",
      "eth_sendTransaction",
    ]);
    expect(calls[1]!.params).toEqual([
      {
        chainId: "0x1092",
        chainName: chain.name,
        nativeCurrency: chain.nativeCurrency,
        rpcUrls: chain.rpcUrls,
      },
    ]);
  });

  it("never adds a chain the request does not describe", async () => {
    const { provider, calls } = wallet();
    await expect(sendOnChain(provider, parseOwnerTransactionRequest(base))).rejects.toMatchObject({
      code: 4902,
    });
    expect(calls.map((call) => call.method)).toEqual(["wallet_switchEthereumChain"]);
  });

  it("adds an unknown chain when 4902 is nested inside wallet error wrappers", async () => {
    const wrappedErrors = [
      Object.assign(new Error("internal error"), {
        code: -32603,
        data: { originalError: { code: 4902 } },
      }),
      new Error("switch failed", { cause: { code: 4902 } }),
      { code: -32000, error: { code: 4902 } },
      { code: -32603, data: { originalError: { code: "4902" } } },
      { cause: { code: -32603, data: { originalError: { code: 4902 } } } },
    ];
    const request = parseOwnerTransactionRequest({ ...base, chain });
    for (const switchError of wrappedErrors) {
      const { provider, calls } = wallet(switchError);
      expect(await sendOnChain(provider, request)).toBe(HASH);
      expect(calls.map((call) => call.method)).toEqual([
        "wallet_switchEthereumChain",
        "wallet_addEthereumChain",
        "wallet_switchEthereumChain",
        "eth_sendTransaction",
      ]);
    }
  });

  it("does not treat Error.message text, outer 4001, cycles, or overly deep wrappers as 4902", async () => {
    const circular: Record<string, unknown> = { code: -32603 };
    circular.cause = circular;
    circular.data = { originalError: circular };

    const tooDeep = {
      cause: { cause: { cause: { cause: { cause: { code: 4902 } } } } },
    };
    const rejectedWrapping4902 = { code: 4001, cause: { code: 4902 } };
    const messageOnly = Object.assign(new Error("Unrecognized chain ID 4902"), { code: -32603 });

    const request = parseOwnerTransactionRequest({ ...base, chain });
    for (const switchError of [messageOnly, rejectedWrapping4902, circular, tooDeep]) {
      const { provider, calls } = wallet(switchError);
      await expect(sendOnChain(provider, request)).rejects.toBe(switchError);
      expect(calls.map((call) => call.method)).toEqual(["wallet_switchEthereumChain"]);
    }
  });

  it("never adds a chain for a nested 4902 when the request omits chain metadata", async () => {
    const nested = { code: -32603, data: { originalError: { code: 4902 } } };
    const { provider, calls } = wallet(nested);
    await expect(sendOnChain(provider, parseOwnerTransactionRequest(base))).rejects.toBe(nested);
    expect(calls.map((call) => call.method)).toEqual(["wallet_switchEthereumChain"]);
  });
});

describe("failure", () => {
  const UNKNOWN_NETWORK =
    "Your wallet doesn't know this network yet. Add it in your wallet, then try again.";
  const REJECTED = "The transaction was rejected in your wallet.";
  const GENERIC = "Something went wrong. Check your wallet before trying again.";

  it("maps nested 4902 and 4001 wallet error codes", () => {
    expect(failure({ code: -32603, data: { originalError: { code: 4902 } } })).toBe(
      UNKNOWN_NETWORK,
    );
    expect(failure(new Error("switch failed", { cause: { code: "4902" } }))).toBe(UNKNOWN_NETWORK);
    expect(failure({ code: -32603, cause: { code: 4001 } })).toBe(REJECTED);
    expect(failure({ error: { code: "4001" } })).toBe(REJECTED);
    expect(failure({ code: 4001, cause: { code: 4902 } })).toBe(REJECTED);
  });

  it("ignores Error.message prose, cycles, and wrappers past the depth limit", () => {
    const circular: Record<string, unknown> = { code: -32603 };
    circular.cause = circular;
    expect(failure(circular)).toBe(GENERIC);
    expect(failure(new Error("Unrecognized chain 4902"))).toBe(GENERIC);
    expect(failure(new Error("User rejected 4001"))).toBe(GENERIC);
    expect(failure({ cause: { cause: { cause: { cause: { cause: { code: 4902 } } } } } })).toBe(
      GENERIC,
    );
  });
});
