/**
 * One exact plain transaction an app asks the signer's own wallet to send:
 * a factory call with value, a contract creation, or an EntryPoint
 * `handleOps`. The portal shows every field, the wallet sends exactly it on
 * the request's chain, and the hash the wallet returns is the decision.
 * OAAth never sends; the relay releases the hash to the app once.
 *
 * @author taek <leekt216@gmail.com>
 */
import { type OwnerTransactionRequest, parseOwnerTransactionRequest } from "@oaath/protocol";
import { toHex } from "cetane/utils";
import { useEffect, useMemo, useRef, useState } from "react";
import { CHAINS, ether } from "./GrantReview.js";
import { Button as SchematicAction } from "./schematic/components";
import { findWallet } from "./session.js";
import { ChangeAccountButton } from "./shared.js";
import { type Eip1193Provider, type RememberedSigner, shortAddress } from "./signers.js";

class TransactionError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

const MAX_WALLET_ERROR_DEPTH = 4;
const NESTED_ERROR_KEYS = ["cause", "data", "originalError", "error"] as const;

/**
 * Extracts a structured EIP-1193 wallet code (`4001` or `4902`) from an error
 * or nested wallet wrappers, bounded in depth and guarded against cycles.
 * Never inspects `Error.message` or prose.
 */
function walletErrorCode(error: unknown): 4001 | 4902 | undefined {
  const seen = new WeakSet<object>();
  const queue: { value: unknown; depth: number }[] = [{ value: error, depth: 0 }];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current) continue;
    const { value, depth } = current;
    if (typeof value !== "object" || value === null || Array.isArray(value)) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    let code: unknown;
    try {
      code = (value as { code?: unknown }).code;
    } catch {
      continue;
    }
    if (code === 4001 || code === "4001") return 4001;
    if (code === 4902 || code === "4902") return 4902;
    if (depth >= MAX_WALLET_ERROR_DEPTH) continue;
    for (const key of NESTED_ERROR_KEYS) {
      let nested: unknown;
      try {
        nested = (value as Record<string, unknown>)[key];
      } catch {
        continue;
      }
      if (typeof nested === "object" && nested !== null) {
        queue.push({ value: nested, depth: depth + 1 });
      }
    }
  }
  return undefined;
}

export function failure(error: unknown): string {
  switch (error instanceof TransactionError ? error.code : walletErrorCode(error)) {
    case "request-invalid":
      return "This transaction request is malformed, so OAAth will not send it.";
    case "wrong-wallet":
      return "This transaction must be sent by another wallet. Sign in with the wallet it names.";
    case "wallet-account-mismatch":
      return "Switch your wallet to the address shown as the sender, then try again.";
    case "wallet-unavailable":
      return "Your wallet is not available in this browser. Open it and try again.";
    case "no-hash":
      return "Your wallet returned no transaction hash. Check your wallet before trying again.";
    case 4001:
      return "The transaction was rejected in your wallet.";
    case 4902:
      return "Your wallet doesn't know this network yet. Add it in your wallet, then try again.";
    default:
      return "Something went wrong. Check your wallet before trying again.";
  }
}

/** The exact request, sent by the wallet this signer is. */
function reviewed(relayed: unknown, signer: RememberedSigner): Readonly<OwnerTransactionRequest> {
  let request: Readonly<OwnerTransactionRequest>;
  try {
    request = parseOwnerTransactionRequest(relayed);
  } catch {
    throw new TransactionError("request-invalid");
  }
  if (signer.profile.kind !== "ecdsa" || signer.profile.address !== request.from)
    throw new TransactionError("wrong-wallet");
  return request;
}

/** Sends exactly `request` from the signer's wallet and answers its hash. */
async function send(request: Readonly<OwnerTransactionRequest>, signer: RememberedSigner) {
  let wallet: Awaited<ReturnType<typeof findWallet>>;
  try {
    wallet = await findWallet(signer.rdns);
  } catch {
    throw new TransactionError("wallet-unavailable");
  }
  const provider = wallet.provider;
  const accounts = await provider.request({ method: "eth_requestAccounts" });
  if (
    !Array.isArray(accounts) ||
    !accounts.some((entry) => entry?.toLowerCase?.() === request.from)
  )
    throw new TransactionError("wallet-account-mismatch");
  return sendOnChain(provider, request);
}

/**
 * Switches the wallet to the request's chain, adding it first from the
 * request's own metadata when the wallet does not know it (4902), then sends.
 */
export async function sendOnChain(
  provider: Eip1193Provider,
  request: Readonly<OwnerTransactionRequest>,
) {
  const chainId = toHex(request.chainId);
  const switchChain = () =>
    provider.request({ method: "wallet_switchEthereumChain", params: [{ chainId }] });
  try {
    await switchChain();
  } catch (error) {
    const chain = request.chain;
    if (walletErrorCode(error) !== 4902 || chain === undefined) throw error;
    await provider.request({
      method: "wallet_addEthereumChain",
      params: [
        {
          chainId,
          chainName: chain.name,
          nativeCurrency: chain.nativeCurrency,
          rpcUrls: chain.rpcUrls,
          ...(chain.blockExplorerUrls === undefined
            ? {}
            : { blockExplorerUrls: chain.blockExplorerUrls }),
        },
      ],
    });
    await switchChain();
  }
  const hash = await provider.request({
    method: "eth_sendTransaction",
    params: [
      {
        from: request.from,
        ...(request.to === null ? {} : { to: request.to }),
        value: toHex(BigInt(request.value)),
        data: request.data,
        chainId,
      },
    ],
  });
  if (typeof hash !== "string" || !/^0x[0-9a-fA-F]{64}$/u.test(hash))
    throw new TransactionError("no-hash");
  return hash.toLowerCase();
}

export function TransactionReview({
  clientName,
  request: relayed,
  signer,
  onApproved,
  onCancel,
  onChangeAccount,
}: {
  clientName: string;
  request: unknown;
  signer: RememberedSigner;
  onApproved: (transactionHash: string) => void;
  onCancel: () => void;
  onChangeAccount?: (() => void) | undefined;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const checked = useMemo(() => {
    try {
      return { request: reviewed(relayed, signer), error: null };
    } catch (cause) {
      return { request: null, error: failure(cause) };
    }
  }, [relayed, signer]);

  useEffect(() => heading.current?.focus(), []);

  async function approve() {
    if (!checked.request) return;
    setBusy(true);
    setError(null);
    try {
      onApproved(await send(checked.request, signer));
    } catch (cause) {
      setError(failure(cause));
      setBusy(false);
    }
  }

  const request = checked.request;
  const bytes = request ? (request.data.length - 2) / 2 : 0;
  return (
    <section aria-labelledby="transaction-heading">
      <h1 id="transaction-heading" ref={heading} tabIndex={-1}>
        Review and send transaction
      </h1>
      <p className="quiet">{clientName} asks your wallet to send this exact transaction itself.</p>
      {request && (
        <dl className="review">
          <dt>Chain</dt>
          <dd>
            {CHAINS[request.chainId] ??
              (request.chain
                ? `${request.chain.name} (chain ${request.chainId})`
                : `Chain ${request.chainId}`)}
          </dd>
          {request.chain && (
            <>
              <dt>Network RPC</dt>
              <dd className="mono">
                {request.chain.rpcUrls.map((url) => new URL(url).host).join(", ")}
              </dd>
            </>
          )}
          <dt>From</dt>
          <dd className="mono">{request.from}</dd>
          <dt>To</dt>
          <dd className="mono">{request.to ?? "New contract (contract creation)"}</dd>
          <dt>Sends</dt>
          <dd>{ether(request.value)}</dd>
          <dt>Data</dt>
          <dd>
            {bytes === 0 ? (
              "None"
            ) : (
              <>
                {bytes} bytes, {request.to === null ? "init code" : "first 4 bytes"}{" "}
                <span className="mono" title={request.data}>
                  {shortAddress(request.data.slice(0, 10))}
                </span>
              </>
            )}
          </dd>
        </dl>
      )}
      {request && (
        <p className="notice">
          Approving asks your wallet to send this one transaction from {shortAddress(request.from)}{" "}
          and pay its gas. It can't be undone once sent.
          {request.chain &&
            ` If your wallet doesn't know ${request.chain.name}, it will be asked to add it with the RPC shown above.`}
        </p>
      )}
      <div className="actions">
        <SchematicAction
          type="button"
          variant="primary"
          className="primary"
          disabled={!request || busy}
          onClick={approve}
        >
          Send from my wallet
        </SchematicAction>
        <ChangeAccountButton onChangeAccount={onChangeAccount} disabled={busy} />
      </div>
      {(error ?? checked.error) && (
        <p className="error" role="alert">
          {error ?? checked.error}
        </p>
      )}
      <SchematicAction
        type="button"
        variant="ghost"
        className="cancel"
        disabled={busy}
        onClick={onCancel}
      >
        Cancel and return to the app
      </SchematicAction>
    </section>
  );
}
