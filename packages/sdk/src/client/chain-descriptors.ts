/**
 * The chain port implementation is an optional setting. Plain per-chain
 * descriptors build the default Cetane ports; an array of chain capabilities is
 * the explicit override and passes through untouched.
 *
 * @author taek <leekt216@gmail.com>
 */
import {
  type CetaneChainPortConfiguration,
  createCetaneChainPorts,
} from "../cetane/chain-ports.js";
import { type CetaneChainPortOptions, OaathRpcError } from "../cetane/rpc.js";
import { clientFail } from "./errors.js";

/** One chain's public RPC and ERC-4337 endpoints, keyed by chain ID. */
export type OaathChainDescriptor = CetaneChainPortConfiguration;

/** Plain descriptors, or custom chain capabilities as the explicit override. */
export type OaathChains<Capability> =
  | readonly Readonly<Capability>[]
  | Readonly<Record<number, Readonly<OaathChainDescriptor>>>;

export interface OaathDefaultChainPortOptions {
  /** Request limits, deadlines, and hedging for the default descriptor-based chain ports. */
  readonly rpcOptions?: Readonly<CetaneChainPortOptions>;
}

/**
 * Replaces plain `chains` descriptors with the default Cetane ports. Building
 * them makes no request; each configuration owns its own request budget.
 */
export function withDefaultChainPorts(
  configuration: unknown,
  record: Readonly<Record<string, unknown>>,
): unknown {
  if (!Object.hasOwn(record, "chains")) return configuration;
  const { rpcOptions, ...realm } = record;
  if (Array.isArray(realm.chains))
    return Object.hasOwn(record, "rpcOptions") ? realm : configuration;
  try {
    return {
      ...realm,
      chains: createCetaneChainPorts(realm.chains as never, rpcOptions as CetaneChainPortOptions),
    };
  } catch (error) {
    if (error instanceof OaathRpcError) {
      return clientFail("oaath_client_input_invalid", "chain descriptors are invalid", error.code);
    }
    throw error;
  }
}
