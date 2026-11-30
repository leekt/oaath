import {
  captureDenseArray,
  captureRecord,
  captureValidationGasDiagnostic,
  classifyUserOperationError,
  entryPointAbi,
  OAATH_CONCLUSIVE_BUNDLER_REJECTION_CODES,
  OaathUserOperationError,
  type UserOperationFailureStage,
  type ValidationGasDiagnostic,
  validationGasDiagnosticMessage,
} from "@oaath/protocol";
import { decodeErrorResult, encodeErrorResult } from "cetane/utils";

export type OaathRpcErrorCode =
  | "oaath_rpc_config_invalid"
  | "oaath_rpc_bundler_unavailable"
  | "oaath_rpc_aborted"
  | "oaath_rpc_unavailable"
  | "oaath_rpc_rejected"
  | "oaath_rpc_wrong_chain"
  | "oaath_rpc_evidence_invalid"
  | "oaath_rpc_budget_exhausted";

export interface OaathRpcAttempt {
  readonly host: string | null;
  readonly code: OaathRpcErrorCode;
  readonly rpcCode: number | null;
  readonly httpStatus: number | null;
}

/** RPC failures expose endpoint hostnames and structured codes only. */
export class OaathRpcError extends Error {
  readonly code: OaathRpcErrorCode;
  readonly rpcCode: number | null;
  readonly failure?: Readonly<OaathUserOperationError>;
  readonly diagnostic: Readonly<ValidationGasDiagnostic> | null;
  readonly attempts: readonly Readonly<OaathRpcAttempt>[] = Object.freeze([]);
  constructor(
    code: OaathRpcErrorCode,
    rpcCode: number | null = null,
    diagnostic: Readonly<ValidationGasDiagnostic> | null = null,
    options?: ErrorOptions,
  ) {
    const captured = captureValidationGasDiagnostic(diagnostic);
    super(captured === null ? code : validationGasDiagnosticMessage(captured), options);
    this.name = "OaathRpcError";
    this.code = code;
    this.rpcCode = rpcCode;
    this.diagnostic = captured;
  }
}

function validationDiagnostic(
  method: string,
  params: readonly unknown[],
  data: unknown,
): Readonly<ValidationGasDiagnostic> | null {
  if (method !== "eth_estimateUserOperationGas" && method !== "eth_sendUserOperation") return null;
  try {
    if (typeof data !== "string" || !/^0x(?:[0-9a-f]{2})+$/iu.test(data)) return null;
    const decoded = decodeErrorResult({ abi: entryPointAbi, data: data as `0x${string}` });
    if (
      decoded.errorName !== "FailedOpWithRevert" ||
      decoded.args[0] !== 0n ||
      decoded.args[1] !== "AA23 reverted" ||
      decoded.args[2] !== "0x"
    )
      return null;
    return captureValidationGasDiagnostic({
      kind: "validation_gas_likely_insufficient",
      verificationGasLimit: quantity(object(params[0]).verificationGasLimit).toString(),
    });
  } catch {
    return null;
  }
}

// This marker belongs to one captured estimation response. Diagnostic text and
// publicly constructed errors cannot manufacture pre-submission evidence.
const accountValidationRejections = new WeakSet<OaathRpcError>();
export function isAccountValidationRejection(error: unknown): boolean {
  return error instanceof OaathRpcError && accountValidationRejections.has(error);
}

function accountValidationReverted(data: unknown): boolean {
  try {
    if (typeof data !== "string" || !/^0x(?:[0-9a-f]{2})+$/iu.test(data)) return false;
    const decoded = decodeErrorResult({ abi: entryPointAbi, data: data as `0x${string}` });
    // The ABI-encoded EntryPoint error identifies account validation. Arbitrary
    // RPC prose, other operation indices and signature placeholders do not.
    return (
      decoded.errorName === "FailedOpWithRevert" &&
      decoded.args[0] === 0n &&
      decoded.args[1] === "AA23 reverted" &&
      encodeErrorResult({
        abi: entryPointAbi,
        errorName: decoded.errorName,
        args: decoded.args,
      }).toLowerCase() === data.toLowerCase()
    );
  } catch {
    return false;
  }
}

// Marks only a conclusive JSON-RPC refusal of eth_sendUserOperation,
// captured from the wire by this owner. Transport failures, timeouts,
// malformed bodies and caller-created errors never carry it. Cetane 0.0.7's
// conclusive SubmissionRejectedError is produced only inside its own ERC-4337
// execution `submit` (its marker is not exported); OAAth signs and sends a
// Kernel-prepared operation through this owner, so it keeps this adapter.
const submissionRejections = new WeakSet<OaathRpcError>();
/** True only when the bundler conclusively refused acceptance on the wire. */
export function isSubmissionRejection(error: unknown): error is OaathRpcError {
  return error instanceof OaathRpcError && submissionRejections.has(error);
}

const transient = new WeakSet<OaathRpcError>();
const httpStatuses = new WeakMap<OaathRpcError, number>();
function unavailable(status?: number): OaathRpcError {
  const error = new OaathRpcError("oaath_rpc_unavailable");
  if (status !== undefined) httpStatuses.set(error, status);
  transient.add(error);
  return error;
}

export function isRpcUnavailable(error: unknown): boolean {
  return error instanceof OaathRpcError && (transient.has(error) || error.rpcCode === -32601);
}

function copyRpcError(
  error: OaathRpcError,
  attempts = error.attempts,
  stage?: UserOperationFailureStage,
  code = error.code,
): OaathRpcError {
  const copy = new OaathRpcError(
    code,
    error.rpcCode,
    error.diagnostic,
    error.cause === undefined ? undefined : { cause: error.cause },
  );
  const failure = error.failure ?? (stage && classifyUserOperationError({ stage, error }));
  if (failure) Object.defineProperty(copy, "failure", { value: failure, enumerable: true });
  Object.defineProperty(copy, "attempts", { value: attempts, enumerable: true });
  if (accountValidationRejections.has(error)) accountValidationRejections.add(copy);
  if (submissionRejections.has(error)) submissionRejections.add(copy);
  if (transient.has(error)) transient.add(copy);
  return copy;
}
export function unavailableRead(error: OaathRpcError): OaathRpcError {
  return copyRpcError(error, error.attempts, undefined, "oaath_rpc_unavailable");
}
export function invalid(): never {
  throw new OaathRpcError("oaath_rpc_config_invalid");
}
export function evidence(): never {
  const error = new OaathRpcError("oaath_rpc_evidence_invalid");
  transient.add(error);
  throw error;
}
export function record(
  value: unknown,
  keys?: readonly string[],
): Readonly<Record<string, unknown>> {
  const result = captureRecord(value, "RPC configuration", new WeakSet(), invalid);
  if (keys && Object.keys(result).some((key) => !keys.includes(key))) invalid();
  return result;
}
export function integer(value: unknown, fallback: number, maximum: number, minimum = 1): number {
  if (value === undefined) return fallback;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  )
    invalid();
  return value;
}
export function url(value: unknown): string {
  if (typeof value !== "string") return invalid();
  try {
    const parsed = new URL(value);
    if (
      !["http:", "https:"].includes(parsed.protocol) ||
      parsed.hash ||
      parsed.username ||
      parsed.password
    )
      invalid();
    return parsed.href;
  } catch {
    return invalid();
  }
}
export function urls(value: unknown): readonly string[] {
  const entries = captureDenseArray(value, "RPC URLs", new WeakSet(), invalid);
  if (entries.length === 0 || entries.length > 16) invalid();
  return Object.freeze([...new Set(entries.map(url))]);
}
export function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return evidence();
  return value as Record<string, unknown>;
}
export function quantity(value: unknown): bigint {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/iu.test(value)) return evidence();
  return BigInt(value);
}

export interface CetaneChainPortOptions {
  /** Cancels active and queued requests and retry waits across all chains. */
  readonly signal?: AbortSignal;
  readonly retry?: Readonly<{ attempts: number; delayMs?: number }>;
  readonly timeoutMs?: number;
  /** Starts another read endpoint after this interval. Defaults to 150 ms. */
  readonly hedgeDelayMs?: number;
  /** Hard instance-lifetime budget across every chain, including chain checks and retries. */
  readonly maxRequests?: number;
  /** Wire requests per chain. Extra work waits in that chain's queue. */
  readonly maxConcurrency?: number;
  readonly fetch?: (request: Request) => Promise<Response>;
}

export type CustomRpcRequest = (args: {
  method: string;
  params?: readonly unknown[];
}) => Promise<unknown>;

type RpcRequestOptions<Result> = {
  readonly signal?: AbortSignal | undefined;
  readonly parse?: (value: unknown) => Result;
};

export type RpcRequest = <Result = unknown>(
  method: string,
  params?: readonly unknown[],
  retry?: boolean,
  options?: RpcRequestOptions<Result>,
) => Promise<Result>;

type ResultCheck = (method: string, result: unknown, params: readonly unknown[]) => void;

const READS = new Set([
  "eth_chainId",
  "eth_getCode",
  "eth_getStorageAt",
  "eth_call",
  "eth_gasPrice",
  "eth_maxPriorityFeePerGas",
  "eth_feeHistory",
  "eth_blockNumber",
  "eth_getBlockByNumber",
  "eth_getTransactionByHash",
  "eth_getTransactionReceipt",
  "eth_getLogs",
  "eth_supportedEntryPoints",
  "eth_getUserOperationReceipt",
]);
const STAGES = new Map<string, UserOperationFailureStage>([
  ["eth_estimateUserOperationGas", "estimate"],
  ["eth_sendUserOperation", "send"],
  ["pm_getPaymasterStubData", "sponsor"],
  ["pm_getPaymasterData", "sponsor"],
  ["eth_getUserOperationReceipt", "receipt"],
]);
const ENDPOINT_COOLDOWN_MS = 30_000;

function aborted(signal?: AbortSignal) {
  return new OaathRpcError("oaath_rpc_aborted", null, null, { cause: signal?.reason });
}

function combineSignals(first?: AbortSignal, second?: AbortSignal): AbortSignal | undefined {
  return first && second ? AbortSignal.any([first, second]) : (first ?? second);
}

async function abortable<T>(
  pending: Promise<T>,
  signal?: AbortSignal,
  error: () => OaathRpcError = () => aborted(signal),
): Promise<T> {
  if (!signal) return pending;
  let cancel!: () => void;
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_, reject) => {
        cancel = () => reject(error());
        if (signal.aborted) cancel();
        else signal.addEventListener("abort", cancel, { once: true });
      }),
    ]);
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

function semaphore(limit: number) {
  let active = 0;
  const queue: (() => void)[] = [];
  return {
    acquire(signal?: AbortSignal): void | Promise<void> {
      if (active < limit) {
        active++;
        return;
      }
      return new Promise<void>((resolve, reject) => {
        const cancel = () => {
          queue.splice(queue.indexOf(enter), 1);
          reject(aborted(signal));
        };
        const enter = () => {
          signal?.removeEventListener("abort", cancel);
          resolve();
        };
        queue.push(enter);
        signal?.addEventListener("abort", cancel, { once: true });
      });
    },
    release() {
      const enter = queue.shift();
      if (enter) enter();
      else active--;
    },
  };
}

type SharedRpc = {
  readonly controller: AbortController;
  readonly result: Promise<unknown>;
  readers: number;
};

async function share<Key>(
  pending: Map<Key, SharedRpc>,
  key: Key,
  signal: AbortSignal | undefined,
  start: (signal: AbortSignal) => Promise<unknown>,
) {
  if (signal?.aborted) throw aborted(signal);
  let entry = pending.get(key);
  if (!entry) {
    const controller = new AbortController();
    const result = start(controller.signal).finally(() => {
      if (pending.get(key)?.controller === controller) pending.delete(key);
    });
    entry = { controller, result, readers: 0 };
    pending.set(key, entry);
  }
  entry.readers++;
  let listening = true;
  const release = () => {
    if (listening) {
      listening = false;
      if (--entry.readers === 0 && pending.get(key) === entry) {
        pending.delete(key);
        entry.controller.abort();
      }
    }
  };
  try {
    return await abortable(entry.result, signal, () => {
      release();
      return aborted(signal);
    });
  } finally {
    release();
  }
}

function hasRevertData(data: unknown, depth = 0): boolean {
  if (typeof data === "string") return /^0x(?:[0-9a-f]{2})*$/iu.test(data);
  if (data === null || typeof data !== "object" || depth === 3) return false;
  const record = data as Record<string, unknown>;
  return ["data", "originalError", "error", "result"].some((key) =>
    hasRevertData(record[key], depth + 1),
  );
}

function rpcRejection(
  method: string,
  params: readonly unknown[],
  code: number,
  data: unknown,
  message?: string,
  status?: number,
) {
  const error = new OaathRpcError(
    "oaath_rpc_rejected",
    code,
    code === -32500 ? validationDiagnostic(method, params, data) : null,
    { cause: Object.freeze({ code }) },
  );
  if (status !== undefined) httpStatuses.set(error, status);
  const stage = STAGES.get(method);
  if (stage) {
    const classified = classifyUserOperationError({ stage, error: { code, message, data } });
    Object.defineProperty(error, "failure", {
      value: new OaathUserOperationError(
        stage,
        classified.code,
        undefined,
        classified.entryPointCode,
      ),
      enumerable: true,
    });
  }
  if (
    method === "eth_estimateUserOperationGas" &&
    code === -32500 &&
    accountValidationReverted(data)
  )
    accountValidationRejections.add(error);
  if (
    method === "eth_sendUserOperation" &&
    status !== undefined &&
    (OAATH_CONCLUSIVE_BUNDLER_REJECTION_CODES.includes(code) ||
      [-32700, -32600, -32601, -32602].includes(code))
  )
    submissionRejections.add(error);
  if (
    [-32005, -32016, 429].includes(code) ||
    ((code === -32000 || code === -32603) && !hasRevertData(data))
  )
    transient.add(error);
  return error;
}

async function responseEnvelope(response: Response, signal: AbortSignal) {
  const reader = response.body?.getReader();
  if (!reader) throw unavailable(response.status);
  const cancel = () => {
    void reader.cancel().catch(() => undefined);
  };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let size = 0;
    let text = "";
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > 2 * 1024 * 1024) {
        cancel();
        throw unavailable(response.status);
      }
      text += decoder.decode(chunk.value, { stream: true });
    }
    return object(JSON.parse(text + decoder.decode()));
  } catch {
    throw unavailable(response.status);
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
}

/** The custom transport supplies result values directly. Capture its JSON data properties. */
function captureResult(value: unknown, context = new WeakSet<object>(), depth = 0): unknown {
  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (depth >= 64) return evidence();
  const next = (entry: unknown) => captureResult(entry, context, depth + 1);
  if (Array.isArray(value))
    return captureDenseArray(value, "RPC result", context, evidence).map(next);
  const record = captureRecord(value, "RPC result", context, evidence);
  return Object.fromEntries(Object.entries(record).map(([key, entry]) => [key, next(entry)]));
}

interface Endpoint {
  readonly host: string | null;
  readonly send: (
    id: number,
    method: string,
    params: readonly unknown[],
    signal: AbortSignal,
  ) => Promise<unknown>;
}

/** One lifetime budget and one wire queue per chain, shared by its pools. */
export function rpcOwner(input: CetaneChainPortOptions) {
  const options = record(input, [
    "retry",
    "timeoutMs",
    "hedgeDelayMs",
    "maxRequests",
    "maxConcurrency",
    "fetch",
    "signal",
  ]);
  const retry = options.retry === undefined ? {} : record(options.retry, ["attempts", "delayMs"]);
  const attempts = integer(retry.attempts, 3, 5);
  const delayMs = integer(retry.delayMs, 100, 5_000, 0);
  const hedgeDelayMs = integer(options.hedgeDelayMs, 150, 60_000, 0);
  const timeoutMs = integer(options.timeoutMs, 10_000, 60_000);
  const maxRequests = integer(options.maxRequests, 1_000, 1_000_000);
  const maxConcurrency = integer(options.maxConcurrency, 4, 32);
  if (options.fetch !== undefined && typeof options.fetch !== "function") invalid();
  const fetcher = (options.fetch ?? globalThis.fetch) as (request: Request) => Promise<Response>;
  if (typeof fetcher !== "function") invalid();
  const signal = options.signal;
  if (signal !== undefined && !(signal instanceof AbortSignal)) return invalid();
  const chains = new Map<number, ReturnType<typeof semaphore>>();
  let used = 0;

  function httpEndpoint(endpoint: string, headers: Headers): Endpoint {
    return {
      host: new URL(endpoint).hostname,
      async send(id, method, params, signal) {
        let response: Response;
        try {
          response = await fetcher(
            new Request(endpoint, {
              method: "POST",
              headers,
              body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
              signal,
              redirect: "error",
              credentials: "omit",
            }),
          );
        } catch {
          throw unavailable();
        }
        if (
          signal.aborted ||
          [401, 403, 408, 429].includes(response.status) ||
          response.status >= 500
        ) {
          void response.body?.cancel().catch(() => undefined);
          throw unavailable(response.status);
        }
        const envelope = await responseEnvelope(response, signal);
        if (
          envelope.jsonrpc !== "2.0" ||
          envelope.id !== id ||
          Object.hasOwn(envelope, "result") === Object.hasOwn(envelope, "error")
        )
          throw unavailable(response.status);
        if (Object.hasOwn(envelope, "error")) {
          const error = envelope.error as Record<string, unknown> | null;
          if (
            error === null ||
            typeof error?.code !== "number" ||
            !Number.isSafeInteger(error.code) ||
            typeof error.message !== "string"
          )
            throw unavailable(response.status);
          throw rpcRejection(
            method,
            params,
            error.code,
            error.data,
            error.message,
            response.status,
          );
        }
        if (!response.ok) throw unavailable(response.status);
        return envelope.result;
      },
    };
  }

  async function once(
    slots: ReturnType<typeof semaphore>,
    endpoint: Endpoint,
    method: string,
    params: readonly unknown[],
    scope?: AbortSignal,
  ) {
    if (scope?.aborted) throw aborted(scope);
    if (used >= maxRequests) throw new OaathRpcError("oaath_rpc_budget_exhausted");
    const queued = slots.acquire(scope);
    if (queued) await queued;
    try {
      if (scope?.aborted) throw aborted(scope);
      if (used >= maxRequests) throw new OaathRpcError("oaath_rpc_budget_exhausted");
      const controller = new AbortController();
      const wire = combineSignals(scope, controller.signal)!;
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        return await abortable(endpoint.send(++used, method, params, wire), wire, () =>
          controller.signal.aborted ? unavailable() : aborted(scope),
        );
      } finally {
        clearTimeout(timer);
      }
    } finally {
      slots.release();
    }
  }

  return Object.freeze({
    pool(
      source: readonly string[] | CustomRpcRequest,
      chainId: number,
      methods: readonly string[],
      verifyChain = true,
      headerInput?: Readonly<Record<string, string>>,
      validateResult?: ResultCheck,
    ): RpcRequest {
      const captured = headerInput === undefined ? {} : record(headerInput);
      if (
        Object.values(captured).some(
          (value) => typeof value !== "string" || /[\r\n\0]/u.test(value),
        )
      )
        return invalid();
      let headers: Headers;
      try {
        headers = new Headers(captured as Record<string, string>);
      } catch {
        return invalid();
      }
      headers.set("content-type", "application/json");
      const endpoints: readonly Endpoint[] =
        typeof source === "function"
          ? [
              {
                host: null,
                async send(_id, method, params) {
                  let value: unknown;
                  try {
                    value = await source({ method, params });
                  } catch (error) {
                    // Caller transport errors can carry ordinary JSON-RPC codes.
                    // Only HTTP wire replies can mark a submission as rejected.
                    const fields: PropertyDescriptorMap =
                      error !== null && typeof error === "object"
                        ? Object.getOwnPropertyDescriptors(error)
                        : {};
                    const code = fields.code?.value;
                    if (typeof code !== "number" || !Number.isSafeInteger(code))
                      throw unavailable();
                    const data =
                      fields.data && "value" in fields.data
                        ? captureResult(fields.data.value)
                        : undefined;
                    throw rpcRejection(method, params, code, data);
                  }
                  return captureResult(value);
                },
              },
            ]
          : source.map((endpoint) => httpEndpoint(endpoint, headers));
      if (!endpoints.length) return invalid();
      const slots = chains.get(chainId) ?? semaphore(maxConcurrency);
      chains.set(chainId, slots);
      const checked = new Set<Endpoint>();
      const unhealthyUntil = new Map<Endpoint, number>();
      const pendingReads = new Map<string, SharedRpc>();
      const pendingChainChecks = new Map<Endpoint, SharedRpc>();

      function readChain(endpoint: Endpoint, scope: AbortSignal) {
        return share(pendingChainChecks, endpoint, scope, async (checkSignal) => {
          const result = await once(slots, endpoint, "eth_chainId", [], checkSignal);
          if (quantity(result) !== BigInt(chainId))
            throw new OaathRpcError("oaath_rpc_wrong_chain");
          checked.add(endpoint);
          return result;
        });
      }

      async function request<Result>(
        method: string,
        params: readonly unknown[],
        retry: boolean,
        scope?: AbortSignal,
        parse?: (value: unknown) => Result,
      ) {
        const summary: Readonly<OaathRpcAttempt>[] = [];
        const unsupported = new Set<Endpoint>();
        const send = method === "eth_sendUserOperation";
        const read = READS.has(method);
        // Only captured pre-acceptance evidence permits another signed send.
        const canRetry = (error: OaathRpcError) =>
          send
            ? isSubmissionRejection(error)
            : retry &&
              (isRpcUnavailable(error) ||
                error.code === "oaath_rpc_wrong_chain" ||
                error.code === "oaath_rpc_evidence_invalid");
        // Receipt observation moves to public-chain evidence once this pool is exhausted.
        const repeatReads = read && method !== "eth_getUserOperationReceipt";
        const limit =
          send || retry
            ? repeatReads
              ? Math.max(attempts, endpoints.length)
              : endpoints.length
            : 1;
        let contradiction: OaathRpcError | undefined;

        function batch(candidates: readonly Endpoint[]) {
          return new Promise<Result>((resolve, reject) => {
            let next = 0;
            let settled = false;
            const active = new Set<AbortController>();
            let timer: ReturnType<typeof setTimeout> | undefined;
            let budget: OaathRpcError | undefined;
            const stop = () => {
              settled = true;
              clearTimeout(timer);
              for (const controller of active) controller.abort();
            };
            async function tryEndpoint(endpoint: Endpoint, signal: AbortSignal) {
              if (verifyChain && method !== "eth_chainId" && !checked.has(endpoint))
                await readChain(endpoint, signal);
              const result =
                verifyChain && method === "eth_chainId" && params.length === 0
                  ? await readChain(endpoint, signal)
                  : await once(slots, endpoint, method, params, signal);
              if (verifyChain && method === "eth_chainId" && params.length !== 0) {
                if (quantity(result) !== BigInt(chainId))
                  throw new OaathRpcError("oaath_rpc_wrong_chain");
                checked.add(endpoint);
              }
              validateResult?.(method, result, params);
              return parse ? parse(result) : (result as Result);
            }

            function launch() {
              clearTimeout(timer);
              const endpoint = candidates[next++]!;
              const controller = new AbortController();
              active.add(controller);
              void tryEndpoint(endpoint, combineSignals(scope, controller.signal)!).then(
                (result) => {
                  active.delete(controller);
                  if (settled) return;
                  stop();
                  resolve(result);
                },
                (failure: unknown) => {
                  active.delete(controller);
                  if (settled) return;
                  const error = failure instanceof OaathRpcError ? failure : unavailable();
                  if (error.code === "oaath_rpc_evidence_invalid" && !isRpcUnavailable(error))
                    contradiction = error;
                  if (isRpcUnavailable(error) || error.code === "oaath_rpc_wrong_chain") {
                    checked.delete(endpoint);
                    unhealthyUntil.set(endpoint, Date.now() + ENDPOINT_COOLDOWN_MS);
                  }
                  if (error.rpcCode === -32601) unsupported.add(endpoint);
                  summary.push(
                    Object.freeze({
                      host: endpoint.host,
                      code: error.code,
                      rpcCode: error.rpcCode,
                      httpStatus: httpStatuses.get(error) ?? null,
                    }),
                  );
                  if (error.code === "oaath_rpc_budget_exhausted") {
                    // A hedge can exhaust the budget while an earlier reply is still usable.
                    budget = error;
                    next = candidates.length;
                    clearTimeout(timer);
                  } else if (!canRetry(error)) {
                    stop();
                    reject(error);
                    return;
                  }
                  if (next < candidates.length) launch();
                  else if (active.size === 0) {
                    stop();
                    reject(budget ?? contradiction ?? error);
                  }
                },
              );
              if (read && retry && maxConcurrency > 1 && next < candidates.length)
                timer = setTimeout(launch, hedgeDelayMs);
            }
            launch();
          });
        }

        let failure: OaathRpcError | undefined;
        try {
          for (let remaining = limit; remaining > 0; ) {
            const now = Date.now();
            const candidates = endpoints
              .filter((endpoint) => !unsupported.has(endpoint))
              .sort(
                (a, b) =>
                  Number((unhealthyUntil.get(a) ?? 0) > now) -
                  Number((unhealthyUntil.get(b) ?? 0) > now),
              )
              .slice(0, remaining);
            if (!candidates.length) break;
            remaining -= candidates.length;
            try {
              return await batch(candidates);
            } catch (error) {
              if (!(error instanceof OaathRpcError) || !canRetry(error)) throw error;
              failure = error;
            }
            if (remaining > 0 && delayMs > 0 && unsupported.size < endpoints.length) {
              let timer: ReturnType<typeof setTimeout> | undefined;
              try {
                await abortable(
                  new Promise<void>((resolve) => {
                    timer = setTimeout(resolve, delayMs);
                  }),
                  scope,
                );
              } finally {
                clearTimeout(timer);
              }
            }
          }
          throw failure ?? unavailable();
        } catch (error) {
          if (!(error instanceof OaathRpcError)) throw error;
          throw copyRpcError(error, Object.freeze(summary), STAGES.get(method));
        }
      }

      return async function call<Result = unknown>(
        method: string,
        params: readonly unknown[] = [],
        retry = true,
        options?: RpcRequestOptions<Result>,
      ): Promise<Result> {
        if (!methods.includes(method)) return invalid();
        const scope = combineSignals(signal, options?.signal);
        if (scope?.aborted) throw aborted(scope);
        // Capture wire parameters before a queue or chain check can suspend.
        const encoded = JSON.stringify(params);
        const captured = JSON.parse(encoded);
        if (!READS.has(method) || options?.parse)
          return request(method, captured, retry, scope, options?.parse);
        const key = JSON.stringify([method, encoded, retry]);
        try {
          return structuredClone(
            await share(pendingReads, key, scope, (sharedSignal) =>
              request(method, captured, retry, sharedSignal),
            ),
          ) as Result;
        } catch (error) {
          throw error instanceof OaathRpcError ? copyRpcError(error) : error;
        }
      };
    },
  });
}
