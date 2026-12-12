/**
 * Real-Chromium proof for the packed MV3 extension.
 *
 * The actual example extension is copied into a clean consumer and its worker
 * is bundled against packed @oaath tarballs. Pairing runs the extension's real
 * `chrome.identity.launchWebAuthFlow` against the real Rust relay binary
 * (memory store, loopback issuer, a test ES256 id_token key). The account root
 * signs in to the relay and creates its account over the portal API; the
 * issuer origin's `/authorize` drives the portal decision over HTTP (prepare,
 * the SDK's offline approval signed by the root, decision) and every other
 * path is the relay itself. The dapp then submits exactly once through a local
 * Anvil chain and its fixture bundler. The test force-closes Chrome's extension
 * service worker, asks the still-open dapp for status, and requires a distinct
 * worker lifetime to recover the same durable ID without another submission or
 * another authorization.
 *
 * Evidence limit: `/authorize` stands in for the portal SPA's review page; the
 * portal's own end-to-end test drives that page.
 *
 * @author taek <leekt216@gmail.com>
 */

import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { assert, createConsumer, run } from "./packed-consumer.mjs";

const EXTENSION_FILES = [
  "build.mjs",
  "content.js",
  "injected.js",
  "manifest.json",
  "popup.html",
  "popup.js",
  "status-presentation.js",
  "status.html",
  "status.js",
  "theme.css",
  "transaction-confirmation-presentation.js",
  "transaction-confirmation.html",
  "transaction-confirmation.js",
  "worker.js",
];

const extensionFiles = Object.fromEntries(
  await Promise.all(
    EXTENSION_FILES.map(async (name) => [
      name,
      await readFile(new URL(`../examples/extension/${name}`, import.meta.url), "utf8"),
    ]),
  ),
);

const SMOKE = String.raw`
import { spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { access, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createCetaneChainPorts } from "@oaath/sdk/cetane";
import {
  createKernelRuntime,
  ECDSA_VALIDATOR,
  kernelDeployment,
  kernelKey,
  ownerOperator,
  prepareDerivedAccountPermissionApproval,
} from "@oaath/sdk/kernel";
import { createLocalOwnerAnvilFixture } from "@oaath/testing/anvil";
import puppeteer from "puppeteer-core";
import { generatePrivateKey, privateKeyToAccount } from "cetane/accounts";

const CHAIN_ID = 421_614;
const BUNDLE_ID = "chromium-mv3-restart";
const TARGET = "0x" + "44".repeat(20);
const SELECTOR = "0xa9059cbb";
const CALL_DATA = SELECTOR + "0".repeat(128);
const OWNER_ACCOUNT = privateKeyToAccount(generatePrivateKey());
const TIMEOUT_MS = 20_000;
const GRANT_LIFETIME_SECONDS = 1_800;
const RANGE_LIFETIME_SECONDS = 300;
const REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:";
const RELAY_BINARY = process.env.OAATH_RELAY_BINARY ?? "";

function fail(message) {
  throw new Error(message);
}

function expect(fact, message) {
  if (!fact) fail(message);
}

async function bounded(promise, label, milliseconds = TIMEOUT_MS) {
  let timer;
  const expires = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(label + " timed out")), milliseconds);
  });
  try {
    return await Promise.race([promise, expires]);
  } finally {
    clearTimeout(timer);
  }
}

async function listen(server) {
  await bounded(
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    }),
    "loopback server start",
  );
}

async function closeServer(server) {
  if (!server.listening) return;
  server.closeAllConnections?.();
  await bounded(
    new Promise((resolve) => server.close(resolve)),
    "loopback server close",
  );
}

async function chromeExecutable() {
  const configured = [process.env.PUPPETEER_EXECUTABLE_PATH, process.env.CHROME_PATH].filter(
    (value) => typeof value === "string" && value.length > 0,
  );
  const platform =
    process.platform === "darwin"
      ? ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
      : process.platform === "win32"
        ? [
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
          ]
        : ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium"];
  for (const candidate of [...configured, ...platform]) {
    try {
      await access(candidate);
      return candidate;
    } catch {
      // Try the next explicit location.
    }
  }
  return fail("Chrome is unavailable; set PUPPETEER_EXECUTABLE_PATH");
}

function workerTargetFor(extensionId) {
  const prefix = "chrome-extension://" + extensionId + "/";
  return (target) => target.type() === "service_worker" && target.url().startsWith(prefix);
}

function destroyedTarget(browser, target) {
  if (!browser.targets().includes(target)) return Promise.resolve();
  return bounded(
    new Promise((resolve) => {
      const listener = (destroyed) => {
        if (destroyed !== target) return;
        browser.off("targetdestroyed", listener);
        resolve();
      };
      browser.on("targetdestroyed", listener);
    }),
    "MV3 worker termination",
  );
}

// The dapp: one plain page on its own loopback origin.
const server = createServer((incoming, outgoing) => {
  outgoing.writeHead(200, {
    "cache-control": "no-store",
    "content-type": "text/html; charset=utf-8",
  });
  outgoing.end(
    "<!doctype html><html><head><meta charset=utf-8><title>OAAth MV3 smoke</title></head>" +
      "<body><main id=ready>ready</main></body></html>",
  );
});

/** One request to the relay; the portal API answers JSON. */
async function relayCall(base, method, path, body, cookie) {
  const response = await fetch(base + path, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...(cookie ? { cookie } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) fail(method + " " + path + " answered " + response.status + " " + text);
  return { body: JSON.parse(text), headers: response.headers };
}

async function startRelay(issuer) {
  if (RELAY_BINARY === "") fail("OAATH_RELAY_BINARY is required");
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const keyPath = join(process.cwd(), "id-token.pem");
  await writeFile(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }));
  const probe = createServer();
  await listen(probe);
  const port = probe.address().port;
  await closeServer(probe);
  const child = spawn(RELAY_BINARY, [], {
    stdio: ["ignore", "ignore", "inherit"],
    env: {
      PATH: process.env.PATH ?? "",
      RUST_LOG: "warn",
      OAATH_LISTEN: "127.0.0.1:" + port,
      OAATH_KMS_KEY: randomBytes(32).toString("hex"),
      OAATH_ISSUER: issuer,
      OAATH_ID_TOKEN_KEY: keyPath,
    },
  });
  const base = "http://127.0.0.1:" + port;
  for (let attempt = 0; ; attempt += 1) {
    try {
      if ((await fetch(base + "/.well-known/openid-configuration")).ok) return { child, base };
    } catch {}
    if (attempt > 200 || child.exitCode !== null) fail("the relay did not start");
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

let browser = null;
let chain = null;
let relay = null;
let front = null;
try {
  await import("./build.mjs");
  await listen(server);
  const address = server.address();
  if (address === null || typeof address === "string") fail("loopback server has no port");
  const dappOrigin = "http://127.0.0.1:" + address.port;

  // A local chain with the pinned Kernel stack and a handleOps fixture bundler.
  chain = await createLocalOwnerAnvilFixture({ chainId: CHAIN_ID, kernelVersion: "0.4.0" });
  const descriptor = (await chain.chainDescriptors())[CHAIN_ID];
  const rpcUrl = descriptor.publicRpcUrls[0];
  // The fixture's endpoint pool is ordered preference. The extension stores one bundler URL.
  const bundlerUrl = descriptor.bundlerUrls?.[0];
  expect(
    typeof rpcUrl === "string" && typeof bundlerUrl === "string",
    "the local chain descriptor has no RPC or bundler",
  );
  const credential = {
    version: "oaath.owner-credential-profile/v1",
    kind: "ecdsa",
    address: OWNER_ACCOUNT.address.toLowerCase(),
  };
  // The root's factory-derived account, read from the chain's own factory.
  const [ports] = createCetaneChainPorts({ [CHAIN_ID]: { publicRpcUrls: [rpcUrl] } });
  const ownerRuntime = createKernelRuntime({
    deployment: kernelDeployment({ chainId: CHAIN_ID }),
    operator: ownerOperator({ key: kernelKey({ credential, validator: ECDSA_VALIDATOR }) }),
    reads: ports.reads,
  });
  const rootAccount = (
    await ownerRuntime.bindAccount({ accountIndex: "0", initialPackages: ownerRuntime.packages })
  ).account;
  const funded = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "anvil_setBalance",
      params: [rootAccount, "0xde0b6b3a7640000"],
    }),
  });
  expect(funded.ok, "the local account could not be funded");

  // The issuer origin: /authorize is the portal's review, driven over HTTP;
  // every other path is the relay itself.
  const rootKey = kernelKey({ account: OWNER_ACCOUNT, validator: ECDSA_VALIDATOR });
  const counts = { authorizations: 0, approvals: 0 };
  let root = null;
  async function authorize(requestUri) {
    counts.authorizations += 1;
    if (!requestUri?.startsWith(REQUEST_URI_PREFIX)) fail("the authorization has no request_uri");
    const id = requestUri.slice(REQUEST_URI_PREFIX.length);
    const transaction = (await relayCall(relay.base, "GET", "/portal/transactions/" + id)).body;
    expect(
      transaction.authorization_details?.length === 1 &&
        transaction.authorization_details[0].type === "oaath_grant",
      "the authorization is not one Grant",
    );
    const selection = { signer_id: root.signerId, account_id: root.accountId };
    const prepared = (
      await relayCall(
        relay.base,
        "POST",
        "/portal/transactions/" + id + "/prepare",
        selection,
        root.cookie,
      )
    ).body;
    // As the portal does: the SDK's own preparation must match the relay's.
    const approval = prepareDerivedAccountPermissionApproval({
      request: prepared.permission_request,
      chainId: CHAIN_ID,
      account: rootAccount,
    });
    expect(
      approval.signingRequest.expectedDigest === prepared.signing_request.expectedDigest,
      "the relay's signing request differs from the SDK's",
    );
    const decision = await approval.sign(rootKey, Math.floor(Date.now() / 1_000));
    const decided = (
      await relayCall(
        relay.base,
        "POST",
        "/portal/transactions/" + id + "/decision",
        { outcome: "approved", ...selection, artifact: JSON.stringify(decision) },
        root.cookie,
      )
    ).body;
    counts.approvals += 1;
    return decided.redirect;
  }
  front = createServer(async (incoming, outgoing) => {
    try {
      const url = new URL(incoming.url ?? "/", "http://127.0.0.1");
      if (url.pathname === "/authorize") {
        const redirect = await authorize(url.searchParams.get("request_uri"));
        outgoing.writeHead(302, { location: redirect, "cache-control": "no-store" });
        outgoing.end();
        return;
      }
      const chunks = [];
      for await (const chunk of incoming) chunks.push(chunk);
      const upstream = await fetch(relay.base + url.pathname + url.search, {
        method: incoming.method,
        // As the portal Worker does: content-type and authorization only.
        headers: Object.fromEntries(
          ["content-type", "authorization"]
            .filter((name) => incoming.headers[name] !== undefined)
            .map((name) => [name, incoming.headers[name]]),
        ),
        body: chunks.length ? Buffer.concat(chunks) : undefined,
      });
      outgoing.writeHead(upstream.status, {
        "content-type": upstream.headers.get("content-type") ?? "application/json",
        "access-control-allow-origin": "*",
        "cache-control": "no-store",
      });
      outgoing.end(Buffer.from(await upstream.arrayBuffer()));
    } catch (error) {
      outgoing.writeHead(500, { "content-type": "text/plain" });
      outgoing.end(error instanceof Error ? error.message : "front failed");
    }
  });
  await listen(front);
  const issuerUrl = "http://127.0.0.1:" + front.address().port;
  relay = await startRelay(issuerUrl);

  // The account root signs in (Sign-In with Ethereum) and creates its account.
  const signerId = (
    await relayCall(relay.base, "POST", "/portal/signers", { profile: credential })
  ).body.signer_id;
  const challenge = (
    await relayCall(relay.base, "POST", "/portal/sessions/challenge", { signer_id: signerId })
  ).body;
  const signedIn = await relayCall(relay.base, "POST", "/portal/sessions", {
    signer_id: signerId,
    nonce: challenge.nonce,
    signature: await OWNER_ACCOUNT.signMessage({ message: challenge.message }),
  });
  const cookie = (signedIn.headers.get("set-cookie") ?? "").split(";")[0];
  const created = (
    await relayCall(
      relay.base,
      "POST",
      "/portal/accounts",
      { root_signer_id: signerId, creation_key: randomBytes(16).toString("hex") },
      cookie,
    )
  ).body;
  expect(created.address === rootAccount, "the relay derived another account");
  root = { signerId, accountId: created.account_id, cookie };

  const executablePath = await chromeExecutable();
  browser = await puppeteer.launch({
    browser: "chrome",
    executablePath,
    headless: false,
    pipe: true,
    enableExtensions: [join(process.cwd(), "dist")],
    userDataDir: join(process.cwd(), "chrome-profile"),
    args: [
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-default-apps",
      "--disable-domain-reliability",
      "--disable-sync",
      "--metrics-recording-only",
      "--no-default-browser-check",
      "--no-first-run",
      "--password-store=basic",
      "--use-mock-keychain",
    ],
  });

  const installedWorkerTarget = await browser.waitForTarget(
    (target) => target.type() === "service_worker" && target.url().endsWith("/worker.bundle.js"),
    { timeout: TIMEOUT_MS },
  );
  const extensionId = new URL(installedWorkerTarget.url()).hostname;
  if (!/^[a-p]{32}$/u.test(extensionId)) fail("the OAAth extension ID is unavailable");

  const dapp = await browser.newPage();
  await bounded(
    dapp.goto(dappOrigin + "/app", { waitUntil: "domcontentloaded" }),
    "dapp navigation",
  );
  const discovered = await dapp.evaluate(() =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("OAAth provider was not announced")), 5_000);
      const listener = (event) => {
        if (event.detail?.info?.rdns !== "app.oaath") return;
        clearTimeout(timer);
        window.removeEventListener("eip6963:announceProvider", listener);
        window.__oaathProvider = event.detail.provider;
        resolve(event.detail.info.rdns);
      };
      window.addEventListener("eip6963:announceProvider", listener);
      window.dispatchEvent(new Event("eip6963:requestProvider"));
    }),
  );
  expect(discovered === "app.oaath", "the dapp discovered another provider");

  const popup = await browser.newPage();
  await bounded(
    popup.goto("chrome-extension://" + extensionId + "/popup.html", {
      waitUntil: "domcontentloaded",
    }),
    "extension page navigation",
  );
  const paired = await popup.evaluate(
    async (input) => {
      await chrome.storage.local.set({
        issuer: input.issuer,
        chain: input.chain,
        rpcUrl: input.rpcUrl,
        bundlerUrl: input.bundlerUrl,
      });
      return chrome.runtime.sendMessage({
        type: "popup",
        command: "pair",
        origin: input.origin,
        scope: {
          target: input.target,
          selector: input.selector,
          valueLimit: "1000",
          expiresIn: input.expiresIn,
          perChainOperationLimit: 10,
        },
      });
    },
    {
      issuer: issuerUrl,
      chain: CHAIN_ID,
      rpcUrl,
      bundlerUrl,
      origin: dappOrigin,
      target: TARGET,
      selector: SELECTOR,
      expiresIn: GRANT_LIFETIME_SECONDS,
    },
  );
  if (paired?.ok !== true || paired.result?.state !== "active") {
    fail("the extension did not pair the dapp: " + JSON.stringify(paired?.error ?? paired));
  }
  const account = paired.result.account;
  if (typeof account !== "string") fail("the paired account is unavailable");
  expect(account === rootAccount, "the paired account is not the root's account");
  const pairedStatus = await popup.evaluate(
    (origin) => chrome.runtime.sendMessage({ type: "popup", command: "status", origin }),
    dappOrigin,
  );
  const grantExpiresAt = pairedStatus?.result?.expiresAt;
  if (
    pairedStatus?.ok !== true ||
    pairedStatus.result?.state !== "active" ||
    !Number.isSafeInteger(grantExpiresAt)
  ) {
    fail("the active Grant ceiling is unavailable");
  }
  await popup.close();

  const chainId = "0x" + CHAIN_ID.toString(16);
  const capabilities = await dapp.evaluate(
    (input) =>
      window.__oaathProvider.request({
        method: "wallet_getCapabilities",
        params: [input.account, [input.chainId]],
      }),
    { account, chainId },
  );
  const advertisedRange = capabilities?.[chainId]?.validityTimeRange;
  const validityAdvertised =
    advertisedRange?.supported === true &&
    advertisedRange?.status === "experimental" &&
    Object.keys(advertisedRange).sort().join(",") === "status,supported";
  expect(validityAdvertised, "the extension did not advertise exact validity-range support");
  expect(chain.bundlerSubmissionCount === 0, "capability discovery submitted an operation");

  // The status read exposes the current Grant expiry. Its fixed lifetime
  // recovers the approved lower bound, making this active 300-second interval
  // deterministic and strictly below that expiry.
  const validAfter = grantExpiresAt - GRANT_LIFETIME_SECONDS;
  const validUntil = validAfter + RANGE_LIFETIME_SECONDS;
  const rangeObservedAt = Math.floor(Date.now() / 1_000);
  expect(
    validAfter <= rangeObservedAt && rangeObservedAt <= validUntil,
    "the deterministic validity range is not active",
  );
  expect(validUntil < grantExpiresAt, "the validity range reached the Grant ceiling");
  const validAfterUtc = new Date(validAfter * 1_000).toISOString();
  const validUntilUtc = new Date(validUntil * 1_000).toISOString();
  const request = {
    version: "2.0.0",
    id: BUNDLE_ID,
    from: account,
    chainId,
    atomicRequired: true,
    calls: [{ to: TARGET, data: CALL_DATA, value: "0x5" }],
    capabilities: {
      validityTimeRange: {
        validAfter: "0x" + validAfter.toString(16),
        validUntil: "0x" + validUntil.toString(16),
      },
    },
  };
  const confirmationTarget = browser.waitForTarget(
    (target) =>
      target.type() === "page" &&
      target.url().startsWith(
        "chrome-extension://" + extensionId + "/transaction-confirmation.html#",
      ),
    { timeout: TIMEOUT_MS },
  );
  const sending = dapp.evaluate(
    (bundle) => window.__oaathProvider.request({ method: "wallet_sendCalls", params: [bundle] }),
    request,
  );
  const confirmation = await confirmationTarget;
  const confirmationPage = await confirmation.page();
  if (confirmationPage === null) fail("the wallet call confirmation page is unavailable");
  await bounded(
    confirmationPage.waitForSelector("#approve:not([disabled])"),
    "wallet call confirmation",
  );
  const confirmationText = await confirmationPage.$eval(
    "#confirmation",
    (element) => element.textContent,
  );
  expect(confirmationText.includes("origin   " + dappOrigin), "confirmation lost the origin");
  expect(confirmationText.includes("account  " + account), "confirmation lost the account");
  expect(
    confirmationText.includes("chain    0x" + CHAIN_ID.toString(16)),
    "confirmation lost the chain",
  );
  expect(confirmationText.includes("target   " + TARGET), "confirmation lost the exact call");
  const rangePresented =
    confirmationText.includes("validity (inclusive)") &&
    confirmationText.includes(
      "after    " + validAfter + " seconds (" + validAfterUtc + ")",
    ) &&
    confirmationText.includes(
      "until    " + validUntil + " seconds (" + validUntilUtc + ")",
    );
  expect(rangePresented, "confirmation lost the exact inclusive validity range");
  expect(chain.bundlerSubmissionCount === 0, "the extension submitted before wallet confirmation");
  await confirmationPage.click("#approve");
  const sent = await bounded(sending, "approved wallet_sendCalls");
  expect(sent?.id === BUNDLE_ID, "wallet_sendCalls returned another ID");
  expect(chain.bundlerSubmissionCount === 1, "wallet_sendCalls did not submit exactly once");

  const targetPredicate = workerTargetFor(extensionId);
  const firstWorkerTarget = await browser.waitForTarget(targetPredicate, { timeout: TIMEOUT_MS });
  const firstWorker = await firstWorkerTarget.worker();
  if (firstWorker === null) fail("the first MV3 worker is unavailable");
  const destroyed = destroyedTarget(browser, firstWorkerTarget);
  await firstWorker.close();
  await destroyed;
  expect(!browser.targets().includes(firstWorkerTarget), "the first MV3 worker survived close");

  const nextWorkerTarget = browser.waitForTarget(
    (target) => target !== firstWorkerTarget && targetPredicate(target),
    { timeout: TIMEOUT_MS },
  );
  const statusPromise = dapp.evaluate((id) =>
    window.__oaathProvider.request({ method: "wallet_getCallsStatus", params: [id] }),
  BUNDLE_ID);
  const secondWorkerTarget = await nextWorkerTarget;
  const status = await statusPromise;
  expect(secondWorkerTarget !== firstWorkerTarget, "status reused the terminated worker target");
  expect(status?.id === BUNDLE_ID, "recovered status returned another ID");
  expect(status?.status === 200, "recovered status was not confirmed");
  expect(status?.atomic === true, "recovered status lost atomic execution");
  expect(
    /^0x[0-9a-f]{64}$/u.test(status?.receipts?.[0]?.transactionHash ?? ""),
    "recovered status returned no receipt",
  );
  expect(chain.bundlerSubmissionCount === 1, "status recovery submitted another operation");

  const duplicate = await dapp.evaluate(async (bundle) => {
    try {
      await window.__oaathProvider.request({ method: "wallet_sendCalls", params: [bundle] });
      return { ok: true };
    } catch (error) {
      return { ok: false, code: error?.code };
    }
  }, request);
  expect(duplicate.ok === false && duplicate.code === 5720, "duplicate ID did not return 5720");
  expect(chain.bundlerSubmissionCount === 1, "duplicate ID submitted another operation");
  expect(counts.approvals === 1, "worker recovery requested owner approval again");
  expect(counts.authorizations === 1, "the extension authorized more than once");

  // Revoking from the extension invalidates the grant at the relay, proven by
  // the grant's own session key: the extension never held an access token.
  const control = await browser.newPage();
  await bounded(
    control.goto("chrome-extension://" + extensionId + "/popup.html", {
      waitUntil: "domcontentloaded",
    }),
    "extension page navigation",
  );
  const revoked = await control.evaluate(
    (origin) => chrome.runtime.sendMessage({ type: "popup", command: "revoke", origin }),
    dappOrigin,
  );
  expect(
    revoked?.ok === true && revoked.result?.issuer === "invalidated",
    "the relay did not invalidate the revoked grant: " + JSON.stringify(revoked),
  );
  const issuerInvalidated = revoked.result.issuer === "invalidated";

  process.stdout.write(
    "\n" +
      JSON.stringify({
        id: BUNDLE_ID,
        status: status.status,
        submissions: chain.bundlerSubmissionCount,
        approvals: counts.approvals,
        workerRestarted: true,
        duplicateCode: duplicate.code,
        validityAdvertised,
        rangePresented,
        issuerInvalidated,
      }),
  );
} finally {
  await browser?.close().catch(() => undefined);
  await closeServer(server).catch(() => undefined);
  relay?.child.kill();
  if (front) await closeServer(front).catch(() => undefined);
  await chain?.close().catch(() => undefined);
}
`;

/** The relay binary the smoke runs, built here like the portal's end-to-end test. */
function buildRelay() {
  const home = process.env.HOME ?? "";
  const cargo = [process.env.CARGO, home && `${home}/.cargo/bin/cargo`].find(
    (path) => path && existsSync(path),
  );
  const relayDir = fileURLToPath(new URL("../relay", import.meta.url));
  run(cargo ?? "cargo", ["build", "-q", "-p", "oaath-relay"], { cwd: relayDir });
  return join(relayDir, "target/debug/oaath-relay");
}

let consumer;
try {
  const relayBinary = buildRelay();
  consumer = await createConsumer({
    label: "chromium-extension",
    packages: ["@oaath/protocol", "@oaath/sdk", "@oaath/testing"],
    dependencies: {
      esbuild: "0.28.1",
      "puppeteer-core": "25.5.0",
    },
    files: {
      ...extensionFiles,
      "smoke.mjs": SMOKE,
    },
  });
  const output = run(process.execPath, ["smoke.mjs"], {
    cwd: consumer.directory,
    timeout: 120_000,
    env: { ...process.env, OAATH_RELAY_BINARY: relayBinary },
  });
  const reportLine = output
    .trim()
    .split("\n")
    .findLast((line) => line.startsWith("{"));
  if (reportLine === undefined) throw new Error("Chromium smoke returned no report");
  const report = JSON.parse(reportLine);
  assert(report.workerRestarted === true, "Chromium did not restart the MV3 worker");
  assert(report.status === 200, "Chromium did not recover confirmed status");
  assert(report.submissions === 1, "Chromium recovery resubmitted");
  assert(report.duplicateCode === 5720, "Chromium duplicate ID did not return 5720");
  assert(report.validityAdvertised === true, "Chromium did not advertise validity ranges");
  assert(report.rangePresented === true, "Chromium did not present the exact validity range");
  assert(report.issuerInvalidated === true, "the relay did not invalidate the revoked grant");
  console.log("packed Chromium MV3 extension smoke: ok");
  console.log(`  bundle           ${report.id}, status ${report.status}`);
  console.log("  validity         advertised and presented with inclusive UTC bounds");
  console.log(
    `  worker restart   forced death, distinct wake, ${report.approvals} portal approval`,
  );
  console.log(
    `  submission       ${report.submissions}; duplicate refused with ${report.duplicateCode}`,
  );
  console.log("  revocation       the relay invalidated the grant by session-key proof");
} catch (error) {
  console.error("packed Chromium MV3 extension smoke: FAILED");
  console.error(error instanceof Error ? error.message : "unknown failure");
  process.exitCode = 1;
} finally {
  await consumer?.cleanup();
}
