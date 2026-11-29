/**
 * The built portal in headless Chrome against a stub relay whose responses are
 * the typed `src/api.ts` shapes. The stub accepts any sign-in proof; the real
 * relay verifies them in `login.e2e.ts`.
 */
import { generateKeyPairSync } from "node:crypto";
import { access, readFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  hashOwnerCredentialProfile,
  hashPermissionRequest,
  parsePermissionRequest,
} from "@oaath/protocol";
import {
  prepareDerivedAccountPermissionApproval,
  prepareExistingAccountPermissionApprovalOffline,
} from "@oaath/sdk/kernel";
import puppeteer, { type Browser, type Page } from "puppeteer-core";
import { hashTypedData, keccak256 } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type {
  ChallengeResponse,
  CreateAccountResponse,
  DecisionRequest,
  GrantDetail,
  IdentifiedSigner,
  MembersResponse,
  PendingRequest,
  PolicyTemplate,
  PortalAccount,
  PortalLink,
  PortalTransaction,
  PrepareGrantResponse,
  RedirectResponse,
  RegisterSignerResponse,
  RevocationView,
  SignerAccountsResponse,
  SignInResponse,
} from "../src/api.js";
import type { RememberedSigner } from "../src/signers.js";

const DIST = fileURLToPath(new URL("../dist", import.meta.url));
const CAPTURES = process.env.OAATH_PORTAL_CAPTURES;
const WALLET_SIGNER: RememberedSigner = {
  signer_id: "signer-wallet",
  kind: "wallet",
  label: "Test Wallet",
  profile: {
    version: "oaath.owner-credential-profile/v1",
    kind: "ecdsa",
    address: `0x${"11".repeat(20)}`,
  },
  credentialId: null,
  rdns: "test.wallet",
  lastUsedAt: 1,
};

/** A resident credential the relay knows, as if enrolled in another browser. */
const KNOWN_KEY = generateKeyPairSync("ec", { namedCurve: "P-256" });
const KNOWN_CREDENTIAL_BYTES = Buffer.from("known-passkey-0001");
const KNOWN_CREDENTIAL = KNOWN_CREDENTIAL_BYTES.toString("base64url");
const KNOWN_PUBLIC_KEY = `0x${KNOWN_KEY.publicKey
  .export({ type: "spki", format: "der" })
  .subarray(-65)
  .toString("hex")}` as const;

interface Call {
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}

let server: Server;
let origin: string;
let browser: Browser;
const calls: Call[] = [];
const accounts = new Map<string, PortalAccount[]>();
const pendingRequests = new Map<
  string,
  { readonly redirect: string; readonly view: PendingRequest }
>();
let revocationSequence: (RevocationView | StubResponse)[] = [];
let revocationMemberEnabled = false;

class StubResponse {
  readonly status: number;
  readonly body: unknown;
  constructor(status: number, body: unknown) {
    this.status = status;
    this.body = body;
  }
}
let lostCreationReply: Promise<void> | null = null;

function json(response: import("node:http").ServerResponse, status: number, body: unknown) {
  response.writeHead(status, { "content-type": "application/json" });
  response.end(JSON.stringify(body));
}

/** One grant the dapp requests, as the relay composes and prepares it. */
const NOW = Math.floor(Date.now() / 1000);
const GRANT_DETAIL = {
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
        valueLimit: "500000000000000000",
        argumentEquals: [],
      },
      {
        target: `0x${"bb".repeat(20)}`,
        selector: "0xdeadbeef",
        valueLimit: "0",
        argumentEquals: [],
      },
    ],
    validAfter: NOW,
    validUntil: NOW + 3600,
    perChainOperationLimit: { count: 3, intervalSeconds: null },
  },
  chains: [8453],
  expires_at: NOW + 7200,
  device_id: "device-1",
} satisfies GrantDetail;
const ROOT_ACCOUNT: PortalAccount = {
  account_id: "account-grant-root",
  address: `0x${"ab".repeat(20)}`,
  role: "root",
  status: "active",
  profile: {
    version: "oaath.kernel-account-profile/v1",
    kind: "kernel",
    accountIndex: "0",
    kernelVersion: "0.4.0",
    factoryRoute: "kernel_factory",
    entryPoint: { version: "0.9" },
    ownerCredential: WALLET_SIGNER.profile,
  },
};
const MEMBER_ACCOUNT: PortalAccount = {
  ...ROOT_ACCOUNT,
  account_id: "account-grant-member",
  address: `0x${"cd".repeat(20)}`,
  role: "permission",
};
const GRANT_SIGNER: RememberedSigner = { ...WALLET_SIGNER, signer_id: "signer-grant" };
/** A wallet with a real key, the root of an imported, undeployed Kernel 0.3.3 account. */
const OFFLINE_KEY = privateKeyToAccount(generatePrivateKey());
const OFFLINE_SIGNER: RememberedSigner = {
  ...WALLET_SIGNER,
  signer_id: "signer-offline",
  profile: {
    version: "oaath.owner-credential-profile/v1",
    kind: "ecdsa",
    address: OFFLINE_KEY.address.toLowerCase() as `0x${string}`,
  },
};
const OFFLINE_ACCOUNT: PortalAccount = {
  account_id: "account-offline",
  address: `0x${"31".repeat(20)}`,
  role: "root",
  status: "active",
  profile: {
    version: "oaath.kernel-existing-account-profile/v1",
    kind: "kernel",
    kernelVersion: "0.3.3",
    address: `0x${"31".repeat(20)}`,
    entryPoint: { version: "0.7" },
    ownerCredential: OFFLINE_SIGNER.profile,
  },
} as PortalAccount;
/** Every chain read the portal attempts while the chain is down. */
let rpcDown = false;
let rpcHits = 0;
const NONCE = "ab".repeat(32);
const SIWE_MESSAGE = "oaath sign-in message";

function grantPreparation(account: PortalAccount): PrepareGrantResponse {
  const request = parsePermissionRequest({
    version: "oaath.permission-request/v1",
    requestId: "par-grant",
    context: {
      version: "oaath.workspace-account-context/v1",
      workspaceId: "personal-1",
      workspaceKind: "personal",
      accountId: "account-1",
    },
    application: {
      applicationId: "client-1",
      clientId: "client-1",
      origin: "https://dapp.example",
      deviceId: "device-1",
    },
    chainScope: "all",
    logicalAccount: account.profile,
    operatorCredential: GRANT_DETAIL.signer,
    policy: GRANT_DETAIL.policy,
    requestedAt: NOW,
    expiresAt: GRANT_DETAIL.expires_at,
    sessionSigner: null,
  });
  return {
    permission_request: request,
    request_hash: hashPermissionRequest(request),
    approved_policy: request.policy,
    signing_request: (account.profile.version === "oaath.kernel-existing-account-profile/v1"
      ? prepareExistingAccountPermissionApprovalOffline({ request, chainId: 8453 })
      : prepareDerivedAccountPermissionApproval({
          request,
          chainId: 8453,
          account: account.address,
        })
    ).signingRequest,
  };
}

function grantTransaction(id: string): PortalTransaction {
  return {
    transaction_id: id,
    client_id: "client-1",
    client_name: "Example Dapp",
    redirect_origin: origin,
    // The app's RPC is named, but approval never reads it.
    authorization_details: [
      id === "par-grant-offline"
        ? { ...GRANT_DETAIL, rpc_urls: { "8453": "https://rpc.example" } }
        : GRANT_DETAIL,
    ],
    scopes: [],
    expires_at: NOW + 600,
    // The dapp's login bound its signer and account (`id_token_hint`).
    bound:
      id === "par-grant-offline"
        ? { signer_id: OFFLINE_SIGNER.signer_id, account: OFFLINE_ACCOUNT }
        : id === "par-grant-member-bound"
          ? { signer_id: GRANT_SIGNER.signer_id, account: MEMBER_ACCOUNT }
          : id.endsWith("-bound")
            ? { signer_id: GRANT_SIGNER.signer_id, account: ROOT_ACCOUNT }
            : id.endsWith("-elsewhere")
              ? { signer_id: "signer-other-device", account: ROOT_ACCOUNT }
              : null,
  };
}

/** A link from a second device's passkey to ROOT_ACCOUNT, as the relay reads it. */
function portalLink(id: string): PortalLink {
  const profile = {
    version: "oaath.owner-credential-profile/v1",
    kind: "webauthn",
    publicKey: KNOWN_PUBLIC_KEY,
    authenticatorIdHash: keccak256(KNOWN_CREDENTIAL_BYTES),
  } as const;
  const message = {
    account: ROOT_ACCOUNT.address,
    signerProfileHash: hashOwnerCredentialProfile(profile),
    role: "permission",
    issuedAt: NOW,
    expiresAt: NOW + 3600,
    nonce: id,
  } as const;
  const types = {
    MembershipApproval: [
      { name: "account", type: "address" },
      { name: "signerProfileHash", type: "bytes32" },
      { name: "role", type: "string" },
      { name: "issuedAt", type: "uint64" },
      { name: "expiresAt", type: "uint64" },
      { name: "nonce", type: "string" },
    ],
  } as const;
  const digest = hashTypedData({
    domain: { name: "OAAth", version: "1" },
    types,
    primaryType: "MembershipApproval",
    message: { ...message, issuedAt: BigInt(NOW), expiresAt: BigInt(NOW + 3600) },
  });
  return {
    link_id: id,
    status: "pending",
    account_id: ROOT_ACCOUNT.account_id,
    address: ROOT_ACCOUNT.address,
    signer: {
      signer_id: "signer-second-device",
      kind: "webauthn",
      profile,
      profile_hash: message.signerProfileHash,
    },
    label: "Second device",
    role: "permission",
    expires_at: NOW + 3600,
    typed_data: {
      types: {
        EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
        ],
        ...types,
      },
      primaryType: "MembershipApproval",
      domain: { name: "OAAth", version: "1" },
      message,
    },
    // A relay that shows one signer but asks for a signature over another.
    digest: id === "link-tampered" ? `0x${"77".repeat(32)}` : digest,
    grant_id: null,
  };
}

const PAYMENTS: PolicyTemplate = {
  template_id: "template-payments",
  name: "Payments",
  policy: {
    calls: [{ target: `0x${"aa".repeat(20)}`, selector: "0xa9059cbb", valueLimit: "0" }],
    perChainOperationLimit: { count: 10, intervalSeconds: 86_400 },
  },
  lifetime_seconds: 30 * 86_400,
  created_at: NOW,
  updated_at: NOW,
};

async function stubRelay(path: string, method: string, body: unknown) {
  const link = /^\/portal\/links\/(link-[\w-]+)$/u.exec(path);
  if (link?.[1] && method === "GET") return portalLink(link[1]);
  if (
    (path === `/portal/accounts/${ROOT_ACCOUNT.account_id}/policies` ||
      path === "/portal/accounts/account-signer-first-account/policies") &&
    method === "GET"
  )
    return { policies: [PAYMENTS] };
  if (path === `/portal/accounts/${ROOT_ACCOUNT.account_id}/requests` && method === "GET")
    return { requests: [] };
  if (path === `/portal/accounts/${ROOT_ACCOUNT.account_id}/members` && method === "GET")
    return {
      revocation_grant_ids: revocationMemberEnabled ? ["grant-revocation-observe"] : [],
      members: [
        {
          signer_id: GRANT_SIGNER.signer_id,
          kind: GRANT_SIGNER.profile.kind,
          profile: GRANT_SIGNER.profile,
          role: "root",
          link_id: null,
          label: null,
          grant_id: null,
          joined_at: NOW,
          status: "active",
          suspended_at: null,
        },
        ...(revocationMemberEnabled
          ? [
              {
                signer_id: "signer-suspended-dapp",
                kind: "ecdsa" as const,
                profile: {
                  version: "oaath.owner-credential-profile/v1" as const,
                  kind: "ecdsa" as const,
                  address: `0x${"d9".repeat(20)}` as const,
                },
                role: "permission" as const,
                link_id: null,
                label: "Suspended Dapp",
                grant_id: "grant-revocation-observe",
                joined_at: NOW,
                status: "suspended" as const,
                suspended_at: NOW,
              },
            ]
          : []),
      ],
    } satisfies MembersResponse;
  if (path === "/portal/grants/grant-revocation-observe/revocation" && method === "GET") {
    const next = revocationSequence.length > 1 ? revocationSequence.shift() : revocationSequence[0];
    return next ?? null;
  }
  if (path === "/portal/accounts/account-signer-first-account/members" && method === "GET")
    return { members: [], revocation_grant_ids: [] };
  // A relay that prepares the dapp's grant instead of the member's.
  if (path === "/portal/links/link-template/prepare" && method === "POST")
    return grantPreparation(ROOT_ACCOUNT);
  const grant =
    /^\/portal\/transactions\/(par-grant(?:-tampered|-bound|-elsewhere|-offline|-member-bound|-member-fail)?)(\/prepare)?$/u.exec(
      path,
    );
  if (grant?.[1] && !grant[2] && method === "GET") return grantTransaction(grant[1]);
  if (grant?.[1] && grant[2] && method === "POST") {
    const prepared = grantPreparation(
      grant[1] === "par-grant-offline" ? OFFLINE_ACCOUNT : ROOT_ACCOUNT,
    );
    return grant[1] === "par-grant-tampered"
      ? {
          ...prepared,
          signing_request: { ...prepared.signing_request, expectedDigest: `0x${"66".repeat(32)}` },
        }
      : prepared;
  }
  if (path === "/portal/transactions/par-1" && method === "GET")
    return {
      transaction_id: "par-1",
      client_id: "client-1",
      client_name: "Example Dapp",
      redirect_origin: origin,
      authorization_details: [],
      scopes: [],
      expires_at: Math.floor(Date.now() / 1000) + 600,
      bound: null,
    } satisfies PortalTransaction;
  if (path === "/portal/sessions/challenge" && method === "POST")
    return {
      nonce: NONCE,
      expires_at: NOW + 300,
      ...((body as { signer_id?: string }).signer_id ? { message: SIWE_MESSAGE } : {}),
    } satisfies ChallengeResponse;
  if (path === "/portal/sessions" && method === "POST")
    return {
      signer_id: (body as { signer_id: string }).signer_id,
      expires_at: NOW + 1800,
    } satisfies SignInResponse;
  if (path === "/portal/sessions" && method === "DELETE") return {};
  if (path === "/portal/signers" && method === "POST")
    return { signer_id: "signer-passkey" } satisfies RegisterSignerResponse;
  const listed = /^\/portal\/signers\/([\w-]+)\/accounts$/u.exec(path);
  if (listed?.[1] && method === "GET")
    return { accounts: accounts.get(listed[1]) ?? [] } satisfies SignerAccountsResponse;
  if (path === "/portal/accounts" && method === "POST") {
    const signer = (body as { root_signer_id: string }).root_signer_id;
    const created = {
      account_id: `account-${signer}`,
      address: `0x${"ab".repeat(20)}`,
      profile: {
        version: "oaath.kernel-account-profile/v1",
        kind: "kernel",
        accountIndex: "0",
        kernelVersion: "0.4.0",
        factoryRoute: "kernel_factory",
        entryPoint: { version: "0.9" },
        ownerCredential: WALLET_SIGNER.profile,
      },
    } satisfies CreateAccountResponse;
    accounts.set(signer, [{ ...created, role: "root", status: "active" }]);
    return created;
  }
  const pendingMatch = /^\/portal\/requests\/(par-[\w-]+)$/u.exec(path);
  if (pendingMatch?.[1] && method === "GET")
    return pendingRequests.get(pendingMatch[1])?.view ?? null;
  const redirectMatch = /^\/portal\/transactions\/(par-[\w-]+)\/redirect$/u.exec(path);
  if (redirectMatch?.[1] && method === "GET") {
    const entry = pendingRequests.get(redirectMatch[1]);
    return entry ? ({ redirect: entry.redirect } satisfies RedirectResponse) : null;
  }
  const decisionMatch = /^\/portal\/transactions\/(par-[\w-]+)\/decision$/u.exec(path);
  if (decisionMatch?.[1] && method === "POST") {
    const id = decisionMatch[1];
    const decision = body as DecisionRequest;
    if (id === "par-grant-member-fail" && decision.outcome === "request_approval") {
      return new StubResponse(403, { error: { code: "relay_forbidden" } });
    }
    const redirect =
      decision.outcome === "cancelled"
        ? `${origin}/dapp/callback?error=access_denied&state=s`
        : `${origin}/dapp/callback?code=code-1&state=s`;
    if (decision.outcome === "request_approval") {
      const prepared = grantPreparation(MEMBER_ACCOUNT);
      pendingRequests.set(id, {
        redirect,
        view: {
          request_id: id,
          status: "pending",
          account_id: MEMBER_ACCOUNT.account_id,
          address: MEMBER_ACCOUNT.address,
          client_name: "Example Dapp",
          redirect_origin: origin,
          member: {
            signer_id: GRANT_SIGNER.signer_id,
            kind: GRANT_SIGNER.profile.kind,
            profile: GRANT_SIGNER.profile,
          },
          permission_request: prepared.permission_request,
          chains: GRANT_DETAIL.chains,
          created_at: NOW,
          expires_at: GRANT_DETAIL.expires_at,
        },
      });
    }
    return { redirect } satisfies RedirectResponse;
  }
  if (path === `/portal/signers/by-credential/${KNOWN_CREDENTIAL}` && method === "GET")
    return {
      signer_id: "signer-known-passkey",
      kind: "webauthn",
      profile: {
        version: "oaath.owner-credential-profile/v1",
        kind: "webauthn",
        publicKey: KNOWN_PUBLIC_KEY,
        authenticatorIdHash: keccak256(KNOWN_CREDENTIAL_BYTES),
      },
    } satisfies IdentifiedSigner;
  return null;
}

/** A contract with code but no Kernel implementation slot, on the stub chain. */
const PLAIN_CONTRACT = `0x${"c0".repeat(20)}`;

/** The stub chain for the import screen: one plain contract, nothing else deployed. */
function stubChain(body: unknown): unknown {
  const answer = (call: { id: unknown; method: string; params: unknown[] }) => {
    const result =
      call.method === "eth_chainId"
        ? "0x66eee"
        : call.method === "eth_getCode"
          ? String(call.params[0]).toLowerCase() === PLAIN_CONTRACT
            ? "0x6000"
            : "0x"
          : call.method === "eth_getStorageAt"
            ? `0x${"00".repeat(32)}`
            : null;
    return { jsonrpc: "2.0", id: call.id, result };
  };
  return Array.isArray(body) ? body.map(answer) : answer(body as Parameters<typeof answer>[0]);
}

beforeAll(async () => {
  await access(join(DIST, "index.html"));
  accounts.set(GRANT_SIGNER.signer_id, [ROOT_ACCOUNT, MEMBER_ACCOUNT]);
  server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");
    let raw = "";
    for await (const chunk of request) raw += chunk;
    const body = raw ? (JSON.parse(raw) as unknown) : null;
    if (url.pathname.startsWith("/portal/")) {
      calls.push({ method: request.method ?? "GET", path: url.pathname, body });
      const result = await stubRelay(url.pathname, request.method ?? "GET", body);
      if (result instanceof StubResponse) return json(response, result.status, result.body);
      if (url.pathname === "/portal/accounts" && request.method === "POST" && lostCreationReply) {
        const reply = lostCreationReply;
        lostCreationReply = null;
        await reply;
        return response.destroy();
      }
      return result === null
        ? json(response, 404, { error: { code: "relay_not_found" } })
        : json(response, 200, result);
    }
    if (url.pathname.startsWith("/rpc/") && rpcDown) {
      rpcHits += 1;
      return response.destroy();
    }
    if (url.pathname === "/rpc/421614") return json(response, 200, stubChain(body));
    if (url.pathname.startsWith("/dapp/")) {
      response.writeHead(200, { "content-type": "text/html" });
      return response.end("<!doctype html><title>dapp</title>");
    }
    const file = url.pathname.startsWith("/assets/") ? url.pathname : "/index.html";
    const type = file.endsWith(".js")
      ? "text/javascript"
      : file.endsWith(".css")
        ? "text/css"
        : "text/html";
    try {
      const content = await readFile(join(DIST, file));
      response.writeHead(200, { "content-type": type });
      response.end(content);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("no port");
  // localhost is a secure context, so WebAuthn runs without TLS.
  origin = `http://localhost:${address.port}`;
  const candidates = [
    process.env.PUPPETEER_EXECUTABLE_PATH,
    process.env.CHROME_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
  ].filter((path): path is string => Boolean(path));
  let executablePath: string | undefined;
  for (const path of candidates) {
    try {
      await access(path);
      executablePath = path;
      break;
    } catch {}
  }
  if (!executablePath) throw new Error("Chrome is required for the portal browser test");
  browser = await puppeteer.launch({
    executablePath,
    headless: true,
    args: ["--no-sandbox", "--disable-background-networking"],
  });
});

afterAll(async () => {
  await browser?.close();
  await new Promise((resolve) => server?.close(resolve));
});

/**
 * An EIP-6963 wallet in every document of `page`, recording each method and
 * `personal_sign` request. It signs nothing real: the stub relay accepts any proof.
 */
async function installWallet(
  page: Page,
  name = "Test Wallet",
  rdns = "test.wallet",
  delay = 0,
  address = `0x${(rdns === "test.wallet" ? "11" : "22").repeat(20)}`,
) {
  await page.evaluateOnNewDocument(
    (wallet: { name: string; rdns: string; address: string; delay: number }) => {
      const methods: string[] = [];
      const signed: unknown[] = [];
      Object.assign(window, { walletMethods: methods, walletSigned: signed });
      const provider = {
        request: async ({ method, params }: { method: string; params?: unknown }) => {
          methods.push(method);
          const signTypedData = (window as unknown as { signTypedData?: (data: string) => string })
            .signTypedData;
          if (method === "eth_signTypedData_v4" && signTypedData)
            return signTypedData((params as string[])[1]!);
          if (method === "personal_sign") {
            signed.push(params);
            return `0x${"99".repeat(65)}`;
          }
          return [wallet.address];
        },
      };
      window.addEventListener("eip6963:requestProvider", () =>
        setTimeout(
          () =>
            window.dispatchEvent(
              new CustomEvent("eip6963:announceProvider", {
                detail: Object.freeze({
                  info: { uuid: wallet.rdns, name: wallet.name, icon: "", rdns: wallet.rdns },
                  provider,
                }),
              }),
            ),
          wallet.delay,
        ),
      );
    },
    {
      name,
      rdns,
      delay,
      address,
    },
  );
}

function walletMethods(page: Page) {
  return page.evaluate(() => (window as unknown as { walletMethods: string[] }).walletMethods);
}

async function openPortal(
  seed: readonly RememberedSigner[],
  transaction = "par-1",
  wallet = true,
  ready = "#signer-heading",
): Promise<Page> {
  const page = await browser.newPage();
  await page.setViewport({ width: 390, height: 844 });
  if (wallet) await installWallet(page);
  await page.evaluateOnNewDocument((signers: string) => {
    localStorage.setItem("oaath.portal.signers/v1", signers);
  }, JSON.stringify(seed));
  await page.goto(
    `${origin}/authorize?client_id=client-1&request_uri=urn:ietf:params:oauth:request_uri:${transaction}`,
  );
  await page.waitForSelector(ready);
  return page;
}

async function clickText(page: Page, text: string) {
  await page.waitForFunction(() =>
    document.getAnimations().every((animation) => animation.playState !== "running"),
  );
  await page.locator(`::-p-text(${text})`).click();
}

async function capture(page: Page, name: string) {
  if (!CAPTURES) return;
  const previous = page.viewport();
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  await page.evaluate(() => document.fonts.ready);
  for (const width of [390, 1440]) {
    await page.setViewport({ width, height: 1000 });
    await page.screenshot({ path: join(CAPTURES, `${name}-${width}.png`), fullPage: true });
  }
  if (previous) await page.setViewport(previous);
}

describe("portal in Chrome", () => {
  it("links the portal home to account management", async () => {
    const page = await browser.newPage();
    await page.goto(origin);
    await page.waitForSelector(".home-action");
    await capture(page, "home");
    expect(await page.$eval(".home-action", (node) => node.getAttribute("href"))).toBe("/accounts");
    await page.close();
  });

  it("gives portal entry and authorization errors a first-tab exit to OAAth", async () => {
    const page = await browser.newPage();
    try {
      for (const [path, title, captureName] of [
        ["/accounts", "Manage your accounts", "account-entry"],
        ["/developers", "Developer console", "developer-entry"],
        [
          "/authorize?return_to=https://invalid.example",
          "This sign-in link is incomplete",
          "incomplete-auth",
        ],
      ] as const) {
        await page.goto(`${origin}${path}`);
        await page.waitForSelector("main h1");
        expect(
          await page.$$eval("main h1", (nodes) => nodes.map((node) => node.textContent)),
        ).toEqual([title]);
        await page.keyboard.press("Tab");
        expect(await page.evaluate(() => document.activeElement?.textContent)).toBe(
          "Back to OAAth",
        );
        expect(await page.evaluate(() => document.activeElement?.getAttribute("href"))).toBe("/");
        await capture(page, captureName);
      }
      await Promise.all([page.waitForNavigation(), page.keyboard.press("Enter")]);
      expect(page.url()).toBe(`${origin}/`);
    } finally {
      await page.close();
    }
  });

  it("always shows the signer screen, then creates an account and returns to the dapp", async () => {
    const page = await openPortal([WALLET_SIGNER]);
    expect(await page.$eval("#signer-heading", (node) => node.textContent)).toBe(
      "How would you like to sign in?",
    );
    expect(await page.$("#wallet-method")).not.toBeNull();
    expect(await page.$("::-p-text(Test Wallet)")).toBeNull();
    expect(await page.$("::-p-text(Add signer)")).not.toBeNull();
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await capture(page, "1-signers");

    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("::-p-text(This signer has no account yet.)");
    expect(
      await page.$eval(
        "::-p-text(Link to an existing account)",
        (node) => (node as HTMLButtonElement).disabled,
      ),
    ).toBe(false);
    await capture(page, "2-accounts-empty");
    await clickText(page, "Create account");
    await page.waitForSelector("::-p-text(0xabab…abab)");
    await capture(page, "3-account-created");
    expect(await walletMethods(page)).toEqual(["eth_requestAccounts", "personal_sign"]);
    await Promise.all([page.waitForNavigation(), clickText(page, "0xabab…abab")]);
    expect(page.url()).toBe(`${origin}/dapp/callback?code=code-1&state=s`);
    expect(calls.filter((call) => call.method === "POST")).toEqual([
      {
        method: "POST",
        path: "/portal/sessions/challenge",
        body: { signer_id: "signer-wallet" },
      },
      {
        method: "POST",
        path: "/portal/sessions",
        body: { signer_id: "signer-wallet", nonce: NONCE, signature: `0x${"99".repeat(65)}` },
      },
      {
        method: "POST",
        path: "/portal/accounts",
        body: {
          root_signer_id: "signer-wallet",
          creation_key: expect.stringMatching(/^[0-9a-f]{32}$/u),
        },
      },
      {
        method: "POST",
        path: "/portal/transactions/par-1/decision",
        body: {
          signer_id: "signer-wallet",
          account_id: "account-signer-wallet",
          outcome: "approved",
        },
      },
    ]);
    await page.close();
  });

  it.each([true, false])(
    "opens an account deep link only after its owner signs in (owned: %s)",
    async (owned) => {
      const page = await openPortal([GRANT_SIGNER]);
      const address = owned ? ROOT_ACCOUNT.address : `0x${"cd".repeat(20)}`;
      await page.goto(`${origin}/accounts?account=${address}`);
      await page.waitForSelector("#signer-heading");
      expect(await page.$("#account-members-heading")).toBeNull();
      await page.locator("#wallet-method").click();
      await clickText(page, "Test Wallet");
      if (owned) await page.waitForSelector("#account-members-heading");
      else {
        await page.waitForSelector(`button[aria-label='Smart account ${ROOT_ACCOUNT.address}']`);
        expect(await page.$("#account-members-heading")).toBeNull();
      }
      await page.close();
    },
  );

  it("creates the first account with one key, keeps a policy, and signs out from Accounts", async () => {
    calls.length = 0;
    const page = await openPortal([{ ...WALLET_SIGNER, signer_id: "signer-first-account" }]);
    let dropReply = () => {};
    try {
      await page.goto(`${origin}/accounts`);
      await page.locator("#wallet-method").click();
      await clickText(page, "Test Wallet");
      await page.waitForSelector("::-p-text(This signer has no accounts yet.)");
      await capture(page, "first-account");
      lostCreationReply = new Promise((resolve) => {
        dropReply = resolve;
      });
      await clickText(page, "Create account");
      expect(await page.$("button[disabled]::-p-text(Creating account…)")).not.toBeNull();
      expect(await page.$("button[disabled]::-p-text(Sign out)")).not.toBeNull();
      dropReply();
      await page.waitForSelector("#account-members-heading");
      await page.waitForSelector(`button[aria-label="Delete ${PAYMENTS.name}"]`);
      const createCalls = calls.filter(
        (call) => call.path === "/portal/accounts" && call.method === "POST",
      );
      expect(createCalls).toHaveLength(2);
      expect(
        new Set(createCalls.map((call) => (call.body as { creation_key: string }).creation_key))
          .size,
      ).toBe(1);

      await page.locator(`button[aria-label="Delete ${PAYMENTS.name}"]`).click();
      await clickText(page, "Keep");
      expect(await page.$(`button[aria-label="Delete ${PAYMENTS.name}"]`)).not.toBeNull();
      expect(calls.some((call) => call.method === "DELETE")).toBe(false);

      await clickText(page, "Sign out");
      await page.waitForSelector("#signer-heading");
      expect(await page.$("#account-members-heading")).toBeNull();
      expect(calls.at(-1)).toMatchObject({ method: "DELETE", path: "/portal/sessions" });
    } finally {
      dropReply();
      lostCreationReply = null;
      await page.close();
    }
  });

  it("waits for delayed wallet announcements before showing an empty state", async () => {
    const page = await browser.newPage();
    await page.evaluateOnNewDocument(() => {
      localStorage.clear();
      Object.assign(window, { sawEmptyWallets: false });
      new MutationObserver(() => {
        if (document.body?.textContent?.includes("No browser wallet found."))
          Object.assign(window, { sawEmptyWallets: true });
      }).observe(document, { subtree: true, childList: true, characterData: true });
    });
    await installWallet(page, "Delayed Wallet", "test.delayed", 250);
    await page.goto(`${origin}/accounts`);
    await page.locator("#wallet-method").click();
    await page.waitForSelector("::-p-text(Delayed Wallet)");
    expect(
      await page.evaluate(
        () => (window as unknown as { sawEmptyWallets: boolean }).sawEmptyWallets,
      ),
    ).toBe(false);
    expect(await walletMethods(page)).toEqual([]);
    await page.close();
  });

  it("nests wallets without signing in, restores keyboard focus, and forgets only the saved entry", async () => {
    const page = await openPortal([WALLET_SIGNER]);
    const before = calls.length;
    await page.locator("#wallet-method").click();
    await page.waitForSelector("[data-signer-kind='wallet']");
    expect(await walletMethods(page)).toEqual([]);
    expect(calls.slice(before)).toEqual([]);
    await capture(page, "wallets");
    await clickText(page, "Back");
    expect(await page.evaluate(() => document.activeElement?.id)).toBe("wallet-method");
    await page.keyboard.press("Enter");
    await page.waitForSelector("[data-signer-kind='wallet']");
    await page.locator("button[aria-label='Forget Test Wallet from this browser']").click();
    await capture(page, "forget-signer");
    await clickText(page, "Keep signer");
    expect(await page.$("[data-signer-kind='wallet']")).not.toBeNull();
    await page.locator("button[aria-label='Forget Test Wallet from this browser']").click();
    await clickText(page, "Forget signer");
    expect(await page.$("[data-signer-kind='wallet']")).toBeNull();
    expect(await page.evaluate(() => localStorage.getItem("oaath.portal.signers/v1"))).toBe("[]");
    expect(calls.slice(before)).toEqual([]);
    expect(await walletMethods(page)).toEqual([]);
    const reloaded = await browser.newPage();
    await reloaded.goto(`${origin}/accounts`);
    await reloaded.waitForSelector("#wallet-method");
    await reloaded.click("#wallet-method");
    expect(await reloaded.$("[data-signer-kind='wallet']")).toBeNull();
    await reloaded.close();
    await page.close();
  });

  it("adds a passkey signer and signs it in with an assertion over the relay's nonce", async () => {
    calls.length = 0;
    // No wallet is announced, so the empty state is the settled list, not the
    // frame before EIP-6963 discovery answers.
    const page = await openPortal([], "par-1", false);
    const session = await page.createCDPSession();
    await session.send("WebAuthn.enable");
    await session.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });
    expect(await page.$("::-p-text(No signers on this browser yet.)")).not.toBeNull();
    await clickText(page, "Add signer");
    // Wait for the newly mounted Add signer panel before checking its motion.
    await page.waitForSelector("#add-wallet-method");
    await clickText(page, "Wallet");
    // React updates this text node in place; poll its content rather than the
    // text selector's cached candidate from the discovery loading state.
    await page.waitForFunction(() =>
      document.querySelector(".empty-state")?.textContent?.startsWith("No browser wallet found."),
    );
    expect(await page.$("::-p-text(Phone)")).toBeNull();
    await capture(page, "4-empty-wallets");
    await clickText(page, "Back");
    await clickText(page, "Add signer");
    await capture(page, "4-add-signer");
    await clickText(page, "New passkey");
    await page.waitForSelector("#account-heading");
    const signIn = calls.find((call) => call.path === "/portal/sessions");
    expect(signIn?.body).toMatchObject({
      signer_id: "signer-passkey",
      nonce: NONCE,
      signature: expect.stringMatching(/^0x[0-9a-f]+$/u),
    });
    const [register] = calls.filter((call) => call.path === "/portal/signers");
    if (!register) throw new Error("the passkey signer was not registered");
    const profile = (register.body as { profile: Record<string, string> }).profile;
    expect(profile.version).toBe("oaath.owner-credential-profile/v1");
    expect(profile.kind).toBe("webauthn");
    expect(profile.publicKey).toMatch(/^0x04[0-9a-f]{128}$/u);
    const remembered = await page.evaluate(() => localStorage.getItem("oaath.portal.signers/v1"));
    expect(JSON.parse(remembered ?? "[]")[0]).toMatchObject({
      signer_id: "signer-passkey",
      kind: "passkey",
    });
    await page.close();
  });

  it("connects an EIP-6963 wallet and signs in with personal_sign of the relay's message", async () => {
    calls.length = 0;
    const page = await browser.newPage();
    await installWallet(page, "Fixture Wallet", "test.fixture");
    await page.goto(
      `${origin}/authorize?client_id=client-1&request_uri=urn:ietf:params:oauth:request_uri:par-1`,
    );
    await clickText(page, "Add signer");
    await clickText(page, "Wallet");
    await clickText(page, "Fixture Wallet");
    await page.waitForSelector("#account-heading");
    expect(await walletMethods(page)).toEqual([
      "eth_requestAccounts",
      "eth_requestAccounts",
      "personal_sign",
    ]);
    expect(
      await page.evaluate(() => (window as unknown as { walletSigned: unknown[] }).walletSigned),
    ).toEqual([[`0x${Buffer.from(SIWE_MESSAGE).toString("hex")}`, `0x${"22".repeat(20)}`]]);
    const [register] = calls.filter((call) => call.path === "/portal/signers");
    expect(register?.body).toEqual({
      profile: {
        version: "oaath.owner-credential-profile/v1",
        kind: "ecdsa",
        address: `0x${"22".repeat(20)}`,
      },
    });
    await page.close();
  });

  async function withResidentPasskey(page: Page, credential: Buffer) {
    const session = await page.createCDPSession();
    await session.send("WebAuthn.enable");
    const { authenticatorId } = await session.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
      },
    });
    await session.send("WebAuthn.addCredential", {
      authenticatorId,
      credential: {
        credentialId: credential.toString("base64"),
        isResidentCredential: true,
        rpId: "localhost",
        privateKey: KNOWN_KEY.privateKey
          .export({ type: "pkcs8", format: "der" })
          .toString("base64"),
        userHandle: Buffer.from("user").toString("base64"),
        signCount: 0,
      },
    });
  }

  it("recognises a passkey from another browser by its credential ID alone", async () => {
    calls.length = 0;
    const page = await openPortal([]);
    await withResidentPasskey(page, KNOWN_CREDENTIAL_BYTES);
    await clickText(page, "Use a passkey from another device or browser");
    // The account list has loaded only once its request has been answered.
    await page.waitForSelector("::-p-text(This signer has no account yet.)");
    // One assertion both names the passkey and signs the relay's nonce.
    expect(calls.map((call) => `${call.method} ${call.path}`)).toEqual([
      "GET /portal/transactions/par-1",
      "POST /portal/sessions/challenge",
      `GET /portal/signers/by-credential/${KNOWN_CREDENTIAL}`,
      "POST /portal/sessions",
      "GET /portal/signers/signer-known-passkey/accounts",
    ]);
    const remembered = await page.evaluate(() => localStorage.getItem("oaath.portal.signers/v1"));
    expect(JSON.parse(remembered ?? "[]")[0]).toMatchObject({
      signer_id: "signer-known-passkey",
      kind: "passkey",
      credentialId: KNOWN_CREDENTIAL,
      profile: { kind: "webauthn", publicKey: KNOWN_PUBLIC_KEY },
    });
    await page.close();
  });

  it("says an unknown passkey is not registered with OAAth", async () => {
    const page = await openPortal([]);
    await withResidentPasskey(page, Buffer.from("unknown-passkey-01"));
    await clickText(page, "Use a passkey from another device or browser");
    const alert = await page.waitForSelector("[role=alert]");
    expect(await alert?.evaluate((node) => node.textContent)).toContain(
      "isn't registered with OAAth",
    );
    await page.close();
  });

  it("cancels from the account screen with access_denied", async () => {
    calls.length = 0;
    const page = await openPortal([WALLET_SIGNER]);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("#account-heading");
    // The account the first test created is listed with its role as "Owner".
    await page.waitForSelector("::-p-text(Smart account · Owner)");
    await Promise.all([page.waitForNavigation(), clickText(page, "Cancel and return to the app")]);
    expect(new URL(page.url()).searchParams.get("error")).toBe("access_denied");
    expect(calls.at(-1)).toEqual({
      method: "POST",
      path: "/portal/transactions/par-1/decision",
      body: { outcome: "cancelled" },
    });
    await page.close();
  });

  it("shows a grant's signer and policy, and offers member accounts for the owner to approve", async () => {
    calls.length = 0;
    const page = await openPortal([GRANT_SIGNER], "par-grant");
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("::-p-text(0xabab…abab)");
    // A member account is offered too: its grant request goes to the owner.
    expect(await page.$("::-p-text(0xcdcd…cdcd)")).not.toBeNull();
    await capture(page, "5-grant-accounts");
    await clickText(page, "0xabab…abab");
    const review = await page.waitForSelector(".review");
    const text = await review?.evaluate((node) => (node as HTMLElement).innerText);
    expect(text).toContain(`Ethereum key 0x${"d1".repeat(20)}`);
    expect(text).toContain("transfer");
    expect(text).toContain("Sends up to 0.5 ETH");
    expect(text).toContain("0xdeadbeef");
    expect(text).toContain("Up to 3 operations per chain in total");
    expect(text).toContain("Base");
    expect(await page.$("::-p-text(Signing in by itself approves nothing.)")).not.toBeNull();
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await capture(page, "6-grant-review");
    expect(calls.at(-1)).toEqual({
      method: "POST",
      path: "/portal/transactions/par-grant/prepare",
      body: { signer_id: "signer-grant", account_id: "account-grant-root" },
    });
    await clickText(page, "Change account");
    await page.waitForSelector("#account-heading");
    await page.waitForSelector("::-p-text(0xcdcd…cdcd)");
    expect(calls.some((call) => call.path.endsWith("/decision"))).toBe(false);
    expect(await walletMethods(page)).toEqual(["eth_requestAccounts", "personal_sign"]);
    await page.close();
  });

  it("hides the member request link before Send, shows pending link/QR and Return after acceptance, recovers on reload, and never repeats decision on Return", async () => {
    calls.length = 0;
    pendingRequests.delete("par-grant");
    const page = await openPortal([GRANT_SIGNER], "par-grant");
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await clickText(page, "0xcdcd…cdcd");
    await page.waitForSelector("#ask-heading");
    expect(await page.$("#request-url")).toBeNull();
    expect(await page.$("::-p-text(Copy link)")).toBeNull();
    expect(await page.$("::-p-text(Return to Example Dapp)")).toBeNull();

    await clickText(page, "Send request to the owner");
    await page.waitForSelector("#ask-sent-heading");
    const url = await page.$eval("#request-url", (node) => node.textContent);
    expect(url).toBe(`${origin}/requests/par-grant`);
    expect(await page.$("::-p-text(Approval pending)")).not.toBeNull();
    expect(await page.$("::-p-text(Copy link)")).not.toBeNull();
    expect(await page.$("::-p-text(Return to Example Dapp)")).not.toBeNull();
    expect(calls.filter((call) => call.path.endsWith("/decision"))).toHaveLength(1);

    // Reloading verifies with the relay and stays on the live pending handoff screen.
    await page.reload();
    await page.waitForSelector("#ask-sent-heading");
    expect(await page.$eval("#request-url", (node) => node.textContent)).toBe(
      `${origin}/requests/par-grant`,
    );

    // Returning navigates to the accepted callback without repeating POST /decision.
    await Promise.all([page.waitForNavigation(), clickText(page, "Return to Example Dapp")]);
    expect(new URL(page.url()).searchParams.get("code")).toBe("code-1");
    expect(calls.filter((call) => call.path.endsWith("/decision"))).toHaveLength(1);
    await page.close();
  });

  it("preserves bound member handoff and stays honest without a sent state when submission fails", async () => {
    calls.length = 0;
    pendingRequests.delete("par-grant-member-bound");
    const bound = await openPortal([GRANT_SIGNER], "par-grant-member-bound", true, "#ask-heading");
    expect(await bound.$("#request-url")).toBeNull();
    expect(await bound.$(".flow-progress")).toBeNull();
    await clickText(bound, "Send request to the owner");
    await bound.waitForSelector("#ask-sent-heading");
    expect(await bound.$eval("#request-url", (node) => node.textContent)).toBe(
      `${origin}/requests/par-grant-member-bound`,
    );
    await Promise.all([bound.waitForNavigation(), clickText(bound, "Return to Example Dapp")]);
    expect(new URL(bound.url()).searchParams.get("code")).toBe("code-1");
    expect(calls.filter((call) => call.path.endsWith("/decision"))).toHaveLength(1);
    await bound.close();

    calls.length = 0;
    pendingRequests.delete("par-grant-member-fail");
    const failing = await openPortal([GRANT_SIGNER], "par-grant-member-fail");
    await failing.locator("#wallet-method").click();
    await clickText(failing, "Test Wallet");
    await clickText(failing, "0xcdcd…cdcd");
    await failing.waitForSelector("#ask-heading");
    await clickText(failing, "Send request to the owner");
    const alert = await failing.waitForSelector("[role=alert]");
    expect(await alert?.evaluate((node) => node.textContent)).toContain(
      "can't send an approval request",
    );
    expect(await failing.$("#ask-sent-heading")).toBeNull();
    expect(await failing.$("#request-url")).toBeNull();
    expect(await failing.$("::-p-text(Return to Example Dapp)")).toBeNull();
    expect(calls.some((call) => call.path.endsWith("/redirect"))).toBe(false);
    await failing.close();
  });

  it("opens a request the dapp's login bound on the review, with no signer or account picker", async () => {
    calls.length = 0;
    const page = await openPortal([GRANT_SIGNER], "par-grant-bound", true, "#review-heading");
    const review = await page.waitForSelector(".review");
    expect(await review?.evaluate((node) => (node as HTMLElement).innerText)).toContain("transfer");
    await page.waitForSelector("::-p-text(Approve and sign):not([disabled])");
    expect(await page.$("#signer-heading")).toBeNull();
    expect(await page.$("#account-heading")).toBeNull();
    expect(await page.$(".flow-progress")).toBeNull();
    expect(await page.$("button::-p-text(Change account)")).toBeNull();
    await capture(page, "6b-grant-bound-review");
    // Nothing was signed in: the root's one signature is the whole proof.
    expect(calls.map((call) => call.path)).toEqual([
      "/portal/transactions/par-grant-bound",
      "/portal/transactions/par-grant-bound/prepare",
    ]);
    expect(calls.at(-1)?.body).toEqual({
      signer_id: "signer-grant",
      account_id: "account-grant-root",
    });
    expect(await walletMethods(page)).toEqual([]);
    await page.close();
  });

  it("signs an undeployed imported Kernel 0.3.3 account's approval while every RPC fails", async () => {
    calls.length = 0;
    rpcDown = true;
    rpcHits = 0;
    try {
      const page = await browser.newPage();
      let signatures = 0;
      await page.exposeFunction("signTypedData", (data: string) => {
        signatures += 1;
        return OFFLINE_KEY.signTypedData(JSON.parse(data));
      });
      await installWallet(page, "Test Wallet", "test.wallet", 0, OFFLINE_KEY.address);
      await page.evaluateOnNewDocument(
        (signers: string) => {
          localStorage.setItem("oaath.portal.signers/v1", signers);
        },
        JSON.stringify([OFFLINE_SIGNER]),
      );
      await page.goto(
        `${origin}/authorize?client_id=client-1&request_uri=urn:ietf:params:oauth:request_uri:par-grant-offline`,
      );
      await page.waitForSelector("::-p-text(Approve and sign):not([disabled])");
      // The relay prepares with the fresh nonce of an account that is deployed nowhere.
      expect(calls.at(-1)?.body).toEqual({
        signer_id: OFFLINE_SIGNER.signer_id,
        account_id: OFFLINE_ACCOUNT.account_id,
        enable_nonce: "1",
      });
      await clickText(page, "Approve and sign");
      await page.waitForFunction(() => location.pathname === "/dapp/callback");
      const decision = calls.find((call) => call.path.endsWith("/decision"));
      expect(decision?.body).toMatchObject({ outcome: "approved" });
      expect(signatures).toBe(1);
      expect(rpcHits).toBe(0);
      await page.close();
    } finally {
      rpcDown = false;
    }
  });

  it("explains a bound signer this browser cannot use and offers another signer", async () => {
    const page = await openPortal(
      [GRANT_SIGNER],
      "par-grant-elsewhere",
      true,
      "#unavailable-heading",
    );
    expect(await page.$("::-p-text(isn't available in this browser)")).not.toBeNull();
    await clickText(page, "Use a different signer");
    await page.waitForSelector("#signer-heading");
    await page.close();
  });

  it("refuses a signing request whose digest it did not derive, before any wallet prompt", async () => {
    calls.length = 0;
    const page = await openPortal([GRANT_SIGNER], "par-grant-tampered");
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await clickText(page, "0xabab…abab");
    await page.waitForSelector("::-p-text(Approve and sign):not([disabled])");
    await clickText(page, "Approve and sign");
    const alert = await page.waitForSelector("[role=alert]");
    expect(await alert?.evaluate((node) => node.textContent)).toContain("will not sign it");
    // Only the sign-in was signed; the grant typed data never reached the wallet.
    expect(await walletMethods(page)).toEqual(["eth_requestAccounts", "personal_sign"]);
    expect(calls.some((call) => call.path.endsWith("/decision"))).toBe(false);
    await page.close();
  });

  it("shows the invite app on the handoff screen", async () => {
    const page = await openPortal([GRANT_SIGNER]);
    const hash = new URLSearchParams({
      return_origin: "https://invite.example",
      state: "a".repeat(43),
      account: ROOT_ACCOUNT.address,
      label: "Recipient",
    });
    await page.goto(`${origin}/join#${hash}`);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("button::-p-text(Continue to invite.example)");
    await capture(page, "invite-app");
    await page.close();
  });

  it("names the invite app while blocking a handoff for a different account", async () => {
    const page = await openPortal([GRANT_SIGNER]);
    const hash = new URLSearchParams({
      return_origin: "https://invite.example",
      state: "a".repeat(43),
      account: `0x${"22".repeat(20)}`,
      label: "Recipient",
    });
    await page.goto(`${origin}/link/link-tampered#${hash}`);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("::-p-text(Return to invite.example and ask for a new invite)");
    expect(await page.$("::-p-text(Approve and sign)")).toBeNull();
    expect(await walletMethods(page)).not.toContain("eth_signTypedData_v4");
    await page.close();
  });

  it("shows the owner a link request and refuses to sign a digest it did not derive", async () => {
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await installWallet(page);
    await page.evaluateOnNewDocument(
      (signers: string) => {
        localStorage.setItem("oaath.portal.signers/v1", signers);
      },
      JSON.stringify([GRANT_SIGNER]),
    );
    await page.goto(`${origin}/link/link-tampered`);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("::-p-text(Add a signer to your account)");
    const review = await page.$eval("main", (node) => (node as HTMLElement).innerText);
    expect(review).toContain(ROOT_ACCOUNT.address);
    expect(review).toContain("Passkey “Second device”");
    expect(review).toContain("Sign in only");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await capture(page, "7-link-review");
    const before = calls.length;
    await clickText(page, "Approve and sign");
    await page.waitForSelector("::-p-text(doesn't match what you were shown)");
    expect(await walletMethods(page)).not.toContain("eth_signTypedData_v4");
    expect(calls.slice(before).some((call) => call.path.endsWith("/approve"))).toBe(false);
    await page.close();
  });

  it("offers the owner's templates and refuses to sign a grant that is not the member's", async () => {
    const page = await browser.newPage();
    await page.setViewport({ width: 390, height: 844 });
    await installWallet(page);
    await page.evaluateOnNewDocument(
      (signers: string) => {
        localStorage.setItem("oaath.portal.signers/v1", signers);
      },
      JSON.stringify([GRANT_SIGNER]),
    );
    await page.goto(`${origin}/link/link-template`);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await clickText(page, "spend within “Payments”");
    const review = await page.$eval("main", (node) => (node as HTMLElement).innerText);
    expect(review).toContain("1 call · 10 operations per chain a day · 30 days");
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await capture(page, "8-link-template");
    const before = calls.length;
    await clickText(page, "Approve and sign");
    await page.waitForSelector("::-p-text(doesn't match what you were shown)");
    expect(await walletMethods(page)).not.toContain("eth_signTypedData_v4");
    expect(calls.slice(before).some((call) => call.path.endsWith("/approve"))).toBe(false);
    await page.close();
  });

  it("pauses bounded on-chain revocation polling and resumes read-only with Check status without signing or submitting", async () => {
    calls.length = 0;
    revocationMemberEnabled = true;
    const makeView = (status: RevocationView["status"]): RevocationView => ({
      grant_id: "grant-revocation-observe",
      status,
      delivery: "relay",
      action: null,
      install_nonce: "1",
      relay_submits: true,
      packages: [],
      request: null,
      user_operation_hash: `0x${"aa".repeat(32)}`,
      transaction_hash:
        status === "included" || status === "finalized" ? `0x${"bb".repeat(32)}` : null,
    });
    // 1 initial unavailable error -> manual Check status -> 21 included reads (1 manual + 20 auto polls) -> paused -> manual Check status -> finalized.
    revocationSequence = [
      new StubResponse(503, { error: { code: "relay_chain_unavailable" } }),
      ...Array.from({ length: 21 }, () => makeView("included")),
      makeView("finalized"),
    ];
    try {
      const page = await browser.newPage();
      await page.setViewport({ width: 390, height: 844 });
      await installWallet(page);
      await page.evaluateOnNewDocument(
        (signers: string) => {
          localStorage.setItem("oaath.portal.signers/v1", signers);
          const original = window.setTimeout.bind(window);
          window.setTimeout = ((fn: TimerHandler, delay?: number, ...args: unknown[]) =>
            original(fn, delay === 3000 ? 5 : delay, ...args)) as typeof window.setTimeout;
        },
        JSON.stringify([GRANT_SIGNER]),
      );
      await page.goto(`${origin}/accounts`);
      await page.locator("#wallet-method").click();
      await clickText(page, "Test Wallet");
      await clickText(page, "0xabab…abab");
      await page.waitForSelector("::-p-text(Status unavailable.)");
      expect(await page.$("::-p-text(Check status)")).not.toBeNull();

      // First manual Check status recovers from initial unavailable into included, then hits MAX_POLLS=20.
      await clickText(page, "Check status");
      await page.waitForSelector(
        "::-p-text(Automatic checks paused; revocation is still in progress.)",
      );
      const readsBeforeManual = calls.filter(
        (call) => call.path === "/portal/grants/grant-revocation-observe/revocation",
      ).length;
      expect(readsBeforeManual).toBe(22);

      // Second manual Check status observes finalized and stops polling without signing or submitting.
      await clickText(page, "Check status");
      await page.waitForSelector("[data-revocation='finalized']");
      expect(await page.$("::-p-text(Check status)")).toBeNull();
      expect(calls.some((call) => call.path.endsWith("/revocation/prepare"))).toBe(false);
      expect(calls.some((call) => call.path.endsWith("/revocation/sign"))).toBe(false);
      expect(await walletMethods(page)).toEqual(["eth_requestAccounts", "personal_sign"]);
      await page.close();

      // Mid-observation status read failure keeps last status, pauses polling, and lets Check status observe terminal failed.
      calls.length = 0;
      revocationSequence = [
        makeView("included"),
        new StubResponse(503, { error: { code: "relay_chain_unavailable" } }),
        makeView("failed"),
      ];
      const failPage = await browser.newPage();
      await failPage.setViewport({ width: 390, height: 844 });
      await installWallet(failPage);
      await failPage.evaluateOnNewDocument(
        (signers: string) => {
          localStorage.setItem("oaath.portal.signers/v1", signers);
          const original = window.setTimeout.bind(window);
          window.setTimeout = ((fn: TimerHandler, delay?: number, ...args: unknown[]) =>
            original(fn, delay === 3000 ? 5 : delay, ...args)) as typeof window.setTimeout;
        },
        JSON.stringify([GRANT_SIGNER]),
      );
      await failPage.goto(`${origin}/accounts?account=${ROOT_ACCOUNT.address}`);
      await failPage.locator("#wallet-method").click();
      await clickText(failPage, "Test Wallet");
      await failPage.waitForSelector(
        "::-p-text(Automatic checks paused because status couldn't be read. Revocation may still be in progress.)",
      );
      expect(await failPage.$("[data-revocation='included']")).not.toBeNull();
      await clickText(failPage, "Check status");
      await failPage.waitForSelector("[data-revocation='failed']");
      expect(await failPage.$("::-p-text(Check status)")).toBeNull();
      expect(calls.some((call) => call.path.endsWith("/revocation/prepare"))).toBe(false);
      expect(calls.some((call) => call.path.endsWith("/revocation/sign"))).toBe(false);
      await failPage.close();
    } finally {
      revocationMemberEnabled = false;
      revocationSequence = [];
    }
  });
});

describe("importing an existing account", () => {
  it("explains each refusal at phone width without overflowing", async () => {
    const page = await openPortal([WALLET_SIGNER]);
    await page.locator("#wallet-method").click();
    await clickText(page, "Test Wallet");
    await page.waitForSelector("#account-heading");
    await clickText(page, "Import an existing account");
    async function check(address: string) {
      await page.waitForSelector("#import-address");
      await page.$eval("#import-address", (node) => {
        (node as HTMLInputElement).value = "";
      });
      await page.type("#import-address", address);
      await clickText(page, "Check account");
      await page.waitForSelector(".check-fail, .check-unknown");
      return page.$eval("#import-account", (node) => (node as HTMLElement).innerText);
    }
    expect(await check("0x1234")).toContain("Enter the account's 0x address");
    expect(await check(`0x${"12".repeat(20)}`)).toContain(
      "No contract is deployed at this address on Arbitrum Sepolia.",
    );
    expect(await check(PLAIN_CONTRACT)).toContain(
      "This contract is not a Kernel smart account: it has no upgradeable implementation.",
    );
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await capture(page, "5-import-refused");
    await page.close();
  });
});
