import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import { createConnection } from "node:net";
import { JSDOM } from "jsdom";
import { createRoot, createSignal, drainEvaluationDiagnostics, drainLifecycleDiagnostics } from "@barineco/basalt-reactive";
import {
  ADMIN_OAUTH_SCOPE,
  TOPIC_CONNECTION,
  beginAdminOAuth,
  buildLoopbackClientId,
  completeAdminOAuthCallback,
  createDpopAdminSession,
  createIndexedDbOAuthStateStore,
  createMemoryOAuthStateStore,
  createPdsAdminClient,
  createTopicBus,
  createVersionedQuery,
  decodeAuthorizationServerMetadata,
  inspectLoopbackRedirectUri,
  mountPdsDashboard,
  parseHttpBaseUrl,
  parseOAuthCallbackUrl,
  resolveAsRequestTargets,
  type AdminAccountInfo,
  type AdminClientError,
  type AdminClientResult,
  type AdminRepoEntry,
  type DashboardPanelPlugin,
  type InviteCodeRecord,
} from "../src/index.tsx";
import {
  createDashboardProxyServer,
  parseProxyPort,
  validatePdsEndpoint,
} from "../scripts/serve.mjs";

type JsonRecord = Readonly<Record<string, unknown>>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getBoundPort(server: ReturnType<typeof createServer>): number {
  const address = server.address();
  assert.ok(address !== null && typeof address === "object", "Server must be bound to an IP port");
  return address.port;
}

function requireElement<T extends Element>(
  root: ParentNode,
  selector: string,
  ctor: { new (...args: never[]): T },
): T {
  const element = root.querySelector(selector);
  assert.ok(element instanceof ctor, `Expected element matching "${selector}"`);
  return element;
}

function findButtonByText(root: ParentNode, label: string, dom: JSDOM): HTMLButtonElement {
  const found = Array.from(root.querySelectorAll("button")).find(btn => btn.textContent === label);
  assert.ok(found instanceof dom.window.HTMLButtonElement, `Expected button labeled "${label}"`);
  return found;
}

function base64UrlToBuffer(encoded: string): Buffer {
  assert.equal(/^[A-Za-z0-9_-]+$/.test(encoded), true, "Expected strict unpadded base64url string");
  const padLen = (4 - (encoded.length % 4)) % 4;
  const standard = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return Buffer.from(standard, "base64");
}

function sha256Base64UrlNode(input: string): string {
  return createHash("sha256")
    .update(input, "utf8")
    .digest("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

interface MockPdsAccount {
  did: string;
  handle: string;
  indexedAt: string;
  status: string;
  active: boolean;
  rev: string;
  head: string;
  sessionCount: number;
}

interface StoredParRecord {
  readonly requestUri: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scope: string;
  readonly state: string | null;
  readonly codeChallenge: string;
  readonly loginHint: string | null;
  readonly dpopJkt: string;
}

interface StoredCodeRecord {
  readonly code: string;
  readonly did: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scope: string;
  readonly codeChallenge: string;
  readonly dpopJkt: string;
}

interface StoredAccessRecord {
  readonly token: string;
  readonly did: string;
  readonly clientId: string;
  readonly scope: string;
  readonly dpopJkt: string;
  readonly refreshToken: string;
  expired: boolean;
}

interface StoredRefreshRecord {
  readonly token: string;
  readonly did: string;
  readonly clientId: string;
  readonly scope: string;
  readonly dpopJkt: string;
  readonly accessToken: string;
}

interface MockPdsState {
  password: string;
  readonly version: string;
  accounts: MockPdsAccount[];
  invites: InviteCodeRecord[];
  inviteSeq: number;
  statsRequestCount: number;
  accountsRequestCount: number;
  invitesRequestCount: number;
  malformedNextStats: boolean;
  forceNextAdminStatus: { readonly status: number; readonly error: string; readonly message: string } | null;
  asNonceSeq: number;
  rsNonceSeq: number;
  validAsNonces: Set<string>;
  validRsNonces: Set<string>;
  forceNextTokenNonceChallenge: boolean;
  usedDpopJtis: Set<string>;
  parRequests: Map<string, StoredParRecord>;
  authCodes: Map<string, StoredCodeRecord>;
  accessTokens: Map<string, StoredAccessRecord>;
  refreshTokens: Map<string, StoredRefreshRecord>;
  parAttemptCount: number;
  tokenExchangeAttemptCount: number;
  refreshAttemptCount: number;
  refreshSuccessCount: number;
  revokeCalls: Array<{ readonly token: string; readonly clientId: string | null; readonly htu: string }>;
  observedRsHtus: string[];
  observedAsHtus: string[];
  failNextRefresh: boolean;
  scopesSupported: readonly string[];
  refreshSubOverride: string | null;
  onRefreshEntered: (() => void) | null;
  refreshHold: Promise<void> | null;
  tokenSeq: number;
  codeSeq: number;
  parSeq: number;
}

async function readRawBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks);
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const text = (await readRawBody(req)).toString("utf8");
  return text.length > 0 ? JSON.parse(text) : {};
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Readonly<Record<string, string>> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    ...extraHeaders,
  });
  res.end(payload);
}

function checkBasicAuth(req: IncomingMessage, expectedPassword: string): boolean {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Basic ")) return false;
  const decoded = Buffer.from(header.slice(6), "base64").toString("utf8");
  return decoded === `admin:${expectedPassword}`;
}

async function waitFor(condition: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await new Promise(resolve => setTimeout(resolve, 15));
  }
  throw new Error("Timed out waiting for dashboard condition");
}

function createInitialMockState(): MockPdsState {
  return {
    password: "pds-test-secret",
    version: "0.4.0",
    accounts: [
      {
        did: "did:plc:alice000000000000000001",
        handle: "alice.test",
        indexedAt: "2026-12-01T10:00:00Z",
        status: "active",
        active: true,
        rev: "3lb2rev001",
        head: "bafyreialicehead001",
        sessionCount: 2,
      },
      {
        did: "did:plc:bob00000000000000000002",
        handle: "bob.test",
        indexedAt: "2026-12-02T11:30:00Z",
        status: "suspended",
        active: false,
        rev: "3lb2rev002",
        head: "bafyreibobhead002",
        sessionCount: 0,
      },
    ],
    invites: [
      {
        code: "pds-11111111-22222222-33333333",
        available: 2,
        disabled: false,
        forAccount: null,
        uses: [
          {
            usedBy: "did:plc:alice000000000000000001",
            usedAt: "2026-12-05T09:00:00Z",
            state: "consumed",
          },
          {
            usedBy: "did:plc:pending0000000000000001",
            usedAt: "2026-12-05T10:00:00Z",
            state: "reserved",
          },
          {
            usedBy: "did:plc:pending0000000000000002",
            usedAt: "2026-12-05T10:05:00Z",
            state: "reserved",
          },
        ],
        createdAt: "2026-12-05T08:00:00Z",
      },
    ],
    inviteSeq: 1,
    statsRequestCount: 0,
    accountsRequestCount: 0,
    invitesRequestCount: 0,
    malformedNextStats: false,
    forceNextAdminStatus: null,
    asNonceSeq: 0,
    rsNonceSeq: 0,
    validAsNonces: new Set(),
    validRsNonces: new Set(),
    forceNextTokenNonceChallenge: false,
    usedDpopJtis: new Set(),
    parRequests: new Map(),
    authCodes: new Map(),
    accessTokens: new Map(),
    refreshTokens: new Map(),
    parAttemptCount: 0,
    tokenExchangeAttemptCount: 0,
    refreshAttemptCount: 0,
    refreshSuccessCount: 0,
    revokeCalls: [],
    observedRsHtus: [],
    observedAsHtus: [],
    failNextRefresh: false,
    scopesSupported: ["atproto", "transition:generic", "neco:pds.admin"],
    refreshSubOverride: null,
    onRefreshEntered: null,
    refreshHold: null,
    tokenSeq: 0,
    codeSeq: 0,
    parSeq: 0,
  };
}

function buildAccountInfo(account: MockPdsAccount): AdminAccountInfo {
  return {
    did: account.did,
    handle: account.handle,
    indexedAt: account.indexedAt,
    status: account.status,
    active: account.active,
    rev: account.rev,
    sessionCount: account.sessionCount,
  };
}

function buildRepoEntry(account: MockPdsAccount): AdminRepoEntry {
  return {
    did: account.did,
    handle: account.handle,
    head: account.head,
    rev: account.rev,
    active: account.active,
    status: account.status,
  };
}

function issueNonce(state: MockPdsState, namespace: "as" | "rs"): string {
  if (namespace === "as") {
    state.asNonceSeq += 1;
    const nonce = `as-nonce-${state.asNonceSeq}`;
    state.validAsNonces.add(nonce);
    return nonce;
  }
  state.rsNonceSeq += 1;
  const nonce = `rs-nonce-${state.rsNonceSeq}`;
  state.validRsNonces.add(nonce);
  return nonce;
}

async function verifyDpopProofServer(input: {
  readonly state: MockPdsState;
  readonly proofHeader: string | undefined;
  readonly expectedMethod: string;
  readonly expectedHtu: string;
  readonly namespace: "as" | "rs";
  readonly expectedAccessToken?: string;
  readonly forceNonceChallenge?: boolean;
}): Promise<
  | { readonly ok: true; readonly jkt: string; readonly jti: string; readonly htu: string; readonly freshNonce: string }
  | { readonly ok: false; readonly status: number; readonly error: string; readonly description: string; readonly freshNonce: string; readonly wwwAuthenticate?: string }
> {
  const freshNonce = issueNonce(input.state, input.namespace);
  const invalidStatus = input.namespace === "rs" ? 401 : 400;
  const invalidWwwAuth = input.namespace === "rs" ? 'DPoP error="invalid_dpop_proof"' : undefined;

  if (!input.proofHeader || input.proofHeader.length === 0) {
    return {
      ok: false,
      status: invalidStatus,
      error: "invalid_dpop_proof",
      description: "DPoP header is required",
      freshNonce,
      ...(invalidWwwAuth ? { wwwAuthenticate: invalidWwwAuth } : {}),
    };
  }

  const parts = input.proofHeader.split(".");
  if (parts.length !== 3 || parts.some(part => part.length === 0)) {
    return {
      ok: false,
      status: invalidStatus,
      error: "invalid_dpop_proof",
      description: "DPoP proof must have 3 compact JWS segments",
      freshNonce,
      ...(invalidWwwAuth ? { wwwAuthenticate: invalidWwwAuth } : {}),
    };
  }

  const headerRaw: unknown = JSON.parse(base64UrlToBuffer(parts[0]!).toString("utf8"));
  const claimsRaw: unknown = JSON.parse(base64UrlToBuffer(parts[1]!).toString("utf8"));
  const sigBytes = base64UrlToBuffer(parts[2]!);

  assert.ok(isRecord(headerRaw), "DPoP header must be a JSON object");
  assert.ok(isRecord(claimsRaw), "DPoP claims must be a JSON object");
  assert.equal(headerRaw.typ, "dpop+jwt");
  assert.equal(headerRaw.alg, "ES256");
  assert.ok(isRecord(headerRaw.jwk), "DPoP header jwk must be an object");

  const jwkKeys = Object.keys(headerRaw.jwk).sort();
  assert.deepEqual(jwkKeys, ["crv", "kty", "x", "y"], "DPoP jwk must contain ONLY crv, kty, x, y");
  assert.equal(headerRaw.jwk.kty, "EC");
  assert.equal(headerRaw.jwk.crv, "P-256");
  assert.equal(typeof headerRaw.jwk.x, "string");
  assert.equal(typeof headerRaw.jwk.y, "string");
  const x = String(headerRaw.jwk.x);
  const y = String(headerRaw.jwk.y);
  assert.equal(base64UrlToBuffer(x).length, 32);
  assert.equal(base64UrlToBuffer(y).length, 32);
  assert.equal(sigBytes.length, 64);

  const publicKey = await globalThis.crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x, y },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const signingInput = new TextEncoder().encode(`${parts[0]!}.${parts[1]!}`);
  const signatureValid = await globalThis.crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    publicKey,
    sigBytes,
    signingInput,
  );
  assert.equal(signatureValid, true, "DPoP ES256 signature must verify");

  assert.equal(claimsRaw.htm, input.expectedMethod);
  assert.equal(typeof claimsRaw.htu, "string");
  const htu = String(claimsRaw.htu);
  assert.equal(htu.includes("?"), false, `DPoP htu must not contain query string: ${htu}`);
  assert.equal(htu.includes("#"), false, `DPoP htu must not contain fragment: ${htu}`);
  if (htu !== input.expectedHtu) {
    return {
      ok: false,
      status: invalidStatus,
      error: "invalid_dpop_proof",
      description: `DPoP htu mismatch: expected ${input.expectedHtu}, got ${htu}`,
      freshNonce,
      ...(invalidWwwAuth ? { wwwAuthenticate: invalidWwwAuth } : {}),
    };
  }
  assert.equal(typeof claimsRaw.iat, "number");
  assert.ok(Math.abs(Math.floor(Date.now() / 1000) - Number(claimsRaw.iat)) <= 300);
  assert.equal(typeof claimsRaw.jti, "string");
  const jti = String(claimsRaw.jti);
  assert.ok(jti.length > 0 && jti.length <= 256);

  if (input.expectedAccessToken !== undefined) {
    assert.equal(claimsRaw.ath, sha256Base64UrlNode(input.expectedAccessToken));
  }

  const nonceStore = input.namespace === "as" ? input.state.validAsNonces : input.state.validRsNonces;
  const nonceValue = typeof claimsRaw.nonce === "string" ? claimsRaw.nonce : undefined;
  if (input.forceNonceChallenge || !nonceValue || !nonceStore.has(nonceValue)) {
    return {
      ok: false,
      status: input.namespace === "rs" ? 401 : 400,
      error: "use_dpop_nonce",
      description: `valid DPoP nonce is required for ${input.namespace} request`,
      freshNonce,
      ...(input.namespace === "rs" ? { wwwAuthenticate: 'DPoP error="use_dpop_nonce"' } : {}),
    };
  }

  const canonicalJwk = `{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`;
  const jkt = sha256Base64UrlNode(canonicalJwk);
  const jtiKey = `${jkt}\0${jti}`;
  if (input.state.usedDpopJtis.has(jtiKey)) {
    return {
      ok: false,
      status: invalidStatus,
      error: "invalid_dpop_proof",
      description: "DPoP proof jti replay detected",
      freshNonce,
      ...(invalidWwwAuth ? { wwwAuthenticate: invalidWwwAuth } : {}),
    };
  }
  input.state.usedDpopJtis.add(jtiKey);

  if (input.namespace === "as") {
    input.state.observedAsHtus.push(htu);
  } else {
    input.state.observedRsHtus.push(htu);
  }

  return { ok: true, jkt, jti, htu, freshNonce };
}

function issueTokenPair(
  state: MockPdsState,
  did: string,
  clientId: string,
  scope: string,
  dpopJkt: string,
): { readonly accessToken: string; readonly refreshToken: string } {
  state.tokenSeq += 1;
  const accessToken = `atk_${state.tokenSeq}_secret`;
  const refreshToken = `rtk_${state.tokenSeq}_secret`;
  state.accessTokens.set(accessToken, {
    token: accessToken,
    did,
    clientId,
    scope,
    dpopJkt,
    refreshToken,
    expired: false,
  });
  state.refreshTokens.set(refreshToken, {
    token: refreshToken,
    did,
    clientId,
    scope,
    dpopJkt,
    accessToken,
  });
  return { accessToken, refreshToken };
}

async function startMockPdsServer(state: MockPdsState): Promise<{
  readonly url: string;
  readonly approvePar: (requestUri: string, did: string, overrideScope?: string) => string;
  readonly expireAllAccessTokens: () => void;
  readonly close: () => Promise<void>;
}> {
  let canonicalIssuer = "";

  const server = createServer(async (req, res) => {
    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = parsedUrl.pathname;
    const method = req.method ?? "GET";

    if (method === "GET" && path === "/xrpc/_health") {
      sendJson(res, 200, { version: state.version });
      return;
    }

    if (method === "GET" && path === "/.well-known/oauth-authorization-server") {
      sendJson(res, 200, {
        issuer: canonicalIssuer,
        authorization_endpoint: `${canonicalIssuer}/oauth/authorize`,
        token_endpoint: `${canonicalIssuer}/oauth/token`,
        pushed_authorization_request_endpoint: `${canonicalIssuer}/oauth/par`,
        revocation_endpoint: `${canonicalIssuer}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        scopes_supported: state.scopesSupported,
        authorization_response_iss_parameter_supported: true,
        require_pushed_authorization_requests: true,
        dpop_signing_alg_values_supported: ["ES256"],
      });
      return;
    }

    if (method === "POST" && path === "/oauth/par") {
      state.parAttemptCount += 1;
      const bodyText = (await readRawBody(req)).toString("utf8");
      const form = new URLSearchParams(bodyText);
      const dpopHeader = typeof req.headers.dpop === "string" ? req.headers.dpop : undefined;
      const verified = await verifyDpopProofServer({
        state,
        proofHeader: dpopHeader,
        expectedMethod: "POST",
        expectedHtu: `${canonicalIssuer}/oauth/par`,
        namespace: "as",
      });
      if (!verified.ok) {
        sendJson(
          res,
          verified.status,
          { error: verified.error, error_description: verified.description },
          {
            "dpop-nonce": verified.freshNonce,
            "cache-control": "no-store",
            ...(verified.wwwAuthenticate ? { "www-authenticate": verified.wwwAuthenticate } : {}),
          },
        );
        return;
      }

      const responseType = form.get("response_type") ?? "";
      const clientId = form.get("client_id") ?? "";
      const redirectUri = form.get("redirect_uri") ?? "";
      const scope = form.get("scope") ?? "";
      const codeChallenge = form.get("code_challenge") ?? "";
      const codeChallengeMethod = form.get("code_challenge_method") ?? "";
      assert.equal(responseType, "code");
      assert.equal(codeChallengeMethod, "S256");
      assert.equal(base64UrlToBuffer(codeChallenge).length, 32);
      assert.equal(clientId, buildLoopbackClientId(redirectUri, scope));

      state.parSeq += 1;
      const requestUri = `urn:ietf:params:oauth:request_uri:par-${state.parSeq}`;
      state.parRequests.set(requestUri, {
        requestUri,
        clientId,
        redirectUri,
        scope,
        state: form.get("state"),
        codeChallenge,
        loginHint: form.get("login_hint"),
        dpopJkt: verified.jkt,
      });
      sendJson(
        res,
        201,
        { request_uri: requestUri, expires_in: 120 },
        { "dpop-nonce": verified.freshNonce, "cache-control": "no-store" },
      );
      return;
    }

    if (method === "POST" && path === "/oauth/token") {
      const bodyText = (await readRawBody(req)).toString("utf8");
      const form = new URLSearchParams(bodyText);
      const grantType = form.get("grant_type") ?? "";
      if (grantType === "authorization_code") {
        state.tokenExchangeAttemptCount += 1;
      } else if (grantType === "refresh_token") {
        state.refreshAttemptCount += 1;
      }

      const shouldForceNonce = grantType === "authorization_code" && state.forceNextTokenNonceChallenge;
      if (shouldForceNonce) {
        state.forceNextTokenNonceChallenge = false;
      }
      const dpopHeader = typeof req.headers.dpop === "string" ? req.headers.dpop : undefined;
      const verified = await verifyDpopProofServer({
        state,
        proofHeader: dpopHeader,
        expectedMethod: "POST",
        expectedHtu: `${canonicalIssuer}/oauth/token`,
        namespace: "as",
        forceNonceChallenge: shouldForceNonce,
      });
      if (!verified.ok) {
        sendJson(
          res,
          verified.status,
          { error: verified.error, error_description: verified.description },
          { "dpop-nonce": verified.freshNonce, "cache-control": "no-store" },
        );
        return;
      }

      if (grantType === "authorization_code") {
        const code = form.get("code") ?? "";
        const clientId = form.get("client_id") ?? "";
        const redirectUri = form.get("redirect_uri") ?? "";
        const codeVerifier = form.get("code_verifier") ?? "";
        const stored = state.authCodes.get(code);
        if (!stored) {
          sendJson(
            res,
            400,
            { error: "invalid_grant", error_description: "unknown authorization code" },
            { "dpop-nonce": verified.freshNonce },
          );
          return;
        }
        state.authCodes.delete(code);
        assert.equal(stored.clientId, clientId);
        assert.equal(stored.redirectUri, redirectUri);
        assert.equal(stored.dpopJkt, verified.jkt);
        assert.equal(sha256Base64UrlNode(codeVerifier), stored.codeChallenge);

        const pair = issueTokenPair(state, stored.did, stored.clientId, stored.scope, verified.jkt);
        sendJson(
          res,
          200,
          {
            access_token: pair.accessToken,
            token_type: "DPoP",
            expires_in: 3600,
            refresh_token: pair.refreshToken,
            scope: stored.scope,
            sub: stored.did,
            iss: canonicalIssuer,
          },
          { "dpop-nonce": verified.freshNonce, "cache-control": "no-store" },
        );
        return;
      }

      if (grantType === "refresh_token") {
        if (state.failNextRefresh) {
          state.failNextRefresh = false;
          sendJson(
            res,
            400,
            { error: "invalid_grant", error_description: "refresh token revoked" },
            { "dpop-nonce": verified.freshNonce },
          );
          return;
        }
        const refreshTok = form.get("refresh_token") ?? "";
        const clientId = form.get("client_id") ?? "";
        const stored = state.refreshTokens.get(refreshTok);
        if (!stored || stored.clientId !== clientId || stored.dpopJkt !== verified.jkt) {
          sendJson(
            res,
            400,
            { error: "invalid_grant", error_description: "refresh token invalid or already rotated" },
            { "dpop-nonce": verified.freshNonce },
          );
          return;
        }
        if (state.onRefreshEntered) {
          const notify = state.onRefreshEntered;
          state.onRefreshEntered = null;
          notify();
        }
        if (state.refreshHold) {
          const hold = state.refreshHold;
          state.refreshHold = null;
          await hold;
        } else {
          await new Promise(resolve => setTimeout(resolve, 25));
        }
        state.refreshTokens.delete(refreshTok);
        state.accessTokens.delete(stored.accessToken);
        state.refreshSuccessCount += 1;
        const pair = issueTokenPair(state, stored.did, stored.clientId, stored.scope, verified.jkt);
        const emittedSub = state.refreshSubOverride ?? stored.did;
        state.refreshSubOverride = null;
        sendJson(
          res,
          200,
          {
            access_token: pair.accessToken,
            token_type: "DPoP",
            expires_in: 3600,
            refresh_token: pair.refreshToken,
            scope: stored.scope,
            sub: emittedSub,
            iss: canonicalIssuer,
          },
          { "dpop-nonce": verified.freshNonce, "cache-control": "no-store" },
        );
        return;
      }

      sendJson(res, 400, { error: "unsupported_grant_type", error_description: "unsupported grant" });
      return;
    }

    if (method === "POST" && path === "/oauth/revoke") {
      const bodyText = (await readRawBody(req)).toString("utf8");
      const form = new URLSearchParams(bodyText);
      const token = form.get("token") ?? "";
      const clientId = form.get("client_id");
      const dpopHeader = typeof req.headers.dpop === "string" ? req.headers.dpop : undefined;
      let verifiedHtu = `${canonicalIssuer}/oauth/revoke`;
      if (dpopHeader) {
        const verified = await verifyDpopProofServer({
          state,
          proofHeader: dpopHeader,
          expectedMethod: "POST",
          expectedHtu: `${canonicalIssuer}/oauth/revoke`,
          namespace: "as",
        });
        if (!verified.ok) {
          sendJson(
            res,
            verified.status,
            { error: verified.error, error_description: verified.description },
            { "dpop-nonce": verified.freshNonce },
          );
          return;
        }
        verifiedHtu = verified.htu;
      }
      state.revokeCalls.push({ token, clientId, htu: verifiedHtu });
      const accessRec = state.accessTokens.get(token);
      if (accessRec) {
        state.accessTokens.delete(token);
        state.refreshTokens.delete(accessRec.refreshToken);
      }
      const refreshRec = state.refreshTokens.get(token);
      if (refreshRec) {
        state.refreshTokens.delete(token);
        state.accessTokens.delete(refreshRec.accessToken);
      }
      const freshNonce = issueNonce(state, "as");
      sendJson(res, 200, {}, { "dpop-nonce": freshNonce, "cache-control": "no-store" });
      return;
    }

    let rsResponseHeaders: Record<string, string> = {};
    const authHeader = req.headers.authorization ?? "";
    if (authHeader.startsWith("DPoP ")) {
      const accessToken = authHeader.slice(5).trim();
      const dpopHeader = typeof req.headers.dpop === "string" ? req.headers.dpop : undefined;
      const verified = await verifyDpopProofServer({
        state,
        proofHeader: dpopHeader,
        expectedMethod: method,
        expectedHtu: `${canonicalIssuer}${path}`,
        namespace: "rs",
        expectedAccessToken: accessToken,
      });
      if (!verified.ok) {
        sendJson(
          res,
          verified.status,
          { error: verified.error, error_description: verified.description },
          {
            "dpop-nonce": verified.freshNonce,
            "cache-control": "no-store",
            ...(verified.wwwAuthenticate ? { "www-authenticate": verified.wwwAuthenticate } : {}),
          },
        );
        return;
      }
      rsResponseHeaders = { "dpop-nonce": verified.freshNonce };
      const storedAccess = state.accessTokens.get(accessToken);
      if (!storedAccess || storedAccess.expired || storedAccess.dpopJkt !== verified.jkt) {
        sendJson(
          res,
          401,
          { error: "invalid_token", error_description: "access token has expired or is revoked" },
          {
            "dpop-nonce": verified.freshNonce,
            "www-authenticate": 'DPoP error="invalid_token"',
            "cache-control": "no-store",
          },
        );
        return;
      }
      const scopes = storedAccess.scope.split(/\s+/);
      if (!scopes.includes("neco:pds.admin")) {
        sendJson(
          res,
          403,
          { error: "insufficient_scope", error_description: "neco:pds.admin scope required" },
          {
            "dpop-nonce": verified.freshNonce,
            "www-authenticate": 'DPoP error="insufficient_scope"',
            "cache-control": "no-store",
          },
        );
        return;
      }
    } else if (!checkBasicAuth(req, state.password)) {
      sendJson(res, 401, {
        error: "AuthenticationRequired",
        message: "admin authentication required",
      });
      return;
    }

    if (state.forceNextAdminStatus !== null) {
      const forced = state.forceNextAdminStatus;
      state.forceNextAdminStatus = null;
      sendJson(
        res,
        forced.status,
        { error: forced.error, message: forced.message },
        rsResponseHeaders,
      );
      return;
    }

    if (method === "GET" && path === "/xrpc/neco.pds.admin.getServerStats") {
      state.statsRequestCount += 1;
      if (state.malformedNextStats) {
        state.malformedNextStats = false;
        sendJson(res, 200, { version: 123, accounts: "broken" }, rsResponseHeaders);
        return;
      }
      const active = state.accounts.filter(a => a.active).length;
      const suspended = state.accounts.filter(a => !a.active && a.status === "suspended").length;
      const takendown = state.accounts.filter(a => !a.active && a.status === "takendown").length;
      const deactivated = state.accounts.filter(a => !a.active && a.status === "deactivated").length;
      const deleted = state.accounts.filter(a => !a.active && a.status === "deleted").length;
      const activeInvites = state.invites.filter(i => !i.disabled && i.available > 0).length;
      sendJson(
        res,
        200,
        {
          version: state.version,
          accounts: {
            total: state.accounts.length,
            active,
            suspended,
            takendown,
            deactivated,
            deleted,
          },
          repos: { total: state.accounts.length },
          blobs: { count: 4, totalBytes: 8192 },
          firehose: { enabled: true, lastSeq: 42, subscriberCount: 1, historyLen: 42 },
          storage: { tableCount: 6, totalValueBytes: 16384 },
          invites: { required: true, total: state.invites.length, active: activeInvites },
        },
        rsResponseHeaders,
      );
      return;
    }

    if (method === "GET" && path === "/xrpc/neco.pds.admin.listAccounts") {
      state.accountsRequestCount += 1;
      const limitRaw = parsedUrl.searchParams.get("limit");
      const cursor = parsedUrl.searchParams.get("cursor");
      const limit = limitRaw ? Number.parseInt(limitRaw, 10) : 50;
      const sorted = [...state.accounts].sort((a, b) => a.did.localeCompare(b.did));
      const filtered = sorted.filter(a => !cursor || a.did > cursor);
      const page = filtered.slice(0, limit);
      const nextCursor = filtered.length > limit ? page.at(-1)?.did : undefined;
      sendJson(
        res,
        200,
        {
          accounts: page.map(buildAccountInfo),
          ...(nextCursor ? { cursor: nextCursor } : {}),
        },
        rsResponseHeaders,
      );
      return;
    }

    if (method === "GET" && path === "/xrpc/com.atproto.admin.getAccountInfo") {
      const did = parsedUrl.searchParams.get("did");
      const found = state.accounts.find(a => a.did === did);
      if (!found) {
        sendJson(res, 404, { error: "AccountNotFound", message: "account not found" }, rsResponseHeaders);
        return;
      }
      sendJson(res, 200, buildAccountInfo(found), rsResponseHeaders);
      return;
    }

    if (method === "POST" && path === "/xrpc/neco.pds.admin.updateAccountStatus") {
      const rawBody = await readJsonBody(req);
      assert.ok(isRecord(rawBody));
      const did = String(rawBody.did ?? "");
      const action = String(rawBody.action ?? "");
      const found = state.accounts.find(a => a.did === did);
      if (!found) {
        sendJson(res, 404, { error: "AccountNotFound", message: "account not found" }, rsResponseHeaders);
        return;
      }
      if (action === "activate") {
        found.status = "active";
        found.active = true;
      } else if (action === "suspend") {
        found.status = "suspended";
        found.active = false;
      } else if (action === "takedown") {
        found.status = "takendown";
        found.active = false;
      } else {
        sendJson(res, 400, { error: "InvalidRequest", message: "invalid action" }, rsResponseHeaders);
        return;
      }
      sendJson(res, 200, { did: found.did, status: found.status, active: found.active }, rsResponseHeaders);
      return;
    }

    if (method === "POST" && path === "/xrpc/com.atproto.admin.updateSubjectStatus") {
      const rawBody = await readJsonBody(req);
      assert.ok(isRecord(rawBody));
      const subject = isRecord(rawBody.subject) ? rawBody.subject : undefined;
      const did = String(subject?.did ?? "");
      const found = state.accounts.find(a => a.did === did);
      if (!found) {
        sendJson(res, 404, { error: "AccountNotFound", message: "account not found" }, rsResponseHeaders);
        return;
      }
      const deactivated = isRecord(rawBody.deactivated) ? rawBody.deactivated : undefined;
      if (deactivated?.applied === true) {
        found.status = "deactivated";
        found.active = false;
        sendJson(
          res,
          200,
          {
            subject: { $type: "com.atproto.admin.defs#repoRef", did: found.did },
            deactivated: { applied: true },
          },
          rsResponseHeaders,
        );
        return;
      }
      sendJson(res, 400, { error: "InvalidRequest", message: "unsupported subject status update" }, rsResponseHeaders);
      return;
    }

    if (method === "GET" && path === "/xrpc/neco.pds.admin.listInviteCodes") {
      state.invitesRequestCount += 1;
      const sorted = [...state.invites].sort((a, b) => a.code.localeCompare(b.code));
      sendJson(res, 200, { codes: sorted }, rsResponseHeaders);
      return;
    }

    if (method === "POST" && path === "/xrpc/com.atproto.server.createInviteCode") {
      const rawBody = await readJsonBody(req);
      assert.ok(isRecord(rawBody));
      const useCount = Number(rawBody.useCount ?? 0);
      const forAccount = typeof rawBody.forAccount === "string" ? rawBody.forAccount : null;
      state.inviteSeq += 1;
      const code = `pds-created-0000000${state.inviteSeq}-aaaaaaaa`;
      state.invites.push({
        code,
        available: useCount,
        disabled: false,
        forAccount,
        uses: [],
        createdAt: "2026-12-06T12:00:00Z",
      });
      sendJson(res, 200, { code }, rsResponseHeaders);
      return;
    }

    if (method === "POST" && path === "/xrpc/com.atproto.admin.disableInviteCodes") {
      const rawBody = await readJsonBody(req);
      assert.ok(isRecord(rawBody));
      const codesArray = Array.isArray(rawBody.codes)
        ? rawBody.codes.filter((item): item is string => typeof item === "string")
        : [];
      const targets = new Set(codesArray);
      let disabledCount = 0;
      state.invites = state.invites.map(item => {
        if (targets.has(item.code) && !item.disabled) {
          disabledCount += 1;
          return { ...item, disabled: true };
        }
        return item;
      });
      sendJson(res, 200, { disabledCount }, rsResponseHeaders);
      return;
    }

    if (method === "GET" && path === "/xrpc/neco.pds.admin.listRepos") {
      const sorted = [...state.accounts].sort((a, b) => a.did.localeCompare(b.did));
      sendJson(res, 200, { repos: sorted.map(buildRepoEntry) }, rsResponseHeaders);
      return;
    }

    sendJson(res, 404, { error: "NotFound", message: `unknown path ${path}` }, rsResponseHeaders);
  });

  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", () => resolve()));
  canonicalIssuer = `http://127.0.0.1:${getBoundPort(server)}`;

  return {
    url: canonicalIssuer,
    approvePar(requestUri: string, did: string, overrideScope?: string): string {
      const par = state.parRequests.get(requestUri);
      assert.ok(par !== undefined, `Unknown PAR request_uri: ${requestUri}`);
      state.parRequests.delete(requestUri);
      state.codeSeq += 1;
      const code = `auth-code-${state.codeSeq}`;
      state.authCodes.set(code, {
        code,
        did,
        clientId: par.clientId,
        redirectUri: par.redirectUri,
        scope: overrideScope ?? par.scope,
        codeChallenge: par.codeChallenge,
        dpopJkt: par.dpopJkt,
      });
      const redirect = new URL(par.redirectUri);
      redirect.searchParams.set("code", code);
      if (par.state !== null) {
        redirect.searchParams.set("state", par.state);
      }
      redirect.searchParams.set("iss", canonicalIssuer);
      return redirect.toString();
    },
    expireAllAccessTokens(): void {
      for (const record of state.accessTokens.values()) {
        record.expired = true;
      }
    },
    close: () => new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
  };
}

async function startReverseProxy(upstreamOrigin: string): Promise<{
  readonly url: string;
  readonly close: () => Promise<void>;
}> {
  const server = createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
    const targetUrl = `${upstreamOrigin}${parsed.pathname}${parsed.search}`;
    const headers: Record<string, string> = {};
    for (const key of ["authorization", "content-type", "accept", "dpop", "cookie"]) {
      const value = req.headers[key];
      if (typeof value === "string") headers[key] = value;
    }
    const body = method === "GET" || method === "HEAD" ? undefined : await readRawBody(req);
    const upstream = await fetch(targetUrl, { method, headers, body, redirect: "manual" });
    const responseBuf = Buffer.from(await upstream.arrayBuffer());
    const outHeaders: Record<string, string | number | string[]> = {
      "content-length": responseBuf.length,
    };
    for (const key of ["content-type", "cache-control", "pragma", "dpop-nonce", "www-authenticate", "location"]) {
      const value = upstream.headers.get(key);
      if (value !== null) outHeaders[key] = value;
    }
    res.writeHead(upstream.status, outHeaders);
    res.end(responseBuf);
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", () => resolve()));
  return {
    url: `http://127.0.0.1:${getBoundPort(server)}`,
    close: () => new Promise<void>((resolve, reject) => server.close(err => (err ? reject(err) : resolve()))),
  };
}

async function withDom<T>(url: string, run: (dom: JSDOM, host: HTMLElement) => Promise<T>): Promise<T> {
  const dom = new JSDOM('<!doctype html><html><head></head><body><div id="app"></div></body></html>', { url });
  const previousGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    Node: globalThis.Node,
    HTMLElement: globalThis.HTMLElement,
    Event: globalThis.Event,
  };
  Object.assign(globalThis, {
    window: dom.window,
    document: dom.window.document,
    Node: dom.window.Node,
    HTMLElement: dom.window.HTMLElement,
    Event: dom.window.Event,
  });
  try {
    const host = requireElement(dom.window.document, "#app", dom.window.HTMLElement);
    return await run(dom, host);
  } finally {
    Object.assign(globalThis, previousGlobals);
    dom.window.close();
  }
}

async function testStaleOutOfOrderQueryDiscarded(): Promise<void> {
  const bus = createTopicBus();
  const resolvers: Array<(result: AdminClientResult<string>) => void> = [];
  let callCount = 0;

  let queryHandle!: ReturnType<typeof createVersionedQuery<string>>;
  const dispose = createRoot(cleanup => {
    queryHandle = createVersionedQuery(
      { onInvalidate: bus.onInvalidate },
      {
        topics: ["custom"],
        fetch: () => {
          callCount += 1;
          return new Promise<AdminClientResult<string>>(resolve => {
            resolvers.push(resolve);
          });
        },
      },
    );
    return cleanup;
  });

  try {
    assert.equal(callCount, 1);
    assert.equal(queryHandle.state().status, "loading");

    bus.invalidate(["custom"]);
    assert.equal(callCount, 2);

    resolvers[1]!({ ok: true, value: "fresh-second-response" });
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(queryHandle.state().status, "ready");
    assert.equal(queryHandle.state().data, "fresh-second-response");
    assert.equal(queryHandle.state().revision, 2);

    resolvers[0]!({ ok: true, value: "stale-first-response" });
    await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(queryHandle.state().data, "fresh-second-response");
    assert.equal(queryHandle.state().revision, 2);
  } finally {
    dispose();
  }
}

async function testVersionedQueryEdgeCases(): Promise<void> {
  const bus = createTopicBus();
  let mode: "ok-a" | "reject" | "fail-after-conn" | "fail-after-key" = "ok-a";

  let queryHandle!: ReturnType<typeof createVersionedQuery<string>>;
  let setKey!: (next: string) => void;
  const dispose = createRoot(cleanup => {
    const [key, writeKey] = createSignal("page-1");
    setKey = writeKey;
    queryHandle = createVersionedQuery(
      { onInvalidate: bus.onInvalidate },
      {
        topics: ["custom"],
        key,
        fetch: async () => {
          if (mode === "ok-a") {
            return { ok: true, value: "data-from-pds-a" };
          }
          if (mode === "reject") {
            throw new Error("transport exploded");
          }
          return {
            ok: false,
            error: {
              kind: "HttpError",
              operation: "custom",
              endpoint: "http://pds-b",
              status: 503,
              message: "unavailable",
            },
          };
        },
      },
    );
    return cleanup;
  });

  try {
    await waitFor(() => queryHandle.state().status === "ready");
    assert.equal(queryHandle.state().data, "data-from-pds-a");

    mode = "reject";
    bus.invalidate(["custom"]);
    await waitFor(() => queryHandle.state().status === "error" && !queryHandle.state().refreshing);
    assert.equal(queryHandle.state().error?.kind, "NetworkError");
    assert.equal(queryHandle.state().error?.message, "transport exploded");
    assert.ok(queryHandle.state().error?.cause instanceof Error);
    assert.equal(queryHandle.state().data, "data-from-pds-a");

    mode = "fail-after-conn";
    bus.invalidate([TOPIC_CONNECTION]);
    await waitFor(() => queryHandle.state().status === "error" && !queryHandle.state().refreshing);
    assert.equal(queryHandle.state().data, undefined);

    mode = "ok-a";
    bus.invalidate(["custom"]);
    await waitFor(() => queryHandle.state().status === "ready");
    assert.equal(queryHandle.state().data, "data-from-pds-a");

    mode = "fail-after-key";
    setKey("page-2");
    await waitFor(() => queryHandle.state().status === "error" && !queryHandle.state().refreshing);
    assert.equal(queryHandle.state().data, undefined);
  } finally {
    dispose();
  }
}

async function testOAuthContractHelpers(): Promise<void> {
  const localhostCheck = inspectLoopbackRedirectUri("http://localhost:4173/?foo=bar");
  assert.equal(localhostCheck.ok, false);
  if (!localhostCheck.ok) {
    assert.equal(localhostCheck.reason, "localhost");
    assert.equal(localhostCheck.suggestedUrl, "http://127.0.0.1:4173/?foo=bar");
    assert.match(localhostCheck.message, /127\.0\.0\.1/);
  }

  const ipv4Check = inspectLoopbackRedirectUri("http://127.0.0.1:4173/?code=abc#frag");
  assert.equal(ipv4Check.ok, true);
  if (ipv4Check.ok) {
    assert.equal(ipv4Check.redirectUri, "http://127.0.0.1:4173/");
  }

  const ipv6Check = inspectLoopbackRedirectUri("http://[::1]:4173/admin?x=1");
  assert.equal(ipv6Check.ok, true);
  if (ipv6Check.ok) {
    assert.equal(ipv6Check.redirectUri, "http://[::1]:4173/admin");
  }

  const badMeta = decodeAuthorizationServerMetadata({
    issuer: "http://127.0.0.1:2583?bad=1",
    authorization_endpoint: "http://127.0.0.1:2583/oauth/authorize",
    token_endpoint: "http://127.0.0.1:2583/oauth/token",
    pushed_authorization_request_endpoint: "http://127.0.0.1:2583/oauth/par",
  });
  assert.equal(badMeta.ok, false);

  const badScopesMeta = decodeAuthorizationServerMetadata({
    issuer: "http://127.0.0.1:2583",
    authorization_endpoint: "http://127.0.0.1:2583/oauth/authorize",
    token_endpoint: "http://127.0.0.1:2583/oauth/token",
    pushed_authorization_request_endpoint: "http://127.0.0.1:2583/oauth/par",
    scopes_supported: "atproto",
  });
  assert.equal(badScopesMeta.ok, false);

  const idbStore = createIndexedDbOAuthStateStore({ indexedDb: undefined });
  await assert.rejects(() => idbStore.loadPending("missing"), /IndexedDB is unavailable/);

  await withDom("http://localhost:4173/", async (_dom, host) => {
    const dispose = mountPdsDashboard(host, {
      initialEndpoint: "http://127.0.0.1:2583",
      initialUrl: "http://localhost:4173/",
      fetchImpl: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
    });
    try {
      const notice = host.querySelector('[data-loopback-notice="true"]');
      assert.ok(notice !== null, "Expected loopback IP guidance notice when opened on localhost");
      assert.match(notice.textContent ?? "", /127\.0\.0\.1/);
    } finally {
      dispose();
    }
  });
}

async function testRuntimeDecoderRejectsMalformedJsonAndAuthHook(url: string, state: MockPdsState): Promise<void> {
  const client = createPdsAdminClient({
    endpoint: url,
    password: state.password,
  });

  state.malformedNextStats = true;
  const malformedResult = await client.getServerStats();
  assert.equal(malformedResult.ok, false);
  if (!malformedResult.ok) {
    assert.equal(malformedResult.error.kind, "SchemaDecodeError");
    assert.equal(malformedResult.error.status, 200);
    assert.equal(malformedResult.error.operation, "getServerStats");
    assert.match(malformedResult.error.violatedCondition ?? "", /serverStats\.version must be a string/);
  }

  const rejected: AdminClientError[] = [];
  const badAuthClient = createPdsAdminClient({
    endpoint: url,
    password: "wrong-password",
    onAuthRejected: error => rejected.push(error),
  });
  const unauthResult = await badAuthClient.getServerStats();
  assert.equal(unauthResult.ok, false);
  if (!unauthResult.ok) {
    assert.equal(unauthResult.error.kind, "HttpError");
    assert.equal(unauthResult.error.status, 401);
    assert.equal(unauthResult.error.xrpcError, "AuthenticationRequired");
  }
  assert.equal(rejected.length, 1);
  assert.equal(rejected[0]!.status, 401);

  const unconfiguredClient = createPdsAdminClient({ endpoint: url });
  const unconfiguredResult = await unconfiguredClient.getServerStats();
  assert.equal(unconfiguredResult.ok, false);
  if (!unconfiguredResult.ok) {
    assert.equal(unconfiguredResult.error.kind, "ConfigurationError");
  }
}

async function testPasswordAuthGateAndFullPanelLifecycle(url: string, state: MockPdsState): Promise<void> {
  const statsCountAtStart = state.statsRequestCount;

  await withDom("http://127.0.0.1:4173/", async (dom, host) => {
    let customMountCount = 0;
    let customUnmountCount = 0;
    let customInvalidationCount = 0;
    const customControl: { trigger: (() => void) | null } = { trigger: null };

    const customExtensionPlugin: DashboardPanelPlugin = {
      id: "illo-reports",
      label: "Illo Reports",
      group: "Extensions",
      mount(panelHost, ctx) {
        customMountCount += 1;
        const container = panelHost.ownerDocument.createElement("div");
        container.setAttribute("data-panel", "illo-reports");
        container.textContent = `Illo Reports · invalidations=${customInvalidationCount}`;
        panelHost.replaceChildren(container);

        const unsub = ctx.onInvalidate("illo.reports", () => {
          customInvalidationCount += 1;
          container.textContent = `Illo Reports · invalidations=${customInvalidationCount}`;
        });

        customControl.trigger = () => ctx.invalidate(["illo.reports"]);

        return () => {
          customUnmountCount += 1;
          unsub();
          container.remove();
        };
      },
    };

    const dispose = mountPdsDashboard(host, {
      initialEndpoint: url,
      initialUrl: "http://127.0.0.1:4173/",
      plugins: [customExtensionPlugin],
    });

    try {
      assert.ok(host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.querySelector(".pds-rail"), null);
      assert.equal(host.querySelector("[data-panel]"), null);
      assert.equal(state.statsRequestCount, statsCountAtStart, "Protected stats endpoint must not run while signed out");

      await waitFor(() => host.querySelector(".pds-health-dot")?.getAttribute("data-health") === "ok");
      assert.match(host.textContent ?? "", /v0\.4\.0/);
      assert.equal(state.statsRequestCount, statsCountAtStart);

      const passwordTab = requireElement(host, 'button[data-auth-tab="password"]', dom.window.HTMLButtonElement);
      passwordTab.click();
      const pwForm = requireElement(host, 'form[data-auth-form="password"]', dom.window.HTMLFormElement);
      const pwInput = requireElement(pwForm, 'input[name="password"]', dom.window.HTMLInputElement);

      pwInput.value = "incorrect-password";
      pwInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      pwForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));

      await waitFor(() => host.querySelector('[data-gate-notice="true"]')?.getAttribute("role") === "alert");
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.querySelector("[data-panel]"), null);
      assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Invalid admin password/);

      pwInput.value = state.password;
      pwInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      pwForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));

      await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
      assert.equal(host.querySelector('[data-auth-gate="true"]'), null);
      assert.equal(host.querySelector('input[type="password"]'), null, "Authenticated rail must not contain password input");
      assert.equal(host.querySelector('[data-session-auth-method="password"]')?.textContent, "Admin password");

      await waitFor(() => host.textContent?.includes("OK (v0.4.0)") === true && host.textContent?.includes("8.0 KiB") === true);

      requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.textContent?.includes("alice.test") === true && host.textContent?.includes("bob.test") === true);

      const aliceRow = requireElement(host, 'tr[data-did="did:plc:alice000000000000000001"]', dom.window.HTMLTableRowElement);
      findButtonByText(aliceRow, "Inspect", dom).click();
      await waitFor(() => host.querySelector('[data-account-detail="true"]')?.textContent?.includes("2026-12-01T10:00:00Z") === true);

      const accountsCountBeforeSuspend = state.accountsRequestCount;
      const liveAliceRow = requireElement(host, 'tr[data-did="did:plc:alice000000000000000001"]', dom.window.HTMLTableRowElement);
      requireElement(liveAliceRow, 'button[data-action="suspend"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => {
        const updatedRow = host.querySelector('tr[data-did="did:plc:alice000000000000000001"]');
        return state.accountsRequestCount > accountsCountBeforeSuspend && updatedRow?.textContent?.includes("suspended") === true;
      });

      const bobRow = requireElement(host, 'tr[data-did="did:plc:bob00000000000000000002"]', dom.window.HTMLTableRowElement);
      requireElement(bobRow, 'button[data-action="deactivate"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => {
        const updatedBob = host.querySelector('tr[data-did="did:plc:bob00000000000000000002"]');
        return updatedBob?.textContent?.includes("deactivated") === true;
      });

      requireElement(host, 'button[data-tab="invites"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.textContent?.includes("pds-11111111-22222222-33333333") === true);

      const inviteHeaders = Array.from(host.querySelectorAll('[data-panel="invites"] th')).map(th => th.textContent);
      assert.deepEqual(inviteHeaders, ["Code", "Available", "Reserved", "Consumed", "For Account", "Status", "Created", "Actions"]);
      const seedInviteRow = requireElement(host, 'tr[data-invite-code="pds-11111111-22222222-33333333"]', dom.window.HTMLTableRowElement);
      assert.equal(seedInviteRow.querySelector('[data-invite-uses="reserved"]')?.textContent, "2");
      assert.equal(seedInviteRow.querySelector('[data-invite-uses="consumed"]')?.textContent, "1");

      const invitesCountBeforeCreate = state.invitesRequestCount;
      const useCountInput = requireElement(host, 'input[name="useCount"]', dom.window.HTMLInputElement);
      useCountInput.value = "3";
      requireElement(host, "form.pds-inline-form", dom.window.HTMLFormElement).dispatchEvent(
        new dom.window.Event("submit", { bubbles: true, cancelable: true }),
      );
      await waitFor(
        () => state.invitesRequestCount > invitesCountBeforeCreate && host.textContent?.includes("pds-created-00000002-aaaaaaaa") === true,
      );

      const createdRow = requireElement(host, 'tr[data-invite-code="pds-created-00000002-aaaaaaaa"]', dom.window.HTMLTableRowElement);
      requireElement(createdRow, 'button[data-action="disable-invite"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => {
        const row = host.querySelector('tr[data-invite-code="pds-created-00000002-aaaaaaaa"]');
        return row?.textContent?.includes("disabled") === true;
      });

      requireElement(host, 'button[data-tab="repos"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.textContent?.includes("bafyreialicehead001") === true && host.textContent?.includes("bafyreibobhead002") === true);

      requireElement(host, 'button[data-tab="illo-reports"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.querySelector('[data-panel="illo-reports"]') !== null);
      assert.equal(customMountCount, 1);
      assert.equal(customUnmountCount, 0);

      customControl.trigger?.();
      assert.equal(customInvalidationCount, 1);
      assert.match(host.querySelector('[data-panel="illo-reports"]')?.textContent ?? "", /invalidations=1/);

      requireElement(host, 'button[data-action="sign-out"]', dom.window.HTMLButtonElement).click();
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null, "Sign out must immediately unmount dashboard");
      assert.equal(host.querySelector("[data-panel]"), null);
      assert.ok(host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(customUnmountCount, 1, "Active plugin must unmount immediately on sign out");

      customControl.trigger?.();
      assert.equal(customInvalidationCount, 1);

      requireElement(host, 'button[data-auth-tab="password"]', dom.window.HTMLButtonElement).click();
      const postSignOutPwInput = requireElement(host, 'form[data-auth-form="password"] input[name="password"]', dom.window.HTMLInputElement);
      assert.equal(postSignOutPwInput.value, "", "Password draft must be cleared on sign out");
    } finally {
      dispose();
    }
  });
}

async function testFullAdminOAuthProxyAndSingleFlightRefreshAndRevoke(): Promise<void> {
  const state = createInitialMockState();
  state.forceNextTokenNonceChallenge = true;
  const pds = await startMockPdsServer(state);
  const proxy = await startReverseProxy(pds.url);
  const store = createMemoryOAuthStateStore();
  const dashboardOriginUrl = `${proxy.url}/`;

  try {
    let capturedAuthUrl = "";
    await withDom(dashboardOriginUrl, async (dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: proxy.url,
        initialUrl: dashboardOriginUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        navigate: target => {
          capturedAuthUrl = target;
        },
      });
      try {
        assert.ok(host.querySelector('[data-auth-gate="true"]') !== null);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);

        const oauthForm = requireElement(host, 'form[data-auth-form="oauth"]', dom.window.HTMLFormElement);
        const hintInput = requireElement(oauthForm, 'input[name="loginHint"]', dom.window.HTMLInputElement);
        hintInput.value = "alice.test";
        hintInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
        oauthForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));

        await waitFor(() => capturedAuthUrl.length > 0);
      } finally {
        dispose();
      }
    });

    assert.equal(state.parAttemptCount, 2, "PAR must retry once after initial AS use_dpop_nonce challenge");
    const parsedAuth = new URL(capturedAuthUrl);
    assert.equal(`${parsedAuth.origin}${parsedAuth.pathname}`, `${pds.url}/oauth/authorize`);
    const requestUri = parsedAuth.searchParams.get("request_uri");
    const clientId = parsedAuth.searchParams.get("client_id");
    assert.ok(requestUri !== null && requestUri.startsWith("urn:ietf:params:oauth:request_uri:"));
    assert.equal(clientId, buildLoopbackClientId(dashboardOriginUrl, ADMIN_OAUTH_SCOPE));

    const storedPar = state.parRequests.get(requestUri);
    assert.ok(storedPar !== undefined);
    assert.equal(storedPar.scope, ADMIN_OAUTH_SCOPE);
    assert.equal(storedPar.loginHint, "alice.test");
    assert.ok(storedPar.state !== null);

    const pendingBeforeCallback = await store.loadPending(storedPar.state);
    assert.ok(pendingBeforeCallback !== null);
    assert.equal(pendingBeforeCallback.dpopKeyPair.privateKey.extractable, false, "DPoP private key must be non-extractable");
    await assert.rejects(
      () => globalThis.crypto.subtle.exportKey("jwk", pendingBeforeCallback.dpopKeyPair.privateKey),
      /not extractable|extractable/i,
    );

    const callbackUrl = pds.approvePar(requestUri, "did:plc:alice000000000000000001");
    const cleanedUrls: string[] = [];

    await withDom(callbackUrl, async (dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: proxy.url,
        initialUrl: callbackUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: nextUrl => {
          cleanedUrls.push(nextUrl);
        },
      });
      try {
        assert.equal(cleanedUrls.length, 1);
        assert.equal(cleanedUrls[0], dashboardOriginUrl, "OAuth callback query params must be stripped immediately");

        await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
        assert.equal(state.tokenExchangeAttemptCount, 2, "Token exchange must retry once after AS use_dpop_nonce challenge");
        assert.equal(await store.loadPending(storedPar.state!), null, "Pending transaction must be deleted upon callback");

        assert.equal(host.querySelector('[data-session-auth-method="oauth"]')?.textContent, "OAuth");
        assert.equal(host.querySelector('[data-session-handle="true"]')?.textContent, "@alice.test");
        assert.equal(host.querySelector('[data-session-did="true"]')?.textContent, "did:plc:alice000000000000000001");
        assert.equal(host.querySelector('input[type="password"]'), null);

        await waitFor(() => host.textContent?.includes("OK (v0.4.0)") === true && host.textContent?.includes("8.0 KiB") === true);

        requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
        await waitFor(() => host.textContent?.includes("alice.test") === true && host.textContent?.includes("bob.test") === true);

        assert.ok(
          state.observedAsHtus.every(htu => htu.startsWith(`${pds.url}/oauth/`)),
          "AS DPoP htu must always be signed for the advertised metadata.issuer origin",
        );
        assert.ok(
          state.observedRsHtus.includes(`${pds.url}/xrpc/neco.pds.admin.getServerStats`),
          "RS DPoP htu must use the advertised metadata.issuer origin",
        );
        assert.ok(
          state.observedRsHtus.includes(`${pds.url}/xrpc/com.atproto.admin.getAccountInfo`),
          "RS DPoP htu for query route must strip ?did=...",
        );
        assert.ok(
          state.observedRsHtus.includes(`${pds.url}/xrpc/neco.pds.admin.listAccounts`),
          "RS DPoP htu for paginated route must strip ?limit=...",
        );

        pds.expireAllAccessTokens();
        const statsCountBeforeRefresh = state.statsRequestCount;
        requireElement(host, 'button[data-tab="overview"]', dom.window.HTMLButtonElement).click();
        await waitFor(() => state.statsRequestCount > statsCountBeforeRefresh);
        assert.equal(state.refreshSuccessCount, 1, "Expired access token must transparently rotate via refresh_token");

        requireElement(host, 'button[data-action="sign-out"]', dom.window.HTMLButtonElement).click();
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.ok(host.querySelector('[data-auth-gate="true"]') !== null);

        await waitFor(() => state.revokeCalls.length === 1);
        assert.equal(state.revokeCalls[0]!.token, "rtk_2_secret", "Sign out must revoke the latest rotated refresh token");
        assert.equal(state.revokeCalls[0]!.htu, `${pds.url}/oauth/revoke`);
        assert.equal(state.accessTokens.size, 0);
        assert.equal(state.refreshTokens.size, 0);
      } finally {
        dispose();
      }
    });

    const sfStore = createMemoryOAuthStateStore();
    const begun = await beginAdminOAuth({
      endpoint: proxy.url,
      redirectUri: dashboardOriginUrl,
      store: sfStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(begun.ok, true);
    if (!begun.ok) return;
    const sfCallback = pds.approvePar(begun.value.requestUri, "did:plc:alice000000000000000001");
    const completed = await completeAdminOAuthCallback({
      callbackUrl: sfCallback,
      store: sfStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(completed.ok, true);
    if (!completed.ok) return;

    const adminClient = createPdsAdminClient({
      endpoint: proxy.url,
      auth: { kind: "dpop", session: completed.value.session },
    });

    const warm = await adminClient.getServerStats();
    assert.equal(warm.ok, true);

    pds.expireAllAccessTokens();
    const refreshBefore = state.refreshAttemptCount;
    const [r1, r2, r3] = await Promise.all([
      adminClient.getServerStats(),
      adminClient.listAccounts({ limit: 10 }),
      adminClient.getAccountInfo("did:plc:alice000000000000000001"),
    ]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(r3.ok, true);
    assert.equal(state.refreshAttemptCount - refreshBefore, 1, "Concurrent 401 invalid_token must coalesce into exactly 1 refresh_token request");

    const revoked = await completed.value.session.revoke();
    assert.equal(revoked.ok, true);
    assert.equal(completed.value.session.info().active, false);
  } finally {
    await proxy.close();
    await pds.close();
  }
}

async function testOAuthCallbackRejections(): Promise<void> {
  const state = createInitialMockState();
  const pds = await startMockPdsServer(state);
  const store = createMemoryOAuthStateStore();
  const baseUrl = "http://127.0.0.1:4173/";

  try {
    const startOne = async () => {
      const res = await beginAdminOAuth({
        endpoint: pds.url,
        redirectUri: baseUrl,
        store,
        cryptoImpl: globalThis.crypto,
      });
      assert.equal(res.ok, true);
      if (!res.ok) throw new Error("Expected PAR success");
      return res.value;
    };

    const txStateMismatch = await startOne();
    const badStateUrl = `${baseUrl}?code=any-code&state=wrong-state&iss=${encodeURIComponent(pds.url)}`;
    await withDom(badStateUrl, async (_dom, host) => {
      const cleaned: string[] = [];
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: badStateUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: next => cleaned.push(next),
      });
      try {
        await waitFor(() => host.querySelector('[data-gate-notice="true"]') !== null);
        assert.equal(cleaned[0], baseUrl);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /state mismatch/i);
      } finally {
        dispose();
      }
    });
    await store.deletePending(txStateMismatch.state);

    const txIssMismatch = await startOne();
    const badIssUrl = `${baseUrl}?code=any-code&state=${encodeURIComponent(txIssMismatch.state)}&iss=${encodeURIComponent("http://127.0.0.1:9999")}`;
    await withDom(badIssUrl, async (_dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: badIssUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: () => undefined,
      });
      try {
        await waitFor(() => host.querySelector('[data-gate-notice="true"]') !== null);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /issuer mismatch/i);
        assert.equal(await store.loadPending(txIssMismatch.state), null, "Pending state must be deleted even on issuer mismatch");
      } finally {
        dispose();
      }
    });

    const txDenied = await startOne();
    const deniedUrl = `${baseUrl}?error=access_denied&error_description=User+denied+access&state=${encodeURIComponent(txDenied.state)}&iss=${encodeURIComponent(pds.url)}`;
    await withDom(deniedUrl, async (_dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: deniedUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: () => undefined,
      });
      try {
        await waitFor(() => host.querySelector('[data-gate-notice="true"]') !== null);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Authorization denied/);
        assert.equal(await store.loadPending(txDenied.state), null);
      } finally {
        dispose();
      }
    });

    const txNoAdminScope = await startOne();
    const revokeCountBeforeNoScope = state.revokeCalls.length;
    const nonAdminCallback = pds.approvePar(txNoAdminScope.requestUri, "did:plc:alice000000000000000001", "atproto");
    await withDom(nonAdminCallback, async (_dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: nonAdminCallback,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: () => undefined,
      });
      try {
        await waitFor(() => host.querySelector('[data-gate-notice="true"]') !== null);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Administrator scope required/);
        assert.equal(
          state.revokeCalls.length,
          revokeCountBeforeNoScope + 1,
          "Failed post-callback admin verification must revoke the newly issued token",
        );
      } finally {
        dispose();
      }
    });
  } finally {
    await pds.close();
  }
}

async function testAuthenticatedAuthRejectionReturnsToGateWithoutStaleData(): Promise<void> {
  const state = createInitialMockState();
  const pds = await startMockPdsServer(state);
  const baseUrl = "http://127.0.0.1:4173/";

  const mountViaOAuth = async (
    run: (dom: JSDOM, host: HTMLElement) => Promise<void>,
  ): Promise<void> => {
    const store = createMemoryOAuthStateStore();
    const begun = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(begun.ok, true);
    if (!begun.ok) return;
    const cbUrl = pds.approvePar(begun.value.requestUri, "did:plc:alice000000000000000001");
    await withDom(cbUrl, async (dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: cbUrl,
        oauthStore: store,
        cryptoImpl: globalThis.crypto,
        replaceUrl: () => undefined,
      });
      try {
        await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
        await waitFor(() => host.textContent?.includes("OK (v0.4.0)") === true && host.textContent?.includes("8.0 KiB") === true);
        requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
        await waitFor(() => host.textContent?.includes("alice.test") === true);
        await run(dom, host);
      } finally {
        dispose();
      }
    });
  };

  try {
    await mountViaOAuth(async (dom, host) => {
      state.forceNextAdminStatus = {
        status: 403,
        error: "insufficient_scope",
        message: "neco:pds.admin scope missing",
      };
      findButtonByText(host, "Refresh", dom).click();
      await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.querySelector('tr[data-did="did:plc:alice000000000000000001"]'), null);
      assert.equal(host.textContent?.includes("alice.test") ?? false, false, "Stale account data must not remain in DOM");
      assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Administrator scope required/);
    });

    await mountViaOAuth(async (dom, host) => {
      state.forceNextAdminStatus = {
        status: 403,
        error: "Forbidden",
        message: "cannot transition protected account",
      };
      findButtonByText(host, "Refresh", dom).click();
      await waitFor(() => host.querySelector(".pds-error-banner") !== null);
      assert.ok(
        host.querySelector('[data-pds-dashboard="true"]') !== null,
        "Business 403 Forbidden must not log out authenticated admin session",
      );
      assert.equal(host.querySelector('[data-auth-gate="true"]'), null);
      assert.match(host.querySelector(".pds-error-banner")?.textContent ?? "", /Forbidden/);
    });

    await mountViaOAuth(async (dom, host) => {
      state.forceNextAdminStatus = {
        status: 403,
        error: "AdminAuthorizationRequired",
        message: "account is no longer an administrator",
      };
      findButtonByText(host, "Refresh", dom).click();
      await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.textContent?.includes("bob.test") ?? false, false);
      assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Administrator access revoked/);
    });

    await mountViaOAuth(async (dom, host) => {
      pds.expireAllAccessTokens();
      state.refreshSubOverride = "did:plc:attacker999999999999999";
      findButtonByText(host, "Refresh", dom).click();
      await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.textContent?.includes("alice.test") ?? false, false);
      assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /subject mismatch/i);
    });

    await mountViaOAuth(async (dom, host) => {
      pds.expireAllAccessTokens();
      state.failNextRefresh = true;
      findButtonByText(host, "Refresh", dom).click();
      await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
      assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
      assert.equal(host.textContent?.includes("alice.test") ?? false, false);
      assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Session expired/);
    });

    await withDom(baseUrl, async (dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialPassword: state.password,
        initialAuthMode: "password",
        autoConnect: true,
        initialUrl: baseUrl,
      });
      try {
        await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
        await waitFor(() => host.textContent?.includes("OK (v0.4.0)") === true && host.textContent?.includes("8.0 KiB") === true);
        requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
        await waitFor(() => host.textContent?.includes("alice.test") === true);

        state.password = "rotated-secret";
        findButtonByText(host, "Refresh", dom).click();
        await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
        assert.equal(host.querySelector('[data-pds-dashboard="true"]'), null);
        assert.equal(host.textContent?.includes("alice.test") ?? false, false);
        assert.match(host.querySelector('[data-gate-notice="true"]')?.textContent ?? "", /Session expired/);
      } finally {
        dispose();
      }
    });
  } finally {
    await pds.close();
  }
}

async function testConcurrentBusyAndInspectCloseAndConnectionReset(): Promise<void> {
  await withDom("http://127.0.0.1:4173/", async (dom, host) => {
    const pendingInspects: Array<() => void> = [];
    const pendingMutations = new Map<string, () => void>();
    const pendingInviteCreates: Array<() => void> = [];
    const requestedCursors: Array<string | null> = [];
    let inviteCreateCalls = 0;

    const accounts: AdminAccountInfo[] = [
      {
        did: "did:plc:row1",
        handle: "row1.test",
        indexedAt: "2026-12-01T00:00:00Z",
        status: "active",
        active: true,
        rev: "r1",
        sessionCount: 1,
      },
      {
        did: "did:plc:row2",
        handle: "row2.test",
        indexedAt: "2026-12-01T00:00:00Z",
        status: "active",
        active: true,
        rev: "r2",
        sessionCount: 1,
      },
    ];

    const jsonResponse = (body: unknown, status = 200): Response =>
      new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      });

    const mockFetch: typeof fetch = async (input, init) => {
      const parsed = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
      if (parsed.pathname === "/xrpc/_health") {
        return jsonResponse({ version: "0.4.0" });
      }
      if (parsed.pathname === "/xrpc/neco.pds.admin.getServerStats") {
        return jsonResponse({
          version: "0.4.0",
          accounts: { total: 2, active: 2, suspended: 0, takendown: 0, deactivated: 0, deleted: 0 },
          repos: { total: 2 },
          blobs: { count: 0, totalBytes: 0 },
          firehose: { enabled: true, lastSeq: 1, subscriberCount: 0, historyLen: 0 },
          storage: { tableCount: 1, totalValueBytes: 0 },
          invites: { required: false, total: 0, active: 0 },
        });
      }
      if (parsed.pathname === "/xrpc/neco.pds.admin.listAccounts") {
        const cursor = parsed.searchParams.get("cursor");
        requestedCursors.push(cursor);
        return jsonResponse({
          accounts,
          ...(cursor === null ? { cursor: "did:plc:row2" } : {}),
        });
      }
      if (parsed.pathname === "/xrpc/com.atproto.admin.getAccountInfo") {
        await new Promise<void>(resolve => pendingInspects.push(resolve));
        return jsonResponse(accounts[0]!);
      }
      if (parsed.pathname === "/xrpc/neco.pds.admin.updateAccountStatus") {
        const parsedBody: unknown = JSON.parse(String(init?.body ?? "{}"));
        assert.ok(isRecord(parsedBody));
        const did = String(parsedBody.did ?? "");
        await new Promise<void>(resolve => pendingMutations.set(did, resolve));
        return jsonResponse({ did, status: "suspended", active: false });
      }
      if (parsed.pathname === "/xrpc/neco.pds.admin.listInviteCodes") {
        return jsonResponse({ codes: [] });
      }
      if (parsed.pathname === "/xrpc/com.atproto.server.createInviteCode") {
        inviteCreateCalls += 1;
        await new Promise<void>(resolve => pendingInviteCreates.push(resolve));
        return jsonResponse({ code: `pds-double-guard-${inviteCreateCalls}` });
      }
      return jsonResponse({ error: "NotFound", message: "not found" }, 404);
    };

    const dispose = mountPdsDashboard(host, {
      initialEndpoint: "http://mock-pds-1.local",
      initialPassword: "secret",
      initialAuthMode: "password",
      autoConnect: true,
      initialUrl: "http://127.0.0.1:4173/",
      fetchImpl: mockFetch,
    });

    try {
      await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
      requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.querySelector('tr[data-did="did:plc:row1"]') !== null);

      const row1Suspend = requireElement(host, 'tr[data-did="did:plc:row1"] button[data-action="suspend"]', dom.window.HTMLButtonElement);
      const row2Suspend = requireElement(host, 'tr[data-did="did:plc:row2"] button[data-action="suspend"]', dom.window.HTMLButtonElement);
      row1Suspend.click();
      await waitFor(() => pendingMutations.has("did:plc:row1"));
      requireElement(host, 'tr[data-did="did:plc:row2"] button[data-action="suspend"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => pendingMutations.has("did:plc:row2"));

      assert.equal(
        requireElement(host, 'tr[data-did="did:plc:row1"] button[data-action="suspend"]', dom.window.HTMLButtonElement).disabled,
        true,
      );
      assert.equal(
        requireElement(host, 'tr[data-did="did:plc:row2"] button[data-action="suspend"]', dom.window.HTMLButtonElement).disabled,
        true,
      );

      pendingMutations.get("did:plc:row1")!();
      await waitFor(
        () => requireElement(host, 'tr[data-did="did:plc:row1"] button[data-action="suspend"]', dom.window.HTMLButtonElement).disabled === false,
      );
      assert.equal(
        requireElement(host, 'tr[data-did="did:plc:row2"] button[data-action="suspend"]', dom.window.HTMLButtonElement).disabled,
        true,
      );

      pendingMutations.get("did:plc:row2")!();
      await waitFor(
        () => requireElement(host, 'tr[data-did="did:plc:row2"] button[data-action="suspend"]', dom.window.HTMLButtonElement).disabled === false,
      );

      const row1El = requireElement(host, 'tr[data-did="did:plc:row1"]', dom.window.HTMLTableRowElement);
      findButtonByText(row1El, "Inspect", dom).click();
      await waitFor(() => host.querySelector('[data-account-detail="true"]') !== null && pendingInspects.length === 1);

      const detailPane = requireElement(host, '[data-account-detail="true"]', dom.window.HTMLElement);
      findButtonByText(detailPane, "Close", dom).click();
      await waitFor(() => host.querySelector('[data-account-detail="true"]') === null);

      pendingInspects[0]!();
      await new Promise(resolve => setTimeout(resolve, 25));
      assert.equal(host.querySelector('[data-account-detail="true"]'), null);

      const pager = requireElement(host, ".pds-pager", dom.window.HTMLElement);
      findButtonByText(pager, "Next", dom).click();
      await waitFor(() => requestedCursors.includes("did:plc:row2"));

      requireElement(host, 'button[data-tab="invites"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.querySelector("form.pds-inline-form") !== null);
      const inviteForm = requireElement(host, "form.pds-inline-form", dom.window.HTMLFormElement);
      inviteForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      inviteForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      assert.equal(inviteCreateCalls, 1);
      pendingInviteCreates[0]!();
      await new Promise(resolve => setTimeout(resolve, 20));
      assert.equal(row1Suspend.type, "button");
      assert.equal(row2Suspend.type, "button");

      const countBeforeRelogin = requestedCursors.length;
      requireElement(host, 'button[data-action="sign-out"]', dom.window.HTMLButtonElement).click();
      await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);
      requireElement(host, 'button[data-auth-tab="password"]', dom.window.HTMLButtonElement).click();
      const pwForm = requireElement(host, 'form[data-auth-form="password"]', dom.window.HTMLFormElement);
      const pwInput = requireElement(pwForm, 'input[name="password"]', dom.window.HTMLInputElement);
      pwInput.value = "secret";
      pwInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
      pwForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
      requireElement(host, 'button[data-tab="accounts"]', dom.window.HTMLButtonElement).click();
      await waitFor(
        () =>
          requestedCursors.length > countBeforeRelogin &&
          (host.querySelector(".pds-pager-meta")?.textContent?.includes("Page 1") ?? false),
      );
      assert.equal(requestedCursors.at(-1), null);
    } finally {
      dispose();
    }
  });
}

async function sendRawHttpRequest(port: number, rawPayload: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const socket = createConnection({ host: "127.0.0.1", port }, () => {
      socket.write(rawPayload);
    });
    const chunks: Buffer[] = [];
    socket.on("data", chunk => chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
    socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.on("error", reject);
  });
}

function sendNodeHttpGet(
  port: number,
  path: string,
  headers: Readonly<Record<string, string>>,
): Promise<{ readonly status: number; readonly headers: IncomingMessage["headers"]; readonly body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, res => {
      const chunks: Buffer[] = [];
      res.on("data", chunk => chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk));
      res.on("end", () =>
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        }),
      );
    });
    req.on("error", reject);
    req.end();
  });
}

async function testDashboardProxyServerHardening(): Promise<void> {
  assert.throws(() => parseProxyPort("NaN"), /Invalid PORT/);
  assert.throws(() => parseProxyPort("4173abc"), /Invalid PORT/);
  assert.throws(() => parseProxyPort("-1"), /Invalid PORT/);
  assert.throws(() => parseProxyPort("70000"), /Invalid PORT/);
  assert.equal(parseProxyPort("4173"), 4173);

  assert.throws(() => validatePdsEndpoint("javascript:alert(1)"), /scheme/);
  assert.throws(() => validatePdsEndpoint("http://user:pass@127.0.0.1:2583"), /credentials/);
  assert.throws(() => validatePdsEndpoint("http://127.0.0.1:2583?foo=1"), /query or fragment/);
  assert.equal(validatePdsEndpoint("http://127.0.0.1:2583/"), "http://127.0.0.1:2583");

  const observed: Array<{ readonly url: string; readonly headers: IncomingMessage["headers"] }> = [];
  const upstream = createServer(async (req, res) => {
    await readRawBody(req);
    observed.push({ url: req.url ?? "", headers: req.headers });
    if (req.url === "/.well-known/oauth-authorization-server") {
      sendJson(res, 200, { issuer: "http://127.0.0.1:2583" }, { "cache-control": "no-store" });
      return;
    }
    if (req.url === "/oauth/par") {
      res.writeHead(400, {
        "content-type": "application/json",
        "dpop-nonce": "nonce-as-100",
        "cache-control": "no-store",
        pragma: "no-cache",
        "set-cookie": ["sid=one; HttpOnly; Path=/", "csrf=two; SameSite=Lax; Path=/"],
      });
      res.end(JSON.stringify({ error: "use_dpop_nonce" }));
      return;
    }
    if (req.url === "/oauth/authorize") {
      res.writeHead(303, {
        location: "http://127.0.0.1:4173/?code=ok&state=s1",
        "cache-control": "no-store",
      });
      res.end();
      return;
    }
    if (req.url === "/xrpc/oversized") {
      res.writeHead(200, { "content-type": "application/octet-stream" });
      res.end(Buffer.alloc(4096, 65));
      return;
    }
    if (req.url === "/xrpc/neco.pds.admin.getServerStats") {
      res.writeHead(401, {
        "content-type": "application/json",
        "dpop-nonce": "nonce-rs-200",
        "www-authenticate": 'DPoP error="use_dpop_nonce"',
      });
      res.end(JSON.stringify({ error: "use_dpop_nonce" }));
      return;
    }
    sendJson(res, 404, { error: "NotFound" });
  });
  await new Promise<void>(resolve => upstream.listen(0, "127.0.0.1", () => resolve()));
  const upstreamPort = getBoundPort(upstream);

  const proxy = createDashboardProxyServer({
    host: "127.0.0.1",
    port: 0,
    pdsEndpoint: `http://127.0.0.1:${upstreamPort}`,
    maxRequestBytes: 256,
    maxResponseBytes: 1024,
    upstreamTimeoutMs: 5000,
  });
  await new Promise<void>(resolve => proxy.listen(0, "127.0.0.1", () => resolve()));
  const proxyPort = getBoundPort(proxy);

  const ipv6RedirectProxy = createDashboardProxyServer({
    host: "::1",
    port: 0,
    pdsEndpoint: `http://127.0.0.1:${upstreamPort}`,
  });
  await new Promise<void>(resolve => ipv6RedirectProxy.listen(0, "127.0.0.1", () => resolve()));
  const ipv6RedirectPort = getBoundPort(ipv6RedirectProxy);

  try {
    const rawDoubleSlash = await sendRawHttpRequest(
      proxyPort,
      `GET //:80 HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(rawDoubleSlash, /^HTTP\/1\.1 400 /);

    const rawBadAbsolute = await sendRawHttpRequest(
      proxyPort,
      `GET http://[bad HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(rawBadAbsolute, /^HTTP\/1\.1 400 /);

    const healthyAfterMalformed = await fetch(`http://127.0.0.1:${proxyPort}/.well-known/oauth-authorization-server`);
    assert.equal(healthyAfterMalformed.status, 200);

    const unknownOAuth = await fetch(`http://127.0.0.1:${proxyPort}/oauth/unknown`);
    assert.equal(unknownOAuth.status, 404);

    const encodedTraversal = await sendNodeHttpGet(proxyPort, "/xrpc/..%2fsecret", { host: `127.0.0.1:${proxyPort}` });
    assert.equal(encodedTraversal.status, 400);

    const dotDotTraversal = await sendNodeHttpGet(proxyPort, "/xrpc/../secret", { host: `127.0.0.1:${proxyPort}` });
    assert.equal(dotDotTraversal.status, 400);

    const encodedBackslash = await sendNodeHttpGet(proxyPort, "/xrpc/foo%5cbar", { host: `127.0.0.1:${proxyPort}` });
    assert.equal(encodedBackslash.status, 400);

    assert.equal(observed.some(entry => entry.url.includes("secret") || entry.url.includes("unknown")), false);

    const localhostRedirect = await sendNodeHttpGet(proxyPort, "/?auth=oauth", { host: `localhost:${proxyPort}` });
    assert.equal(localhostRedirect.status, 302);
    assert.equal(localhostRedirect.headers.location, `http://127.0.0.1:${proxyPort}/?auth=oauth`);

    const subLocalhostRedirect = await sendNodeHttpGet(proxyPort, "/index.html", { host: `app.localhost:${proxyPort}` });
    assert.equal(subLocalhostRedirect.status, 302);
    assert.equal(subLocalhostRedirect.headers.location, `http://127.0.0.1:${proxyPort}/index.html`);

    const ipv6Redirect = await sendNodeHttpGet(ipv6RedirectPort, "/", { host: `localhost:${ipv6RedirectPort}` });
    assert.equal(ipv6Redirect.status, 302);
    assert.equal(ipv6Redirect.headers.location, `http://[::1]:${ipv6RedirectPort}/`);

    const tooLargeReq = await fetch(`http://127.0.0.1:${proxyPort}/oauth/par`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "x=".concat("a".repeat(512)),
    });
    assert.equal(tooLargeReq.status, 413);

    const tooLargeResp = await fetch(`http://127.0.0.1:${proxyPort}/xrpc/oversized`);
    assert.equal(tooLargeResp.status, 502);

    const parRes = await fetch(`http://127.0.0.1:${proxyPort}/oauth/par`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
        dpop: "hdr.pld.sig",
        cookie: "s=1",
        "x-unlisted": "drop-me",
      },
      body: "response_type=code",
    });
    assert.equal(parRes.status, 400);
    assert.equal(parRes.headers.get("dpop-nonce"), "nonce-as-100");
    assert.equal(parRes.headers.get("cache-control"), "no-store");
    assert.equal(parRes.headers.get("pragma"), "no-cache");
    assert.deepEqual(parRes.headers.getSetCookie(), [
      "sid=one; HttpOnly; Path=/",
      "csrf=two; SameSite=Lax; Path=/",
    ]);
    const parObserved = observed.find(entry => entry.url === "/oauth/par");
    assert.ok(parObserved !== undefined);
    assert.equal(parObserved.headers.dpop, "hdr.pld.sig");
    assert.equal(parObserved.headers.cookie, "s=1");
    assert.equal(parObserved.headers["x-unlisted"], undefined);

    const authorizeRes = await fetch(`http://127.0.0.1:${proxyPort}/oauth/authorize`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "decision=approve",
    });
    assert.equal(authorizeRes.status, 303);
    assert.equal(authorizeRes.headers.get("location"), "http://127.0.0.1:4173/?code=ok&state=s1");

    const xrpcRes = await fetch(`http://127.0.0.1:${proxyPort}/xrpc/neco.pds.admin.getServerStats`, {
      headers: { authorization: "DPoP tok", dpop: "rs.proof" },
    });
    assert.equal(xrpcRes.status, 401);
    assert.equal(xrpcRes.headers.get("dpop-nonce"), "nonce-rs-200");
    assert.equal(xrpcRes.headers.get("www-authenticate"), 'DPoP error="use_dpop_nonce"');
  } finally {
    await new Promise<void>((resolve, reject) => ipv6RedirectProxy.close(err => (err ? reject(err) : resolve())));
    await new Promise<void>((resolve, reject) => proxy.close(err => (err ? reject(err) : resolve())));
    await new Promise<void>((resolve, reject) => upstream.close(err => (err ? reject(err) : resolve())));
  }
}

async function testOAuthSecurityAndConcurrencyInvariants(): Promise<void> {
  const jsScheme = inspectLoopbackRedirectUri("javascript://localhost/%0aalert(1)");
  assert.equal(jsScheme.ok, false);
  if (!jsScheme.ok) {
    assert.equal(jsScheme.reason, "invalid_scheme");
    assert.equal(jsScheme.suggestedUrl, undefined);
  }
  const vbScheme = inspectLoopbackRedirectUri("vbscript://localhost/foo");
  assert.equal(vbScheme.ok, false);
  if (!vbScheme.ok) {
    assert.equal(vbScheme.reason, "invalid_scheme");
    assert.equal(vbScheme.suggestedUrl, undefined);
  }
  const dataScheme = inspectLoopbackRedirectUri("data:text/html,<script>alert(1)</script>");
  assert.equal(dataScheme.ok, false);
  if (!dataScheme.ok) {
    assert.equal(dataScheme.reason, "invalid_scheme");
    assert.equal(dataScheme.suggestedUrl, undefined);
  }

  assert.equal(parseHttpBaseUrl("http://user:pass@127.0.0.1:2583"), null);
  assert.equal(parseHttpBaseUrl("http://127.0.0.1:2583?query=1"), null);
  assert.equal(parseHttpBaseUrl("http://127.0.0.1:2583#frag"), null);
  assert.equal(parseHttpBaseUrl("http://127.0.0.1:2583?"), null);
  assert.equal(parseHttpBaseUrl("http://127.0.0.1:2583#"), null);
  assert.ok(parseHttpBaseUrl("http://127.0.0.1:2583") !== null);

  const hostHijack = resolveAsRequestTargets(
    "http://127.0.0.1:4173",
    "https://pds.example/a",
    "https://pds.example/a@evil.example/oauth/token",
  );
  assert.equal(hostHijack.ok, false);

  const crossOriginTarget = resolveAsRequestTargets(
    "http://127.0.0.1:4173",
    "https://pds.example",
    "https://evil.example/oauth/token",
  );
  assert.equal(crossOriginTarget.ok, false);

  const validSubpath = resolveAsRequestTargets(
    "http://127.0.0.1:4173",
    "https://pds.example/pds",
    "https://pds.example/pds/oauth/token",
  );
  assert.equal(validSubpath.ok, true);
  if (validSubpath.ok) {
    assert.equal(validSubpath.value.fetchUrl, "http://127.0.0.1:4173/oauth/token");
    assert.equal(validSubpath.value.htu, "https://pds.example/pds/oauth/token");
  }

  const crossOriginMeta = decodeAuthorizationServerMetadata({
    issuer: "https://pds.example",
    authorization_endpoint: "https://evil.example/oauth/authorize",
    token_endpoint: "https://pds.example/oauth/token",
    pushed_authorization_request_endpoint: "https://pds.example/oauth/par",
  });
  assert.equal(crossOriginMeta.ok, false);

  const crossOriginRevokeMeta = decodeAuthorizationServerMetadata({
    issuer: "https://pds.example",
    authorization_endpoint: "https://pds.example/oauth/authorize",
    token_endpoint: "https://pds.example/oauth/token",
    pushed_authorization_request_endpoint: "https://pds.example/oauth/par",
    revocation_endpoint: "https://evil.example/oauth/revoke",
  });
  assert.equal(crossOriginRevokeMeta.ok, false);

  const hijackMeta = decodeAuthorizationServerMetadata({
    issuer: "https://pds.example/a",
    authorization_endpoint: "https://pds.example/a/oauth/authorize",
    token_endpoint: "https://pds.example/a@evil.example/oauth/token",
    pushed_authorization_request_endpoint: "https://pds.example/a/oauth/par",
  });
  assert.equal(hijackMeta.ok, false);

  const bothCodeAndError = parseOAuthCallbackUrl("http://127.0.0.1:4173/?code=abc&error=access_denied&state=s1");
  assert.equal(bothCodeAndError.kind, "invalid");
  const dupCode = parseOAuthCallbackUrl("http://127.0.0.1:4173/?code=a&code=b&state=s1");
  assert.equal(dupCode.kind, "invalid");
  const dupState = parseOAuthCallbackUrl("http://127.0.0.1:4173/?code=a&state=s1&state=s2");
  assert.equal(dupState.kind, "invalid");

  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  let capturedAuthHeader = "";
  let capturedDpopHeader = "";
  const pathGuardSession = createDpopAdminSession({
    endpoint: "http://127.0.0.1:4173",
    issuer: "http://127.0.0.1:2583",
    clientId: buildLoopbackClientId("http://127.0.0.1:4173/", ADMIN_OAUTH_SCOPE),
    tokenEndpoint: "http://127.0.0.1:2583/oauth/token",
    dpopKeyPair: keyPair,
    accessToken: "tok-1",
    scope: ADMIN_OAUTH_SCOPE,
    sub: "did:plc:alice000000000000000001",
    expiresIn: 3600,
    cryptoImpl: globalThis.crypto,
    fetchImpl: async (_input, init) => {
      const hdrs = new Headers(init?.headers);
      capturedAuthHeader = hdrs.get("authorization") ?? "";
      capturedDpopHeader = hdrs.get("dpop") ?? "";
      return new Response("{}", { status: 200 });
    },
  });
  for (const badPath of ["//evil.com/xrpc/foo", "xrpc/foo", "@evil.com/xrpc/foo", "/xrpc\\evil", "/xrpc/\nfoo"]) {
    const res = await pathGuardSession.authorizedFetch({ method: "GET", path: badPath });
    assert.equal(res.ok, false, `Expected bad path to fail: ${badPath}`);
  }
  const dedupRes = await pathGuardSession.authorizedFetch({
    method: "GET",
    path: "/xrpc/test",
    headers: { Authorization: "Bearer stale", DPoP: "stale.jwt" },
  });
  assert.equal(dedupRes.ok, true);
  assert.equal(capturedAuthHeader, "DPoP tok-1");
  assert.equal(capturedDpopHeader.includes(","), false);

  const state = createInitialMockState();
  const pds = await startMockPdsServer(state);
  const baseUrl = "http://127.0.0.1:4173/";

  try {
    state.scopesSupported = ["atproto", "transition:generic"];
    const scopeStore = createMemoryOAuthStateStore();
    const parBefore = state.parAttemptCount;
    const missingScopeResult = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: scopeStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(missingScopeResult.ok, false);
    if (!missingScopeResult.ok) {
      assert.match(missingScopeResult.error.message, /Admin OAuth is not enabled on this PDS \(missing neco:pds\.admin scope\)/);
    }
    assert.equal(state.parAttemptCount, parBefore, "Must fail before sending PAR when neco:pds.admin is unsupported");

    state.scopesSupported = ["atproto", "transition:generic", "neco:pds.admin"];

    const raceStore = createMemoryOAuthStateStore();
    const begunRace = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: raceStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(begunRace.ok, true);
    if (!begunRace.ok) return;
    const raceCbUrl = pds.approvePar(begunRace.value.requestUri, "did:plc:alice000000000000000001");
    const tokenCallsBeforeDouble = state.tokenExchangeAttemptCount;
    const [cbA, cbB] = await Promise.all([
      completeAdminOAuthCallback({ callbackUrl: raceCbUrl, store: raceStore, cryptoImpl: globalThis.crypto }),
      completeAdminOAuthCallback({ callbackUrl: raceCbUrl, store: raceStore, cryptoImpl: globalThis.crypto }),
    ]);
    const successes = [cbA, cbB].filter(item => item.ok);
    const failures = [cbA, cbB].filter(item => !item.ok);
    assert.equal(successes.length, 1, "Concurrent double callback must succeed exactly once");
    assert.equal(failures.length, 1);
    if (!failures[0]!.ok) {
      assert.equal(failures[0]!.error.kind, "StateMismatchError");
    }
    assert.equal(
      state.tokenExchangeAttemptCount - tokenCallsBeforeDouble,
      1,
      "Atomic consumePending must prevent duplicate /oauth/token calls",
    );

    const ttlStore = createMemoryOAuthStateStore();
    let fakeNow = Date.now();
    const begunTtl = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: ttlStore,
      cryptoImpl: globalThis.crypto,
      now: () => fakeNow,
    });
    assert.equal(begunTtl.ok, true);
    if (!begunTtl.ok) return;
    const ttlCb = pds.approvePar(begunTtl.value.requestUri, "did:plc:alice000000000000000001");
    fakeNow += 20 * 60 * 1000;
    const expiredCb = await completeAdminOAuthCallback({
      callbackUrl: ttlCb,
      store: ttlStore,
      cryptoImpl: globalThis.crypto,
      now: () => fakeNow,
    });
    assert.equal(expiredCb.ok, false);
    if (!expiredCb.ok) {
      assert.equal(expiredCb.error.kind, "StateMismatchError");
      assert.match(expiredCb.error.message, /expired/i);
    }
    assert.equal(await ttlStore.loadPending(begunTtl.value.state), null);

    const sharedStore = createMemoryOAuthStateStore();
    const s1Begin = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: sharedStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(s1Begin.ok, true);
    if (!s1Begin.ok) return;
    const s1Done = await completeAdminOAuthCallback({
      callbackUrl: pds.approvePar(s1Begin.value.requestUri, "did:plc:alice000000000000000001"),
      store: sharedStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(s1Done.ok, true);
    if (!s1Done.ok) return;

    const s2Begin = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: sharedStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(s2Begin.ok, true);
    if (!s2Begin.ok) return;

    state.failNextRefresh = true;
    const failedRefresh = await s1Done.value.session.refresh();
    assert.equal(failedRefresh.ok, false);
    if (!failedRefresh.ok) {
      assert.equal(failedRefresh.error.kind, "RefreshError");
      assert.equal(failedRefresh.error.status, 400);
      assert.equal(failedRefresh.error.oauthError, "invalid_grant");
    }
    assert.ok(
      (await sharedStore.loadPending(s2Begin.value.state)) !== null,
      "Session 1 failed refresh must not clear Session 2 pending transaction",
    );
    await s1Done.value.session.revoke();
    assert.ok(
      (await sharedStore.loadPending(s2Begin.value.state)) !== null,
      "Session 1 revoke must not clear Session 2 pending transaction",
    );
    await sharedStore.deletePending(s2Begin.value.state);

    const rrStore = createMemoryOAuthStateStore();
    const rrBegin = await beginAdminOAuth({
      endpoint: pds.url,
      redirectUri: baseUrl,
      store: rrStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(rrBegin.ok, true);
    if (!rrBegin.ok) return;
    const rrDone = await completeAdminOAuthCallback({
      callbackUrl: pds.approvePar(rrBegin.value.requestUri, "did:plc:alice000000000000000001"),
      store: rrStore,
      cryptoImpl: globalThis.crypto,
    });
    assert.equal(rrDone.ok, true);
    if (!rrDone.ok) return;

    let enteredRefresh!: () => void;
    const refreshEnteredPromise = new Promise<void>(resolve => {
      enteredRefresh = resolve;
    });
    let releaseRefresh!: () => void;
    state.onRefreshEntered = enteredRefresh;
    state.refreshHold = new Promise<void>(resolve => {
      releaseRefresh = resolve;
    });

    const revokesBeforeRace = state.revokeCalls.length;
    const tokenSeqBeforeRace = state.tokenSeq;
    const refreshPromise = rrDone.value.session.refresh();
    await refreshEnteredPromise;
    const revokePromise = rrDone.value.session.revoke();
    await new Promise(resolve => setTimeout(resolve, 20));
    releaseRefresh();
    const [refreshOutcome, revokeOutcome] = await Promise.all([refreshPromise, revokePromise]);
    assert.equal(refreshOutcome.ok, false);
    assert.equal(revokeOutcome.ok, true);
    assert.equal(rrDone.value.session.info().active, false);
    const expectedRotatedRefresh = `rtk_${tokenSeqBeforeRace + 1}_secret`;
    const newRevokes = state.revokeCalls.slice(revokesBeforeRace).map(call => call.token);
    assert.ok(
      newRevokes.includes(expectedRotatedRefresh),
      `Expected rotated refresh token ${expectedRotatedRefresh} to be revoked during refresh/revoke race (got ${JSON.stringify(newRevokes)})`,
    );
    assert.equal(state.refreshTokens.has(expectedRotatedRefresh), false);

    const netErrSession = createDpopAdminSession({
      endpoint: "http://127.0.0.1:4173",
      issuer: "http://127.0.0.1:2583",
      clientId: buildLoopbackClientId(baseUrl, ADMIN_OAUTH_SCOPE),
      tokenEndpoint: "http://127.0.0.1:2583/oauth/token",
      dpopKeyPair: keyPair,
      accessToken: "atk-live",
      refreshToken: "rtk-live",
      scope: ADMIN_OAUTH_SCOPE,
      sub: "did:plc:alice000000000000000001",
      expiresIn: 3600,
      cryptoImpl: globalThis.crypto,
      fetchImpl: async () => {
        throw new Error("socket hang up");
      },
    });
    const netRefreshRes = await netErrSession.refresh();
    assert.equal(netRefreshRes.ok, false);
    if (!netRefreshRes.ok) {
      assert.equal(netRefreshRes.error.kind, "NetworkError");
      assert.equal(netRefreshRes.error.status, undefined);
      assert.equal(netRefreshRes.error.oauthError, undefined);
    }
    assert.equal(netErrSession.info().active, true, "Transient NetworkError during refresh must not mark session as invalid_grant");

    let savedPendingState = "";
    const unmountStore = createMemoryOAuthStateStore();
    const trackedStore = {
      async savePending(tx: Parameters<typeof unmountStore.savePending>[0]): Promise<void> {
        savedPendingState = tx.state;
        await unmountStore.savePending(tx);
      },
      loadPending: unmountStore.loadPending,
      consumePending: unmountStore.consumePending,
      deletePending: unmountStore.deletePending,
      clearAll: unmountStore.clearAll,
    };
    let releaseParFetch!: () => void;
    let parFetchStarted!: () => void;
    let heldPar = false;
    const parStartedPromise = new Promise<void>(resolve => {
      parFetchStarted = resolve;
    });
    const delayedParFetch: typeof fetch = async (input, init) => {
      const target = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (target.endsWith("/oauth/par") && !heldPar) {
        heldPar = true;
        parFetchStarted();
        await new Promise<void>(resolve => {
          releaseParFetch = resolve;
        });
      }
      return fetch(input, init);
    };
    await withDom(baseUrl, async (dom, host) => {
      const dispose = mountPdsDashboard(host, {
        initialEndpoint: pds.url,
        initialUrl: baseUrl,
        oauthStore: trackedStore,
        cryptoImpl: globalThis.crypto,
        fetchImpl: delayedParFetch,
      });
      const styleEl = dom.window.document.head.querySelector('style[data-pds-dashboard-styles="true"]');
      assert.match(styleEl?.textContent ?? "", /prefers-color-scheme:\s*dark/);

      const oauthForm = requireElement(host, 'form[data-auth-form="oauth"]', dom.window.HTMLFormElement);
      oauthForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
      await parStartedPromise;
      dispose();
      releaseParFetch();
      await waitFor(() => savedPendingState.length > 0);
      await waitFor(() => true);
      await new Promise(resolve => setTimeout(resolve, 40));
      assert.equal(
        await unmountStore.loadPending(savedPendingState),
        null,
        "Disposing dashboard during beginAdminOAuth must clean up orphaned pending state",
      );
    });

    await withDom(baseUrl, async (dom, host) => {
      let releaseOldStats401!: () => void;
      let oldStatsStarted!: () => void;
      const oldStatsStartedPromise = new Promise<void>(resolve => {
        oldStatsStarted = resolve;
      });
      let holdOldSessionStats = false;
      const statsBody = JSON.stringify({
        version: "0.4.0",
        accounts: { total: 1, active: 1, suspended: 0, takendown: 0, deactivated: 0, deleted: 0 },
        repos: { total: 1 },
        blobs: { count: 0, totalBytes: 0 },
        firehose: { enabled: true, lastSeq: 1, subscriberCount: 0, historyLen: 0 },
        storage: { tableCount: 1, totalValueBytes: 0 },
        invites: { required: false, total: 0, active: 0 },
      });
      const reloginFetch: typeof fetch = async input => {
        const pathname = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url).pathname;
        if (pathname === "/xrpc/_health") {
          return new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 });
        }
        if (pathname === "/xrpc/neco.pds.admin.getServerStats") {
          if (holdOldSessionStats) {
            holdOldSessionStats = false;
            oldStatsStarted();
            await new Promise<void>(resolve => {
              releaseOldStats401 = resolve;
            });
            return new Response(
              JSON.stringify({ error: "AuthenticationRequired", message: "stale session expired" }),
              { status: 401 },
            );
          }
          return new Response(statsBody, { status: 200 });
        }
        return new Response("{}", { status: 200 });
      };

      const dispose = mountPdsDashboard(host, {
        initialEndpoint: "http://127.0.0.1:2583",
        initialPassword: "pw1",
        initialAuthMode: "password",
        autoConnect: true,
        initialUrl: baseUrl,
        fetchImpl: reloginFetch,
      });
      try {
        await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);
        await waitFor(() => host.textContent?.includes("v0.4.0") === true);

        holdOldSessionStats = true;
        findButtonByText(host, "Refresh", dom).click();
        await oldStatsStartedPromise;

        requireElement(host, 'button[data-action="sign-out"]', dom.window.HTMLButtonElement).click();
        await waitFor(() => host.querySelector('[data-auth-gate="true"]') !== null);

        requireElement(host, 'button[data-auth-tab="password"]', dom.window.HTMLButtonElement).click();
        const pwForm = requireElement(host, 'form[data-auth-form="password"]', dom.window.HTMLFormElement);
        const pwInput = requireElement(pwForm, 'input[name="password"]', dom.window.HTMLInputElement);
        pwInput.value = "pw2";
        pwInput.dispatchEvent(new dom.window.Event("input", { bubbles: true }));
        pwForm.dispatchEvent(new dom.window.Event("submit", { bubbles: true, cancelable: true }));
        await waitFor(() => host.querySelector('[data-pds-dashboard="true"]') !== null);

        releaseOldStats401();
        await new Promise(resolve => setTimeout(resolve, 40));
        assert.ok(
          host.querySelector('[data-pds-dashboard="true"]') !== null,
          "Delayed 401 from previous signed-out session must not sign out the new session",
        );
        assert.equal(host.querySelector('[data-auth-gate="true"]'), null);
      } finally {
        dispose();
      }
    });
  } finally {
    await pds.close();
  }
}

async function testAdminContractDecoderUpdates(): Promise<void> {
  let statsPayload: unknown = {
    version: "0.4.0",
    accounts: { total: 5, active: 1, suspended: 1, takendown: 1, deactivated: 1, deleted: 1 },
    repos: { total: 5 },
    blobs: { count: 0, totalBytes: 0 },
    firehose: { enabled: true, lastSeq: 1, subscriberCount: 0, historyLen: 0 },
    storage: { tableCount: 1, totalValueBytes: 0 },
    invites: { required: true, total: 1, active: 1 },
  };
  let accountInfoPayload: unknown = {
    did: "did:plc:alice000000000000000001",
    handle: "alice.test",
    indexedAt: "2026-12-01T10:00:00Z",
    status: "active",
    active: true,
    rev: null,
    sessionCount: 0,
  };
  let invitesPayload: unknown = {
    codes: [
      {
        code: "pds-state-test",
        available: 1,
        disabled: false,
        forAccount: null,
        uses: [
          { usedBy: "did:plc:u1", usedAt: "2026-12-05T09:00:00Z", state: "reserved" },
          { usedBy: "did:plc:u2", usedAt: "2026-12-05T10:00:00Z", state: "consumed" },
        ],
        createdAt: "2026-12-05T08:00:00Z",
      },
    ],
  };

  const client = createPdsAdminClient({
    endpoint: "http://127.0.0.1:2583",
    password: "pw",
    fetchImpl: async input => {
      const pathname = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url).pathname;
      const body =
        pathname === "/xrpc/neco.pds.admin.getServerStats"
          ? statsPayload
          : pathname === "/xrpc/com.atproto.admin.getAccountInfo"
            ? accountInfoPayload
            : invitesPayload;
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    },
  });

  const statsOk = await client.getServerStats();
  assert.equal(statsOk.ok, true);
  if (statsOk.ok) {
    assert.equal(statsOk.value.accounts.deleted, 1);
    assert.equal(statsOk.value.accounts.total, 5);
  }

  statsPayload = {
    version: "0.4.0",
    accounts: { total: 4, active: 1, suspended: 1, takendown: 1, deactivated: 1 },
    repos: { total: 4 },
    blobs: { count: 0, totalBytes: 0 },
    firehose: { enabled: true, lastSeq: 1, subscriberCount: 0, historyLen: 0 },
    storage: { tableCount: 1, totalValueBytes: 0 },
    invites: { required: true, total: 1, active: 1 },
  };
  const statsMissingDeleted = await client.getServerStats();
  assert.equal(statsMissingDeleted.ok, false);
  if (!statsMissingDeleted.ok) {
    assert.equal(statsMissingDeleted.error.kind, "SchemaDecodeError");
    assert.match(statsMissingDeleted.error.violatedCondition ?? "", /serverStats\.accounts\.deleted/);
  }

  const infoOk = await client.getAccountInfo("did:plc:alice000000000000000001");
  assert.equal(infoOk.ok, true);
  if (infoOk.ok) {
    assert.equal(infoOk.value.indexedAt, "2026-12-01T10:00:00Z");
  }

  accountInfoPayload = {
    did: "did:plc:alice000000000000000001",
    handle: "alice.test",
    indexedAt: null,
    status: "active",
    active: true,
    rev: null,
    sessionCount: 0,
  };
  const infoNullIndexedAt = await client.getAccountInfo("did:plc:alice000000000000000001");
  assert.equal(infoNullIndexedAt.ok, false);
  if (!infoNullIndexedAt.ok) {
    assert.equal(infoNullIndexedAt.error.kind, "SchemaDecodeError");
    assert.match(infoNullIndexedAt.error.violatedCondition ?? "", /getAccountInfo\.indexedAt must be a string/);
  }

  const invitesOk = await client.listInviteCodes();
  assert.equal(invitesOk.ok, true);
  if (invitesOk.ok) {
    assert.equal(invitesOk.value.codes[0]!.uses[0]!.state, "reserved");
    assert.equal(invitesOk.value.codes[0]!.uses[1]!.state, "consumed");
  }

  invitesPayload = {
    codes: [
      {
        code: "pds-state-test",
        available: 1,
        disabled: false,
        forAccount: null,
        uses: [{ usedBy: "did:plc:u1", usedAt: "2026-12-05T09:00:00Z", state: "pending" }],
        createdAt: "2026-12-05T08:00:00Z",
      },
    ],
  };
  const invitesBadState = await client.listInviteCodes();
  assert.equal(invitesBadState.ok, false);
  if (!invitesBadState.ok) {
    assert.equal(invitesBadState.error.kind, "SchemaDecodeError");
    assert.match(invitesBadState.error.violatedCondition ?? "", /state must be "reserved" or "consumed"/);
  }
}

async function testBrowserBundleHasNoNodeImports(): Promise<void> {
  const bundlePath = new URL("../dist/main.js", import.meta.url);
  const bundleSource = await readFile(bundlePath, "utf8");
  assert.ok(bundleSource.length > 0, "Browser bundle must not be empty");
  assert.equal(/\bnode:[a-z0-9_-]+/i.test(bundleSource), false, "Browser bundle must not contain node:* imports");
  assert.equal(/\brequire\s*\(\s*["']node:/i.test(bundleSource), false, "Browser bundle must not require node:* modules");
}

const mockState = createInitialMockState();
const server = await startMockPdsServer(mockState);
try {
  await testStaleOutOfOrderQueryDiscarded();
  await testVersionedQueryEdgeCases();
  await testOAuthContractHelpers();
  await testDashboardProxyServerHardening();
  await testOAuthSecurityAndConcurrencyInvariants();
  await testConcurrentBusyAndInspectCloseAndConnectionReset();
  await testRuntimeDecoderRejectsMalformedJsonAndAuthHook(server.url, mockState);
  await testPasswordAuthGateAndFullPanelLifecycle(server.url, mockState);
  await testFullAdminOAuthProxyAndSingleFlightRefreshAndRevoke();
  await testOAuthCallbackRejections();
  await testAuthenticatedAuthRejectionReturnsToGateWithoutStaleData();
  await testAdminContractDecoderUpdates();
  await testBrowserBundleHasNoNodeImports();
  assert.deepEqual(drainEvaluationDiagnostics(), []);
  assert.deepEqual(drainLifecycleDiagnostics(), []);
  console.log(
    "pds-dashboard: auth gate, Admin OAuth 2.0 (PKCE+DPoP, proxy htu, nonce retries, single-flight refresh, revoke), OAuth security/race/proxy invariants, password login, callback rejections, 401/403 expiry reset, 4 panels, custom plugin, concurrent busy, and browser bundle checks passed",
  );
} finally {
  await server.close();
}
