export const ADMIN_OAUTH_SCOPE = "atproto neco:pds.admin";

const DEFAULT_PENDING_TTL_MS = 15 * 60 * 1000;
const DEFAULT_IDB_NAME = "neco-pds-dashboard-oauth";
const IDB_VERSION = 1;
const IDB_STORE_PENDING = "pending";
const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

export type OAuthClientErrorKind =
  | "ConfigurationError"
  | "LoopbackHostError"
  | "StorageError"
  | "CryptoError"
  | "NetworkError"
  | "HttpError"
  | "JsonParseError"
  | "SchemaDecodeError"
  | "CallbackError"
  | "StateMismatchError"
  | "IssuerMismatchError"
  | "RefreshError";

export interface OAuthClientError {
  readonly kind: OAuthClientErrorKind;
  readonly operation: string;
  readonly endpoint: string;
  readonly status?: number;
  readonly oauthError?: string;
  readonly message: string;
  readonly violatedCondition?: string;
  readonly suggestedUrl?: string;
  readonly cause?: unknown;
}

export type OAuthResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: OAuthClientError };

export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly pushedAuthorizationRequestEndpoint: string;
  readonly revocationEndpoint?: string;
  readonly scopesSupported?: readonly string[];
}

export interface DpopPublicJwk {
  readonly crv: "P-256";
  readonly kty: "EC";
  readonly x: string;
  readonly y: string;
}

export interface PendingOAuthTransaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly endpoint: string;
  readonly issuer: string;
  readonly tokenEndpoint: string;
  readonly revocationEndpoint?: string;
  readonly scope: string;
  readonly dpopKeyPair: CryptoKeyPair;
  readonly asNonce?: string;
  readonly createdAt: number;
}

export interface OAuthStateStore {
  savePending(transaction: PendingOAuthTransaction): Promise<void>;
  loadPending(state: string): Promise<PendingOAuthTransaction | null>;
  consumePending(state: string): Promise<PendingOAuthTransaction | null>;
  deletePending(state: string): Promise<void>;
  clearAll(): Promise<void>;
}

export interface ResolvedAsTargets {
  readonly fetchUrl: string;
  readonly htu: string;
}

export type LoopbackRedirectInspection =
  | { readonly ok: true; readonly redirectUri: string }
  | {
      readonly ok: false;
      readonly reason: "localhost" | "not_loopback_ip" | "invalid_scheme" | "invalid_url" | "has_credentials";
      readonly message: string;
      readonly suggestedUrl?: string;
    };

export type ParsedOAuthCallback =
  | { readonly kind: "none" }
  | {
      readonly kind: "invalid";
      readonly message: string;
      readonly state: string | null;
    }
  | {
      readonly kind: "code";
      readonly code: string;
      readonly state: string | null;
      readonly iss: string | null;
    }
  | {
      readonly kind: "error";
      readonly error: string;
      readonly errorDescription: string | null;
      readonly state: string | null;
      readonly iss: string | null;
    };

export interface BeginAdminOAuthOptions {
  readonly endpoint: string;
  readonly redirectUri: string;
  readonly loginHint?: string;
  readonly scope?: string;
  readonly store: OAuthStateStore;
  readonly fetchImpl?: typeof fetch;
  readonly cryptoImpl?: Crypto;
  readonly now?: () => number;
}

export interface BeginAdminOAuthResult {
  readonly authorizationUrl: string;
  readonly requestUri: string;
  readonly expiresIn: number;
  readonly state: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly metadata: AuthorizationServerMetadata;
}

export interface CompleteAdminOAuthCallbackOptions {
  readonly callbackUrl: string;
  readonly store: OAuthStateStore;
  readonly fetchImpl?: typeof fetch;
  readonly cryptoImpl?: Crypto;
  readonly now?: () => number;
  readonly pendingTtlMs?: number;
}

export interface CompleteAdminOAuthCallbackResult {
  readonly session: DpopAdminSession;
  readonly endpoint: string;
  readonly issuer: string;
  readonly sub: string;
  readonly scope: string;
}

export interface DpopAdminSessionOptions {
  readonly endpoint: string;
  readonly issuer: string;
  readonly clientId: string;
  readonly tokenEndpoint: string;
  readonly revocationEndpoint?: string;
  readonly dpopKeyPair: CryptoKeyPair;
  readonly accessToken: string;
  readonly refreshToken?: string;
  readonly scope: string;
  readonly sub: string;
  readonly expiresIn: number;
  readonly initialAsNonce?: string;
  readonly initialRsNonce?: string;
  readonly fetchImpl?: typeof fetch;
  readonly cryptoImpl?: Crypto;
  readonly now?: () => number;
}

export interface DpopSessionInfo {
  readonly endpoint: string;
  readonly issuer: string;
  readonly clientId: string;
  readonly sub: string;
  readonly scope: string;
  readonly expiresAt: number;
  readonly hasRefreshToken: boolean;
  readonly active: boolean;
}

export interface DpopAuthorizedFetchInput {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

export interface DpopAdminSession {
  info(): DpopSessionInfo;
  authorizedFetch(input: DpopAuthorizedFetchInput): Promise<OAuthResult<Response>>;
  refresh(): Promise<OAuthResult<DpopSessionInfo>>;
  revoke(): Promise<OAuthResult<void>>;
  clear(): Promise<void>;
  clearMemory(): void;
}

interface DecodedParResponse {
  readonly requestUri: string;
  readonly expiresIn: number;
}

interface DecodedTokenResponse {
  readonly accessToken: string;
  readonly tokenType: "DPoP";
  readonly expiresIn: number;
  readonly refreshToken?: string;
  readonly scope: string;
  readonly sub: string;
  readonly iss?: string;
}

type JsonRecord = Readonly<Record<string, unknown>>;

type DecodeResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly condition: string };

function decodeOk<T>(value: T): DecodeResult<T> {
  return { ok: true, value };
}

function decodeFail<T>(condition: string): DecodeResult<T> {
  return { ok: false, condition };
}

function oauthFail<T>(error: OAuthClientError): OAuthResult<T> {
  return { ok: false, error };
}

function isJsonRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCryptoKeyLike(value: unknown): value is CryptoKey {
  if (typeof value !== "object" || value === null) return false;
  if (typeof CryptoKey !== "undefined" && value instanceof CryptoKey) return true;
  if (!isJsonRecord(value)) return false;
  return (
    (value.type === "public" || value.type === "private" || value.type === "secret") &&
    typeof value.extractable === "boolean" &&
    typeof value.algorithm === "object" &&
    value.algorithm !== null &&
    Array.isArray(value.usages)
  );
}

function isCryptoKeyPairLike(value: unknown): value is CryptoKeyPair {
  if (!isJsonRecord(value)) return false;
  return isCryptoKeyLike(value.publicKey) && isCryptoKeyLike(value.privateKey);
}

function normalizeOriginString(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

export function isSafeHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_PATTERN.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function parseHttpBaseUrl(raw: string): URL | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_PATTERN.test(trimmed)) return null;
  if (trimmed.includes("?") || trimmed.includes("#")) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username.length > 0 || parsed.password.length > 0) return null;
    if (parsed.search.length > 0 || parsed.hash.length > 0) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function isSingleLeadingSlashPath(path: string): boolean {
  return (
    path.length > 0 &&
    path.startsWith("/") &&
    !path.startsWith("//") &&
    !path.includes("\\") &&
    !CONTROL_CHAR_PATTERN.test(path)
  );
}

function isIpv4Loopback(hostname: string): boolean {
  const parts = hostname.split(".");
  if (parts.length !== 4) return false;
  for (let index = 0; index < 4; index += 1) {
    const part = parts[index]!;
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const value = Number.parseInt(part, 10);
    if (value < 0 || value > 255) return false;
    if (index === 0 && value !== 127) return false;
  }
  return true;
}

function isIpv6Loopback(hostname: string): boolean {
  const normalized = hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1).toLowerCase()
    : hostname.toLowerCase();
  return normalized === "::1" || normalized === "0:0:0:0:0:0:0:1";
}

export function inspectLoopbackRedirectUri(rawUrl: string): LoopbackRedirectInspection {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || CONTROL_CHAR_PATTERN.test(trimmed)) {
    return {
      ok: false,
      reason: "invalid_url",
      message: "Current page URL is not a valid URL for OAuth redirect_uri.",
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      ok: false,
      reason: "invalid_url",
      message: "Current page URL is not a valid URL for OAuth redirect_uri.",
    };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      reason: "invalid_scheme",
      message: "ATProto loopback OAuth redirect_uri requires an http:// IP loopback URL (127.0.0.1 or [::1]).",
    };
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    return {
      ok: false,
      reason: "has_credentials",
      message: "OAuth redirect_uri must not contain embedded username or password.",
    };
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname === "localhost" || hostname.endsWith(".localhost")) {
    const suggested = new URL(parsed.toString());
    suggested.protocol = "http:";
    suggested.hostname = "127.0.0.1";
    const safeSuggestedUrl =
      suggested.protocol === "http:" && suggested.hostname === "127.0.0.1"
        ? suggested.toString()
        : undefined;
    return {
      ok: false,
      reason: "localhost",
      message: safeSuggestedUrl
        ? `ATProto loopback OAuth requires an IP loopback address (127.0.0.1 or [::1]) instead of "${parsed.hostname}". Open ${safeSuggestedUrl} to sign in with OAuth.`
        : `ATProto loopback OAuth requires an IP loopback address (127.0.0.1 or [::1]) instead of "${parsed.hostname}".`,
      ...(safeSuggestedUrl !== undefined ? { suggestedUrl: safeSuggestedUrl } : {}),
    };
  }
  if (parsed.protocol !== "http:") {
    return {
      ok: false,
      reason: "invalid_scheme",
      message: "ATProto loopback OAuth redirect_uri requires an http:// IP loopback URL (127.0.0.1 or [::1]).",
    };
  }
  if (!isIpv4Loopback(hostname) && !isIpv6Loopback(hostname)) {
    return {
      ok: false,
      reason: "not_loopback_ip",
      message:
        `ATProto loopback OAuth requires an IP loopback host (127.0.0.1 or [::1]); "${parsed.hostname}" is not a loopback IP address.`,
    };
  }
  parsed.search = "";
  parsed.hash = "";
  return { ok: true, redirectUri: parsed.toString() };
}

export function buildLoopbackClientId(redirectUri: string, scope: string = ADMIN_OAUTH_SCOPE): string {
  return `http://localhost/?redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(scope)}`;
}

export function stripQueryAndFragment(pathOrUrl: string): string {
  const queryIndex = pathOrUrl.indexOf("?");
  const hashIndex = pathOrUrl.indexOf("#");
  let cut = pathOrUrl.length;
  if (queryIndex !== -1 && queryIndex < cut) cut = queryIndex;
  if (hashIndex !== -1 && hashIndex < cut) cut = hashIndex;
  return pathOrUrl.slice(0, cut);
}

export function buildCanonicalHtu(issuer: string, path: string): string {
  const normalizedIssuer = normalizeOriginString(issuer);
  const parsedIssuer = parseHttpBaseUrl(normalizedIssuer);
  if (!parsedIssuer) {
    throw new Error("OAuth issuer must be a valid http or https base URL.");
  }
  const cleanPath = stripQueryAndFragment(path);
  if (!isSingleLeadingSlashPath(cleanPath)) {
    throw new Error("DPoP request path must start with a single '/'.");
  }
  const parsed = new URL(`${normalizedIssuer}${cleanPath}`);
  if (parsed.origin !== parsedIssuer.origin) {
    throw new Error("DPoP htu origin must match issuer origin.");
  }
  parsed.search = "";
  parsed.hash = "";
  return parsed.toString();
}

export function resolveAsRequestTargets(
  endpoint: string,
  issuer: string,
  metadataEndpointUrl: string,
): OAuthResult<ResolvedAsTargets> {
  const operation = "resolveAsRequestTargets";
  const normalizedEndpoint = normalizeOriginString(endpoint);
  const normalizedIssuer = normalizeOriginString(issuer);
  const parsedEndpoint = parseHttpBaseUrl(normalizedEndpoint);
  if (!parsedEndpoint) {
    return oauthFail({
      kind: "ConfigurationError",
      operation,
      endpoint: normalizedEndpoint,
      message: "PDS endpoint must be a valid http or https base URL without credentials, query, or fragment.",
      violatedCondition: "endpoint must be a valid base http/https URL",
    });
  }
  const parsedIssuer = parseHttpBaseUrl(normalizedIssuer);
  if (!parsedIssuer) {
    return oauthFail({
      kind: "ConfigurationError",
      operation,
      endpoint: normalizedIssuer,
      message: "OAuth issuer must be a valid http or https base URL without credentials, query, or fragment.",
      violatedCondition: "issuer must be a valid base http/https URL",
    });
  }
  const parsedTarget = parseHttpBaseUrl(metadataEndpointUrl);
  if (!parsedTarget) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: "OAuth metadata endpoint must be a valid http or https URL without credentials, query, or fragment.",
      violatedCondition: "metadata endpoint must be a valid base http/https URL",
    });
  }
  if (parsedTarget.origin !== parsedIssuer.origin) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: `OAuth endpoint origin (${parsedTarget.origin}) does not match issuer origin (${parsedIssuer.origin}).`,
      violatedCondition: "metadata endpoint origin must equal issuer origin",
    });
  }

  const issuerBasePath = parsedIssuer.pathname.replace(/\/+$/, "");
  let relativePath: string;
  if (issuerBasePath.length > 0) {
    if (parsedTarget.pathname === issuerBasePath) {
      relativePath = "/";
    } else if (parsedTarget.pathname.startsWith(`${issuerBasePath}/`)) {
      relativePath = parsedTarget.pathname.slice(issuerBasePath.length);
    } else {
      return oauthFail({
        kind: "SchemaDecodeError",
        operation,
        endpoint: metadataEndpointUrl,
        message: `OAuth endpoint path (${parsedTarget.pathname}) escapes issuer base path (${issuerBasePath}).`,
        violatedCondition: "metadata endpoint path must stay within issuer base path segment boundary",
      });
    }
  } else {
    relativePath = parsedTarget.pathname;
  }

  if (!isSingleLeadingSlashPath(relativePath)) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: "Resolved OAuth endpoint relative path must start with a single '/' without backslashes.",
      violatedCondition: "relativePath must start with single '/' and omit backslashes or control characters",
    });
  }

  const fetchUrl = `${normalizedEndpoint}${relativePath}`;
  let verifiedFetchUrl: URL;
  try {
    verifiedFetchUrl = new URL(fetchUrl);
  } catch (cause) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: "Resolved OAuth proxy fetch URL is invalid.",
      cause,
    });
  }
  if (verifiedFetchUrl.origin !== parsedEndpoint.origin) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: "Resolved OAuth fetch URL origin does not match configured PDS endpoint origin.",
      violatedCondition: "fetchUrl origin must equal endpoint origin",
    });
  }

  const htuUrl = new URL(`${normalizedIssuer}${relativePath}`);
  if (htuUrl.origin !== parsedIssuer.origin) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataEndpointUrl,
      message: "Resolved DPoP htu origin does not match issuer origin.",
      violatedCondition: "htu origin must equal issuer origin",
    });
  }
  htuUrl.search = "";
  htuUrl.hash = "";

  return { ok: true, value: { fetchUrl: verifiedFetchUrl.toString(), htu: htuUrl.toString() } };
}

function decodeRequiredMetadataUrl(
  record: JsonRecord,
  key: string,
  path: string,
  allowQuery: boolean,
): DecodeResult<{ readonly raw: string; readonly parsed: URL }> {
  const value = record[key];
  if (typeof value !== "string" || value.trim().length === 0 || CONTROL_CHAR_PATTERN.test(value)) {
    return decodeFail(`${path}.${key} must be a non-empty URL string`);
  }
  let parsed: URL;
  try {
    parsed = new URL(value.trim());
  } catch {
    return decodeFail(`${path}.${key} must be a valid http or https URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return decodeFail(`${path}.${key} must be a valid http or https URL`);
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    return decodeFail(`${path}.${key} must not contain credentials`);
  }
  const trimmed = value.trim();
  if (parsed.hash.length > 0 || trimmed.includes("#")) {
    return decodeFail(`${path}.${key} must not contain a fragment`);
  }
  if (!allowQuery && (parsed.search.length > 0 || trimmed.includes("?"))) {
    return decodeFail(`${path}.${key} must not contain a query string`);
  }
  return decodeOk({ raw: trimmed, parsed });
}

function checkSameOriginAndBasePath(
  label: string,
  target: URL,
  issuer: URL,
  enforceBasePath: boolean,
): DecodeResult<void> {
  if (target.origin !== issuer.origin) {
    return decodeFail(`${label} origin must match metadata.issuer origin`);
  }
  if (enforceBasePath) {
    const basePath = issuer.pathname.replace(/\/+$/, "");
    if (
      basePath.length > 0 &&
      target.pathname !== basePath &&
      !target.pathname.startsWith(`${basePath}/`)
    ) {
      return decodeFail(`${label} path must be inside metadata.issuer base path`);
    }
  }
  return decodeOk(undefined);
}

export function decodeAuthorizationServerMetadata(raw: unknown): DecodeResult<AuthorizationServerMetadata> {
  if (!isJsonRecord(raw)) {
    return decodeFail("metadata must be a JSON object");
  }
  const issuer = decodeRequiredMetadataUrl(raw, "issuer", "metadata", false);
  if (!issuer.ok) return issuer;
  const authEp = decodeRequiredMetadataUrl(raw, "authorization_endpoint", "metadata", true);
  if (!authEp.ok) return authEp;
  const authCheck = checkSameOriginAndBasePath("metadata.authorization_endpoint", authEp.value.parsed, issuer.value.parsed, false);
  if (!authCheck.ok) return authCheck;

  const tokenEp = decodeRequiredMetadataUrl(raw, "token_endpoint", "metadata", false);
  if (!tokenEp.ok) return tokenEp;
  const tokenCheck = checkSameOriginAndBasePath("metadata.token_endpoint", tokenEp.value.parsed, issuer.value.parsed, true);
  if (!tokenCheck.ok) return tokenCheck;

  const parEp = decodeRequiredMetadataUrl(raw, "pushed_authorization_request_endpoint", "metadata", false);
  if (!parEp.ok) return parEp;
  const parCheck = checkSameOriginAndBasePath("metadata.pushed_authorization_request_endpoint", parEp.value.parsed, issuer.value.parsed, true);
  if (!parCheck.ok) return parCheck;

  let revocationEndpoint: string | undefined;
  if (raw.revocation_endpoint !== undefined) {
    const revEp = decodeRequiredMetadataUrl(raw, "revocation_endpoint", "metadata", false);
    if (!revEp.ok) return revEp;
    const revCheck = checkSameOriginAndBasePath("metadata.revocation_endpoint", revEp.value.parsed, issuer.value.parsed, true);
    if (!revCheck.ok) return revCheck;
    revocationEndpoint = revEp.value.raw;
  }

  let scopesSupported: readonly string[] | undefined;
  if (raw.scopes_supported !== undefined) {
    if (!Array.isArray(raw.scopes_supported)) {
      return decodeFail("metadata.scopes_supported must be an array of strings when present");
    }
    const scopes: string[] = [];
    for (let index = 0; index < raw.scopes_supported.length; index += 1) {
      const item = raw.scopes_supported[index];
      if (typeof item !== "string" || item.trim().length === 0) {
        return decodeFail(`metadata.scopes_supported[${index}] must be a non-empty string`);
      }
      scopes.push(item);
    }
    scopesSupported = scopes;
  }

  return decodeOk({
    issuer: normalizeOriginString(issuer.value.raw),
    authorizationEndpoint: authEp.value.raw,
    tokenEndpoint: tokenEp.value.raw,
    pushedAuthorizationRequestEndpoint: parEp.value.raw,
    ...(revocationEndpoint !== undefined ? { revocationEndpoint } : {}),
    ...(scopesSupported !== undefined ? { scopesSupported } : {}),
  });
}

function decodeParResponse(raw: unknown): DecodeResult<DecodedParResponse> {
  if (!isJsonRecord(raw)) return decodeFail("parResponse must be a JSON object");
  if (typeof raw.request_uri !== "string" || raw.request_uri.trim().length === 0) {
    return decodeFail("parResponse.request_uri must be a non-empty string");
  }
  if (typeof raw.expires_in !== "number" || !Number.isInteger(raw.expires_in) || raw.expires_in < 0) {
    return decodeFail("parResponse.expires_in must be a non-negative integer");
  }
  return decodeOk({ requestUri: raw.request_uri, expiresIn: raw.expires_in });
}

function decodeTokenResponse(raw: unknown): DecodeResult<DecodedTokenResponse> {
  if (!isJsonRecord(raw)) return decodeFail("tokenResponse must be a JSON object");
  if (typeof raw.access_token !== "string" || raw.access_token.length === 0) {
    return decodeFail("tokenResponse.access_token must be a non-empty string");
  }
  if (typeof raw.token_type !== "string" || raw.token_type.toLowerCase() !== "dpop") {
    return decodeFail("tokenResponse.token_type must be DPoP");
  }
  if (typeof raw.expires_in !== "number" || !Number.isInteger(raw.expires_in) || raw.expires_in < 0) {
    return decodeFail("tokenResponse.expires_in must be a non-negative integer");
  }
  let refreshToken: string | undefined;
  if (raw.refresh_token !== undefined) {
    if (typeof raw.refresh_token !== "string" || raw.refresh_token.length === 0) {
      return decodeFail("tokenResponse.refresh_token must be a non-empty string when present");
    }
    refreshToken = raw.refresh_token;
  }
  if (typeof raw.scope !== "string" || raw.scope.trim().length === 0) {
    return decodeFail("tokenResponse.scope must be a non-empty string");
  }
  if (typeof raw.sub !== "string" || raw.sub.trim().length === 0) {
    return decodeFail("tokenResponse.sub must be a non-empty string");
  }
  let iss: string | undefined;
  if (raw.iss !== undefined) {
    const decodedIss = decodeRequiredMetadataUrl(raw, "iss", "tokenResponse", false);
    if (!decodedIss.ok) return decodedIss;
    iss = normalizeOriginString(decodedIss.value.raw);
  }
  return decodeOk({
    accessToken: raw.access_token,
    tokenType: "DPoP",
    expiresIn: raw.expires_in,
    ...(refreshToken !== undefined ? { refreshToken } : {}),
    scope: raw.scope,
    sub: raw.sub,
    ...(iss !== undefined ? { iss } : {}),
  });
}

function decodePendingTransaction(raw: unknown): PendingOAuthTransaction | null {
  if (!isJsonRecord(raw)) return null;
  if (
    typeof raw.state !== "string" || raw.state.length === 0 ||
    typeof raw.codeVerifier !== "string" || raw.codeVerifier.length === 0 ||
    typeof raw.clientId !== "string" || raw.clientId.length === 0 ||
    typeof raw.redirectUri !== "string" || raw.redirectUri.length === 0 ||
    typeof raw.endpoint !== "string" || raw.endpoint.length === 0 ||
    typeof raw.issuer !== "string" || raw.issuer.length === 0 ||
    typeof raw.tokenEndpoint !== "string" || raw.tokenEndpoint.length === 0 ||
    typeof raw.scope !== "string" || raw.scope.length === 0 ||
    typeof raw.createdAt !== "number" || !Number.isFinite(raw.createdAt) ||
    !isCryptoKeyPairLike(raw.dpopKeyPair)
  ) {
    return null;
  }
  if (raw.revocationEndpoint !== undefined && typeof raw.revocationEndpoint !== "string") {
    return null;
  }
  if (raw.asNonce !== undefined && typeof raw.asNonce !== "string") {
    return null;
  }
  if (!parseHttpBaseUrl(raw.endpoint) || !parseHttpBaseUrl(raw.issuer) || !parseHttpBaseUrl(raw.tokenEndpoint)) {
    return null;
  }
  if (!inspectLoopbackRedirectUri(raw.redirectUri).ok) {
    return null;
  }
  if (!resolveAsRequestTargets(raw.endpoint, raw.issuer, raw.tokenEndpoint).ok) {
    return null;
  }
  if (raw.revocationEndpoint !== undefined) {
    if (!parseHttpBaseUrl(raw.revocationEndpoint)) return null;
    if (!resolveAsRequestTargets(raw.endpoint, raw.issuer, raw.revocationEndpoint).ok) return null;
  }
  return {
    state: raw.state,
    codeVerifier: raw.codeVerifier,
    clientId: raw.clientId,
    redirectUri: raw.redirectUri,
    endpoint: normalizeOriginString(raw.endpoint),
    issuer: normalizeOriginString(raw.issuer),
    tokenEndpoint: raw.tokenEndpoint.trim(),
    ...(raw.revocationEndpoint !== undefined ? { revocationEndpoint: raw.revocationEndpoint.trim() } : {}),
    scope: raw.scope,
    dpopKeyPair: raw.dpopKeyPair,
    ...(raw.asNonce !== undefined ? { asNonce: raw.asNonce } : {}),
    createdAt: raw.createdAt,
  };
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 1) {
    binary += String.fromCharCode(bytes[index]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function utf8ToBase64Url(text: string): string {
  return bytesToBase64Url(new TextEncoder().encode(text));
}

function randomBase64Url(cryptoImpl: Crypto, byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  cryptoImpl.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

async function sha256Base64Url(cryptoImpl: Crypto, text: string): Promise<string> {
  const digest = await cryptoImpl.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return bytesToBase64Url(new Uint8Array(digest));
}

function resolveCrypto(cryptoImpl?: Crypto, operation = "resolveCrypto", endpoint = ""): OAuthResult<Crypto> {
  const candidate = cryptoImpl ?? globalThis.crypto;
  if (!candidate || !candidate.subtle || typeof candidate.getRandomValues !== "function") {
    return oauthFail({
      kind: "CryptoError",
      operation,
      endpoint,
      message: "WebCrypto subtle API is unavailable in this environment.",
      violatedCondition: "crypto.subtle and crypto.getRandomValues are required",
    });
  }
  return { ok: true, value: candidate };
}

async function generateDpopKeyPair(
  cryptoImpl: Crypto,
  operation: string,
  endpoint: string,
): Promise<OAuthResult<CryptoKeyPair>> {
  try {
    const generated = await cryptoImpl.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"],
    );
    if (!isCryptoKeyPairLike(generated)) {
      return oauthFail({
        kind: "CryptoError",
        operation,
        endpoint,
        message: "WebCrypto generateKey did not return an ECDSA CryptoKeyPair.",
        violatedCondition: "generated key must be a CryptoKeyPair",
      });
    }
    return { ok: true, value: generated };
  } catch (cause) {
    return oauthFail({
      kind: "CryptoError",
      operation,
      endpoint,
      message: cause instanceof Error ? cause.message : "Failed to generate ES256 DPoP key pair.",
      cause,
    });
  }
}

export async function exportDpopPublicJwk(
  publicKey: CryptoKey,
  cryptoImpl: Crypto,
  operation = "exportDpopPublicJwk",
  endpoint = "",
): Promise<OAuthResult<DpopPublicJwk>> {
  try {
    const exported = await cryptoImpl.subtle.exportKey("jwk", publicKey);
    if (!isJsonRecord(exported)) {
      return oauthFail({
        kind: "CryptoError",
        operation,
        endpoint,
        message: "Exported DPoP public key is not a JWK object.",
      });
    }
    if ("d" in exported && exported.d !== undefined) {
      return oauthFail({
        kind: "CryptoError",
        operation,
        endpoint,
        message: "Exported DPoP public JWK unexpectedly contains private key material.",
        violatedCondition: "public jwk must not contain d",
      });
    }
    if (
      exported.kty !== "EC" ||
      exported.crv !== "P-256" ||
      typeof exported.x !== "string" || exported.x.length === 0 ||
      typeof exported.y !== "string" || exported.y.length === 0
    ) {
      return oauthFail({
        kind: "CryptoError",
        operation,
        endpoint,
        message: "Exported DPoP public key is not a valid EC P-256 JWK.",
        violatedCondition: "jwk must declare kty=EC, crv=P-256, x, y",
      });
    }
    return { ok: true, value: { crv: "P-256", kty: "EC", x: exported.x, y: exported.y } };
  } catch (cause) {
    return oauthFail({
      kind: "CryptoError",
      operation,
      endpoint,
      message: cause instanceof Error ? cause.message : "Failed to export DPoP public JWK.",
      cause,
    });
  }
}

export async function createDpopProof(input: {
  readonly keyPair: CryptoKeyPair;
  readonly publicJwk?: DpopPublicJwk;
  readonly method: string;
  readonly htu: string;
  readonly nonce?: string;
  readonly accessToken?: string;
  readonly cryptoImpl: Crypto;
  readonly now: () => number;
  readonly operation?: string;
}): Promise<OAuthResult<string>> {
  const operation = input.operation ?? "createDpopProof";
  const jwkResult: OAuthResult<DpopPublicJwk> = input.publicJwk
    ? { ok: true, value: input.publicJwk }
    : await exportDpopPublicJwk(input.keyPair.publicKey, input.cryptoImpl, operation, input.htu);
  if (!jwkResult.ok) return jwkResult;

  try {
    const header = {
      typ: "dpop+jwt",
      alg: "ES256",
      jwk: {
        crv: jwkResult.value.crv,
        kty: jwkResult.value.kty,
        x: jwkResult.value.x,
        y: jwkResult.value.y,
      },
    };
    const ath = input.accessToken !== undefined
      ? await sha256Base64Url(input.cryptoImpl, input.accessToken)
      : undefined;
    const payload = {
      jti: randomBase64Url(input.cryptoImpl, 24),
      htm: input.method.toUpperCase(),
      htu: input.htu,
      iat: Math.max(0, Math.floor(input.now() / 1000)),
      ...(input.nonce !== undefined && input.nonce.length > 0 ? { nonce: input.nonce } : {}),
      ...(ath !== undefined ? { ath } : {}),
    };
    const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(JSON.stringify(payload))}`;
    const signatureBuffer = await input.cryptoImpl.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      input.keyPair.privateKey,
      new TextEncoder().encode(signingInput),
    );
    const signatureBytes = new Uint8Array(signatureBuffer);
    if (signatureBytes.byteLength !== 64) {
      return oauthFail({
        kind: "CryptoError",
        operation,
        endpoint: input.htu,
        message: `ES256 signature must be 64 bytes (got ${signatureBytes.byteLength}).`,
        violatedCondition: "IEEE P1363 ES256 signature length must be 64 bytes",
      });
    }
    return { ok: true, value: `${signingInput}.${bytesToBase64Url(signatureBytes)}` };
  } catch (cause) {
    return oauthFail({
      kind: "CryptoError",
      operation,
      endpoint: input.htu,
      message: cause instanceof Error ? cause.message : "Failed to sign DPoP proof.",
      cause,
    });
  }
}

export function createMemoryOAuthStateStore(options?: {
  readonly pendingTtlMs?: number;
}): OAuthStateStore {
  const ttlMs = options?.pendingTtlMs ?? DEFAULT_PENDING_TTL_MS;
  const entries = new Map<string, PendingOAuthTransaction>();
  return {
    async savePending(transaction: PendingOAuthTransaction): Promise<void> {
      for (const [key, existing] of entries) {
        if (transaction.createdAt - existing.createdAt > ttlMs) {
          entries.delete(key);
        }
      }
      entries.set(transaction.state, transaction);
    },
    async loadPending(state: string): Promise<PendingOAuthTransaction | null> {
      const existing = entries.get(state);
      return existing ? decodePendingTransaction(existing) : null;
    },
    async consumePending(state: string): Promise<PendingOAuthTransaction | null> {
      const existing = entries.get(state);
      if (!existing) return null;
      entries.delete(state);
      return decodePendingTransaction(existing);
    },
    async deletePending(state: string): Promise<void> {
      entries.delete(state);
    },
    async clearAll(): Promise<void> {
      entries.clear();
    },
  };
}

function openOAuthDatabase(factory: IDBFactory, dbName: string): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const request = factory.open(dbName, IDB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(IDB_STORE_PENDING)) {
        db.createObjectStore(IDB_STORE_PENDING, { keyPath: "state" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Failed to open OAuth IndexedDB database."));
    request.onblocked = () => reject(new Error("OAuth IndexedDB database open request was blocked."));
  });
}

function awaitTransaction(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed."));
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted."));
  });
}

function awaitRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed."));
  });
}

export function createIndexedDbOAuthStateStore(options?: {
  readonly dbName?: string;
  readonly indexedDb?: IDBFactory;
  readonly pendingTtlMs?: number;
}): OAuthStateStore {
  const dbName = options?.dbName ?? DEFAULT_IDB_NAME;
  const ttlMs = options?.pendingTtlMs ?? DEFAULT_PENDING_TTL_MS;

  const getFactory = (): IDBFactory => {
    const candidate = options?.indexedDb ?? globalThis.indexedDB;
    if (!candidate || typeof candidate.open !== "function") {
      throw new Error(
        "IndexedDB is unavailable in this browser context. Non-extractable DPoP keys cannot be stored without IndexedDB.",
      );
    }
    return candidate;
  };

  async function withStore<T>(
    mode: IDBTransactionMode,
    run: (store: IDBObjectStore, txDone: Promise<void>) => Promise<T>,
  ): Promise<T> {
    const db = await openOAuthDatabase(getFactory(), dbName);
    try {
      const tx = db.transaction(IDB_STORE_PENDING, mode);
      const txDone = awaitTransaction(tx);
      void txDone.catch(() => undefined);
      const objectStore = tx.objectStore(IDB_STORE_PENDING);
      return await run(objectStore, txDone);
    } finally {
      db.close();
    }
  }

  return {
    async savePending(transaction: PendingOAuthTransaction): Promise<void> {
      await withStore("readwrite", async (store, txDone) => {
        const cursorReq = store.openCursor();
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (!cursor) {
            store.put(transaction);
            return;
          }
          const entry = decodePendingTransaction(cursor.value);
          if (!entry || transaction.createdAt - entry.createdAt > ttlMs) {
            cursor.delete();
          }
          cursor.continue();
        };
        await txDone;
      });
    },

    async loadPending(state: string): Promise<PendingOAuthTransaction | null> {
      return withStore("readonly", async (store, txDone) => {
        const raw: unknown = await awaitRequest(store.get(state));
        await txDone;
        if (raw === undefined || raw === null) return null;
        return decodePendingTransaction(raw);
      });
    },

    async consumePending(state: string): Promise<PendingOAuthTransaction | null> {
      return withStore("readwrite", async (store, txDone) => {
        const getReq = store.get(state);
        const raw: unknown = await new Promise((resolve, reject) => {
          getReq.onsuccess = () => {
            const found: unknown = getReq.result;
            if (found !== undefined && found !== null) {
              store.delete(state);
            }
            resolve(found);
          };
          getReq.onerror = () => reject(getReq.error ?? new Error("IndexedDB consume get failed."));
        });
        await txDone;
        if (raw === undefined || raw === null) return null;
        return decodePendingTransaction(raw);
      });
    },

    async deletePending(state: string): Promise<void> {
      await withStore("readwrite", async (store, txDone) => {
        store.delete(state);
        await txDone;
      });
    },

    async clearAll(): Promise<void> {
      await withStore("readwrite", async (store, txDone) => {
        store.clear();
        await txDone;
      });
    },
  };
}

function readDpopNonce(response: Response): string | undefined {
  const value = response.headers.get("dpop-nonce");
  if (value === null) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function wwwAuthenticateContainsError(header: string | null, expectedCode: string): boolean {
  if (!header) return false;
  const pattern = /(?:^|[,\s])error=(?:"([^"]+)"|([^,\s]+))/gi;
  let match = pattern.exec(header);
  while (match !== null) {
    const value = (match[1] ?? match[2] ?? "").trim();
    if (value === expectedCode) return true;
    match = pattern.exec(header);
  }
  return false;
}

function extractOAuthErrorFields(parsed: unknown): {
  readonly error?: string;
  readonly errorDescription?: string;
} {
  if (!isJsonRecord(parsed)) return {};
  const error = typeof parsed.error === "string" ? parsed.error : undefined;
  const errorDescription =
    typeof parsed.error_description === "string"
      ? parsed.error_description
      : typeof parsed.message === "string"
        ? parsed.message
        : undefined;
  return {
    ...(error !== undefined ? { error } : {}),
    ...(errorDescription !== undefined ? { errorDescription } : {}),
  };
}

function isUseDpopNonceChallenge(status: number, wwwAuthenticate: string | null, errorCode?: string): boolean {
  if (status !== 400 && status !== 401) return false;
  return errorCode === "use_dpop_nonce" || wwwAuthenticateContainsError(wwwAuthenticate, "use_dpop_nonce");
}

function isInvalidTokenChallenge(status: number, wwwAuthenticate: string | null, errorCode?: string): boolean {
  if (status !== 401) return false;
  return errorCode === "invalid_token" || wwwAuthenticateContainsError(wwwAuthenticate, "invalid_token");
}

async function drainResponseQuietly(response: Response): Promise<void> {
  try {
    if (response.body) {
      await response.body.cancel();
    }
  } catch {
    return;
  }
}

async function inspectErrorCodeWithoutConsuming(response: Response): Promise<string | undefined> {
  try {
    const text = await response.clone().text();
    if (text.length === 0) return undefined;
    const parsed: unknown = JSON.parse(text);
    return extractOAuthErrorFields(parsed).error;
  } catch {
    return undefined;
  }
}

async function postFormWithDpop(input: {
  readonly operation: string;
  readonly fetchUrl: string;
  readonly htu: string;
  readonly form: URLSearchParams;
  readonly keyPair: CryptoKeyPair;
  readonly publicJwk?: DpopPublicJwk;
  readonly getNonce: () => string | undefined;
  readonly setNonce: (nonce: string) => void;
  readonly canProceed?: () => boolean;
  readonly fetchImpl: typeof fetch;
  readonly cryptoImpl: Crypto;
  readonly now: () => number;
  readonly acceptStatuses: readonly number[];
}): Promise<OAuthResult<{ readonly status: number; readonly parsed: unknown }>> {
  const sendOnce = async (): Promise<OAuthResult<{ readonly response: Response; readonly rawText: string }>> => {
    const proofResult = await createDpopProof({
      keyPair: input.keyPair,
      publicJwk: input.publicJwk,
      method: "POST",
      htu: input.htu,
      nonce: input.getNonce(),
      cryptoImpl: input.cryptoImpl,
      now: input.now,
      operation: input.operation,
    });
    if (!proofResult.ok) return proofResult;
    if (input.canProceed && !input.canProceed()) {
      return oauthFail({
        kind: "RefreshError",
        operation: input.operation,
        endpoint: input.fetchUrl,
        status: 401,
        oauthError: "invalid_token",
        message: "OAuth session ended before request dispatch.",
      });
    }

    let response: Response;
    try {
      response = await input.fetchImpl(input.fetchUrl, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/x-www-form-urlencoded",
          dpop: proofResult.value,
        },
        body: input.form.toString(),
      });
    } catch (cause) {
      return oauthFail({
        kind: "NetworkError",
        operation: input.operation,
        endpoint: input.fetchUrl,
        message: cause instanceof Error ? cause.message : "Network request failed.",
        cause,
      });
    }

    const returnedNonce = readDpopNonce(response);
    if (returnedNonce !== undefined) {
      input.setNonce(returnedNonce);
    }

    let rawText: string;
    try {
      rawText = await response.text();
    } catch (cause) {
      return oauthFail({
        kind: "NetworkError",
        operation: input.operation,
        endpoint: input.fetchUrl,
        status: response.status,
        message: cause instanceof Error ? cause.message : "Failed reading OAuth response body.",
        cause,
      });
    }

    return { ok: true, value: { response, rawText } };
  };

  let attempt = await sendOnce();
  if (!attempt.ok) return attempt;

  const parseBody = (
    rawText: string,
  ): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly cause: unknown } => {
    try {
      return { ok: true, value: rawText.length > 0 ? JSON.parse(rawText) : {} };
    } catch (cause) {
      return { ok: false, cause };
    }
  };

  let parsedResult = parseBody(attempt.value.rawText);
  const firstError = parsedResult.ok ? extractOAuthErrorFields(parsedResult.value) : {};
  const firstReturnedNonce = readDpopNonce(attempt.value.response);
  if (
    !input.acceptStatuses.includes(attempt.value.response.status) &&
    firstReturnedNonce !== undefined &&
    isUseDpopNonceChallenge(
      attempt.value.response.status,
      attempt.value.response.headers.get("www-authenticate"),
      firstError.error,
    )
  ) {
    if (input.canProceed && !input.canProceed()) {
      return oauthFail({
        kind: "RefreshError",
        operation: input.operation,
        endpoint: input.fetchUrl,
        status: 401,
        oauthError: "invalid_token",
        message: "OAuth session ended before DPoP nonce retry.",
      });
    }
    attempt = await sendOnce();
    if (!attempt.ok) return attempt;
    parsedResult = parseBody(attempt.value.rawText);
  }

  const { response, rawText } = attempt.value;
  if (!parsedResult.ok) {
    if (!input.acceptStatuses.includes(response.status)) {
      return oauthFail({
        kind: "HttpError",
        operation: input.operation,
        endpoint: input.fetchUrl,
        status: response.status,
        message: rawText.trim().length > 0 ? rawText.trim() : `HTTP ${response.status}`,
        cause: parsedResult.cause,
      });
    }
    return oauthFail({
      kind: "JsonParseError",
      operation: input.operation,
      endpoint: input.fetchUrl,
      status: response.status,
      message: "OAuth response body is not valid JSON.",
      violatedCondition: "response body must be valid JSON",
      cause: parsedResult.cause,
    });
  }

  if (!input.acceptStatuses.includes(response.status)) {
    const fields = extractOAuthErrorFields(parsedResult.value);
    return oauthFail({
      kind: "HttpError",
      operation: input.operation,
      endpoint: input.fetchUrl,
      status: response.status,
      ...(fields.error !== undefined ? { oauthError: fields.error } : {}),
      message: fields.errorDescription ?? fields.error ?? `HTTP ${response.status}`,
    });
  }

  return { ok: true, value: { status: response.status, parsed: parsedResult.value } };
}

export async function discoverAuthorizationServerMetadata(
  endpoint: string,
  fetchImpl?: typeof fetch,
): Promise<OAuthResult<AuthorizationServerMetadata>> {
  const operation = "discoverAuthorizationServerMetadata";
  const normalized = normalizeOriginString(endpoint);
  if (!parseHttpBaseUrl(normalized)) {
    return oauthFail({
      kind: "ConfigurationError",
      operation,
      endpoint: normalized,
      message: "PDS endpoint must be a valid http or https base URL without credentials, query, or fragment.",
      violatedCondition: "endpoint must be a valid base http/https URL",
    });
  }

  const metadataUrl = `${normalized}/.well-known/oauth-authorization-server`;
  const fetchFn: typeof fetch = fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  let response: Response;
  try {
    response = await fetchFn(metadataUrl, {
      method: "GET",
      headers: { accept: "application/json" },
    });
  } catch (cause) {
    return oauthFail({
      kind: "NetworkError",
      operation,
      endpoint: metadataUrl,
      message: cause instanceof Error ? cause.message : "Failed to fetch OAuth authorization server metadata.",
      cause,
    });
  }

  let rawText: string;
  try {
    rawText = await response.text();
  } catch (cause) {
    return oauthFail({
      kind: "NetworkError",
      operation,
      endpoint: metadataUrl,
      status: response.status,
      message: cause instanceof Error ? cause.message : "Failed reading OAuth metadata response body.",
      cause,
    });
  }

  let parsed: unknown;
  try {
    parsed = rawText.length > 0 ? JSON.parse(rawText) : null;
  } catch (cause) {
    if (!response.ok) {
      return oauthFail({
        kind: "HttpError",
        operation,
        endpoint: metadataUrl,
        status: response.status,
        message: rawText.trim().length > 0 ? rawText.trim() : `HTTP ${response.status}`,
        cause,
      });
    }
    return oauthFail({
      kind: "JsonParseError",
      operation,
      endpoint: metadataUrl,
      status: response.status,
      message: "OAuth metadata response is not valid JSON.",
      violatedCondition: "metadata response must be valid JSON",
      cause,
    });
  }

  if (!response.ok) {
    const fields = extractOAuthErrorFields(parsed);
    return oauthFail({
      kind: "HttpError",
      operation,
      endpoint: metadataUrl,
      status: response.status,
      ...(fields.error !== undefined ? { oauthError: fields.error } : {}),
      message: fields.errorDescription ?? fields.error ?? `HTTP ${response.status}`,
    });
  }

  const decoded = decodeAuthorizationServerMetadata(parsed);
  if (!decoded.ok) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation,
      endpoint: metadataUrl,
      status: response.status,
      message: `OAuth metadata validation failed: ${decoded.condition}`,
      violatedCondition: decoded.condition,
    });
  }

  return { ok: true, value: decoded.value };
}

export function parseOAuthCallbackUrl(rawUrl: string): ParsedOAuthCallback {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { kind: "none" };
  }
  const codes = parsed.searchParams.getAll("code");
  const errors = parsed.searchParams.getAll("error");
  const errorDescriptions = parsed.searchParams.getAll("error_description");
  const states = parsed.searchParams.getAll("state");
  const issuers = parsed.searchParams.getAll("iss");

  if (codes.length === 0 && errors.length === 0) {
    return { kind: "none" };
  }
  const singleState = states.length === 1 ? states[0]! : null;
  if (codes.length > 0 && errors.length > 0) {
    return {
      kind: "invalid",
      message: "OAuth callback must not contain both code and error parameters.",
      state: singleState,
    };
  }
  if (
    codes.length > 1 ||
    errors.length > 1 ||
    errorDescriptions.length > 1 ||
    states.length > 1 ||
    issuers.length > 1
  ) {
    return {
      kind: "invalid",
      message: "OAuth callback contains duplicate protocol parameters.",
      state: singleState,
    };
  }
  if (codes.length === 1) {
    return {
      kind: "code",
      code: codes[0]!,
      state: singleState,
      iss: issuers.length === 1 ? issuers[0]! : null,
    };
  }
  return {
    kind: "error",
    error: errors[0]!,
    errorDescription: errorDescriptions.length === 1 ? errorDescriptions[0]! : null,
    state: singleState,
    iss: issuers.length === 1 ? issuers[0]! : null,
  };
}

export function stripOAuthCallbackParams(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return rawUrl;
  }
  for (const key of ["code", "state", "iss", "error", "error_description", "error_uri"]) {
    parsed.searchParams.delete(key);
  }
  return parsed.toString();
}

export async function beginAdminOAuth(
  options: BeginAdminOAuthOptions,
): Promise<OAuthResult<BeginAdminOAuthResult>> {
  const operation = "beginAdminOAuth";
  const endpoint = normalizeOriginString(options.endpoint);
  if (!parseHttpBaseUrl(endpoint)) {
    return oauthFail({
      kind: "ConfigurationError",
      operation,
      endpoint,
      message: "PDS endpoint must be a valid http or https base URL without credentials, query, or fragment.",
      violatedCondition: "endpoint must be a valid base http/https URL",
    });
  }

  const loopback = inspectLoopbackRedirectUri(options.redirectUri);
  if (!loopback.ok) {
    return oauthFail({
      kind: "LoopbackHostError",
      operation,
      endpoint: options.redirectUri,
      message: loopback.message,
      violatedCondition: loopback.reason,
      ...(loopback.suggestedUrl !== undefined ? { suggestedUrl: loopback.suggestedUrl } : {}),
    });
  }

  const cryptoResult = resolveCrypto(options.cryptoImpl, operation, endpoint);
  if (!cryptoResult.ok) return cryptoResult;
  const cryptoImpl = cryptoResult.value;
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const now = options.now ?? (() => Date.now());
  const scope = (options.scope ?? ADMIN_OAUTH_SCOPE).trim();
  const requestedScopeTokens = scope.split(/\s+/).filter(token => token.length > 0);
  if (requestedScopeTokens.length === 0) {
    return oauthFail({
      kind: "ConfigurationError",
      operation,
      endpoint,
      message: "OAuth scope must not be empty.",
      violatedCondition: "scope must be non-empty",
    });
  }
  const normalizedScope = requestedScopeTokens.join(" ");

  const metadataResult = await discoverAuthorizationServerMetadata(endpoint, fetchFn);
  if (!metadataResult.ok) return metadataResult;
  const metadata = metadataResult.value;

  if (metadata.scopesSupported !== undefined) {
    const supported = new Set(metadata.scopesSupported);
    const missing = requestedScopeTokens.filter(token => !supported.has(token));
    if (missing.length > 0) {
      const message = missing.includes("neco:pds.admin")
        ? `Admin OAuth is not enabled on this PDS (missing ${missing.join(", ")} scope)`
        : `This PDS does not advertise required OAuth scope(s): ${missing.join(", ")}`;
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint,
        oauthError: "invalid_scope",
        message,
        violatedCondition: "metadata.scopes_supported must include all requested scopes",
      });
    }
  }

  const parTargetsResult = resolveAsRequestTargets(
    endpoint,
    metadata.issuer,
    metadata.pushedAuthorizationRequestEndpoint,
  );
  if (!parTargetsResult.ok) return parTargetsResult;
  const tokenTargetsCheck = resolveAsRequestTargets(endpoint, metadata.issuer, metadata.tokenEndpoint);
  if (!tokenTargetsCheck.ok) return tokenTargetsCheck;
  if (metadata.revocationEndpoint !== undefined) {
    const revokeTargetsCheck = resolveAsRequestTargets(endpoint, metadata.issuer, metadata.revocationEndpoint);
    if (!revokeTargetsCheck.ok) return revokeTargetsCheck;
  }

  const keyPairResult = await generateDpopKeyPair(cryptoImpl, operation, endpoint);
  if (!keyPairResult.ok) return keyPairResult;
  const dpopKeyPair = keyPairResult.value;

  const publicJwkResult = await exportDpopPublicJwk(dpopKeyPair.publicKey, cryptoImpl, operation, endpoint);
  if (!publicJwkResult.ok) return publicJwkResult;

  const clientId = buildLoopbackClientId(loopback.redirectUri, normalizedScope);
  const state = randomBase64Url(cryptoImpl, 32);
  const codeVerifier = randomBase64Url(cryptoImpl, 48);
  let codeChallenge: string;
  try {
    codeChallenge = await sha256Base64Url(cryptoImpl, codeVerifier);
  } catch (cause) {
    return oauthFail({
      kind: "CryptoError",
      operation,
      endpoint,
      message: cause instanceof Error ? cause.message : "Failed to compute PKCE S256 challenge.",
      cause,
    });
  }

  const form = new URLSearchParams();
  form.set("response_type", "code");
  form.set("client_id", clientId);
  form.set("redirect_uri", loopback.redirectUri);
  form.set("scope", normalizedScope);
  form.set("state", state);
  form.set("code_challenge", codeChallenge);
  form.set("code_challenge_method", "S256");
  const trimmedHint = options.loginHint?.trim() ?? "";
  if (trimmedHint.length > 0) {
    form.set("login_hint", trimmedHint);
  }

  let asNonce: string | undefined;
  const parResult = await postFormWithDpop({
    operation: "pushedAuthorizationRequest",
    fetchUrl: parTargetsResult.value.fetchUrl,
    htu: parTargetsResult.value.htu,
    form,
    keyPair: dpopKeyPair,
    publicJwk: publicJwkResult.value,
    getNonce: () => asNonce,
    setNonce: next => {
      asNonce = next;
    },
    fetchImpl: fetchFn,
    cryptoImpl,
    now,
    acceptStatuses: [200, 201],
  });
  if (!parResult.ok) return parResult;

  const decodedPar = decodeParResponse(parResult.value.parsed);
  if (!decodedPar.ok) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation: "pushedAuthorizationRequest",
      endpoint: parTargetsResult.value.fetchUrl,
      status: parResult.value.status,
      message: `PAR response validation failed: ${decodedPar.condition}`,
      violatedCondition: decodedPar.condition,
    });
  }

  const pending: PendingOAuthTransaction = {
    state,
    codeVerifier,
    clientId,
    redirectUri: loopback.redirectUri,
    endpoint,
    issuer: metadata.issuer,
    tokenEndpoint: metadata.tokenEndpoint,
    ...(metadata.revocationEndpoint !== undefined ? { revocationEndpoint: metadata.revocationEndpoint } : {}),
    scope: normalizedScope,
    dpopKeyPair,
    ...(asNonce !== undefined ? { asNonce } : {}),
    createdAt: now(),
  };

  try {
    await options.store.savePending(pending);
  } catch (cause) {
    return oauthFail({
      kind: "StorageError",
      operation,
      endpoint,
      message: cause instanceof Error ? cause.message : "Failed to persist pending OAuth transaction.",
      cause,
    });
  }

  const authorizeUrl = new URL(metadata.authorizationEndpoint);
  authorizeUrl.searchParams.set("client_id", clientId);
  authorizeUrl.searchParams.set("request_uri", decodedPar.value.requestUri);

  return {
    ok: true,
    value: {
      authorizationUrl: authorizeUrl.toString(),
      requestUri: decodedPar.value.requestUri,
      expiresIn: decodedPar.value.expiresIn,
      state,
      clientId,
      redirectUri: loopback.redirectUri,
      metadata,
    },
  };
}

export function createDpopAdminSession(options: DpopAdminSessionOptions): DpopAdminSession {
  const endpoint = normalizeOriginString(options.endpoint);
  const issuer = normalizeOriginString(options.issuer);
  const parsedEndpoint = parseHttpBaseUrl(endpoint);
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const now = options.now ?? (() => Date.now());
  const tokenTargetsResult = resolveAsRequestTargets(endpoint, issuer, options.tokenEndpoint);
  const revocationTargetsResult = options.revocationEndpoint
    ? resolveAsRequestTargets(endpoint, issuer, options.revocationEndpoint)
    : null;

  let active = true;
  let revokeRequested = false;
  let accessToken = options.accessToken;
  let refreshToken = options.refreshToken;
  let scope = options.scope;
  let sub = options.sub;
  let expiresAt = now() + options.expiresIn * 1000;
  let asNonce = options.initialAsNonce;
  let rsNonce = options.initialRsNonce;
  let cachedPublicJwk: DpopPublicJwk | undefined;
  let inFlightRefresh: Promise<OAuthResult<DpopSessionInfo>> | null = null;
  let postRefreshRevoke: Promise<OAuthResult<void>> | null = null;

  const clearMemory = (): void => {
    active = false;
    accessToken = "";
    refreshToken = undefined;
    asNonce = undefined;
    rsNonce = undefined;
  };

  const inactiveError = (operation: string, target: string, message: string): OAuthResult<never> =>
    oauthFail({
      kind: "RefreshError",
      operation,
      endpoint: target,
      status: 401,
      oauthError: "invalid_token",
      message,
    });

  const info = (): DpopSessionInfo => ({
    endpoint,
    issuer,
    clientId: options.clientId,
    sub,
    scope,
    expiresAt,
    hasRefreshToken: refreshToken !== undefined && refreshToken.length > 0,
    active,
  });

  const ensurePublicJwk = async (
    cryptoImpl: Crypto,
    operation: string,
    target: string,
  ): Promise<OAuthResult<DpopPublicJwk>> => {
    if (cachedPublicJwk) return { ok: true, value: cachedPublicJwk };
    const exported = await exportDpopPublicJwk(options.dpopKeyPair.publicKey, cryptoImpl, operation, target);
    if (!exported.ok) return exported;
    cachedPublicJwk = exported.value;
    return exported;
  };

  const sendRevokeToken = async (
    tokenToRevoke: string,
    initialNonce: string | undefined,
  ): Promise<OAuthResult<void>> => {
    const operation = "revokeToken";
    if (!revocationTargetsResult || tokenToRevoke.length === 0) {
      return { ok: true, value: undefined };
    }
    if (!revocationTargetsResult.ok) return revocationTargetsResult;
    const revTargets = revocationTargetsResult.value;
    const cryptoResult = resolveCrypto(options.cryptoImpl, operation, revTargets.fetchUrl);
    if (!cryptoResult.ok) return cryptoResult;
    const cryptoImpl = cryptoResult.value;
    const jwkResult = await ensurePublicJwk(cryptoImpl, operation, revTargets.fetchUrl);
    if (!jwkResult.ok) return jwkResult;

    const form = new URLSearchParams();
    form.set("token", tokenToRevoke);
    form.set("client_id", options.clientId);
    let localNonce = initialNonce;
    const result = await postFormWithDpop({
      operation,
      fetchUrl: revTargets.fetchUrl,
      htu: revTargets.htu,
      form,
      keyPair: options.dpopKeyPair,
      publicJwk: jwkResult.value,
      getNonce: () => localNonce,
      setNonce: next => {
        localNonce = next;
      },
      fetchImpl: fetchFn,
      cryptoImpl,
      now,
      acceptStatuses: [200, 204],
    });
    if (!result.ok) return result;
    return { ok: true, value: undefined };
  };

  const executeRefresh = async (): Promise<OAuthResult<DpopSessionInfo>> => {
    const operation = "refreshToken";
    if (!tokenTargetsResult.ok) {
      clearMemory();
      return tokenTargetsResult;
    }
    const tokenTargets = tokenTargetsResult.value;
    const currentRefreshToken = refreshToken;
    const currentSub = sub;
    let localAsNonce = asNonce;

    if (!active || !currentRefreshToken || currentRefreshToken.length === 0) {
      clearMemory();
      return inactiveError(operation, tokenTargets.fetchUrl, "Session cannot be refreshed because no refresh token is available.");
    }

    const cryptoResult = resolveCrypto(options.cryptoImpl, operation, tokenTargets.fetchUrl);
    if (!cryptoResult.ok) {
      clearMemory();
      return cryptoResult;
    }
    const cryptoImpl = cryptoResult.value;
    const jwkResult = await ensurePublicJwk(cryptoImpl, operation, tokenTargets.fetchUrl);
    if (!jwkResult.ok) {
      clearMemory();
      return jwkResult;
    }
    if (!active) {
      return inactiveError(operation, tokenTargets.fetchUrl, "OAuth session was signed out before refresh.");
    }

    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("client_id", options.clientId);
    form.set("refresh_token", currentRefreshToken);

    const tokenResult = await postFormWithDpop({
      operation,
      fetchUrl: tokenTargets.fetchUrl,
      htu: tokenTargets.htu,
      form,
      keyPair: options.dpopKeyPair,
      publicJwk: jwkResult.value,
      getNonce: () => localAsNonce,
      setNonce: next => {
        localAsNonce = next;
        if (active) {
          asNonce = next;
        }
      },
      canProceed: () => active,
      fetchImpl: fetchFn,
      cryptoImpl,
      now,
      acceptStatuses: [200],
    });

    if (!tokenResult.ok) {
      if (tokenResult.error.kind === "NetworkError") {
        return tokenResult;
      }
      clearMemory();
      return oauthFail({
        kind: "RefreshError",
        operation,
        endpoint: tokenTargets.fetchUrl,
        ...(tokenResult.error.status !== undefined ? { status: tokenResult.error.status } : {}),
        ...(tokenResult.error.oauthError !== undefined ? { oauthError: tokenResult.error.oauthError } : {}),
        message: `Token refresh failed: ${tokenResult.error.message}`,
        cause: tokenResult.error,
      });
    }

    const decoded = decodeTokenResponse(tokenResult.value.parsed);
    if (!active) {
      if (revokeRequested && decoded.ok) {
        const rotatedToken = decoded.value.refreshToken ?? decoded.value.accessToken;
        const followUp = sendRevokeToken(rotatedToken, localAsNonce);
        postRefreshRevoke = followUp;
        await followUp;
      }
      return inactiveError(operation, tokenTargets.fetchUrl, "OAuth session was signed out while refreshing.");
    }

    if (!decoded.ok) {
      clearMemory();
      return oauthFail({
        kind: "RefreshError",
        operation,
        endpoint: tokenTargets.fetchUrl,
        status: tokenResult.value.status,
        oauthError: "invalid_token",
        message: `Token refresh response validation failed: ${decoded.condition}`,
        violatedCondition: decoded.condition,
      });
    }

    if (decoded.value.iss !== undefined && decoded.value.iss !== issuer) {
      clearMemory();
      return oauthFail({
        kind: "RefreshError",
        operation,
        endpoint: tokenTargets.fetchUrl,
        status: 401,
        oauthError: "invalid_token",
        message: `Token refresh issuer mismatch: expected ${issuer}, got ${decoded.value.iss}.`,
        violatedCondition: "token.iss must match session issuer",
      });
    }

    if (decoded.value.sub !== currentSub) {
      clearMemory();
      return oauthFail({
        kind: "RefreshError",
        operation,
        endpoint: tokenTargets.fetchUrl,
        status: 401,
        oauthError: "invalid_token",
        message: `Token refresh subject mismatch: expected ${currentSub}, got ${decoded.value.sub}.`,
        violatedCondition: "token.sub must match session subject",
      });
    }

    accessToken = decoded.value.accessToken;
    refreshToken = decoded.value.refreshToken ?? currentRefreshToken;
    scope = decoded.value.scope;
    sub = decoded.value.sub;
    expiresAt = now() + decoded.value.expiresIn * 1000;
    return { ok: true, value: info() };
  };

  const refresh = async (): Promise<OAuthResult<DpopSessionInfo>> => {
    if (inFlightRefresh) return inFlightRefresh;
    const promise = executeRefresh().finally(() => {
      if (inFlightRefresh === promise) {
        inFlightRefresh = null;
      }
    });
    inFlightRefresh = promise;
    return promise;
  };

  const refreshIfTokenUnchanged = async (failedToken: string): Promise<OAuthResult<DpopSessionInfo>> => {
    if (inFlightRefresh) return inFlightRefresh;
    if (active && accessToken.length > 0 && accessToken !== failedToken) {
      return { ok: true, value: info() };
    }
    return refresh();
  };

  const authorizedFetch = async (input: DpopAuthorizedFetchInput): Promise<OAuthResult<Response>> => {
    const operation = "authorizedFetch";
    if (!parsedEndpoint) {
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint,
        message: "Session endpoint must be a valid http or https base URL.",
        violatedCondition: "endpoint must be a valid base http/https URL",
      });
    }
    if (!isSingleLeadingSlashPath(input.path)) {
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint: input.path,
        message: "Request path must start with a single '/' and contain no backslashes or control characters.",
        violatedCondition: "path must start with single '/' without backslashes or control characters",
      });
    }
    const rawFetchUrl = `${endpoint}${input.path}`;
    let parsedFetchUrl: URL;
    try {
      parsedFetchUrl = new URL(rawFetchUrl);
    } catch (cause) {
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint: rawFetchUrl,
        message: "Request URL is invalid.",
        cause,
      });
    }
    if (parsedFetchUrl.origin !== parsedEndpoint.origin) {
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint: rawFetchUrl,
        message: "Request path escapes configured endpoint origin.",
        violatedCondition: "request URL origin must equal session endpoint origin",
      });
    }
    const fetchUrl = parsedFetchUrl.toString();

    const initialToken = accessToken;
    if (!active || initialToken.length === 0) {
      return inactiveError(operation, fetchUrl, "OAuth session is no longer active.");
    }

    const cryptoResult = resolveCrypto(options.cryptoImpl, operation, fetchUrl);
    if (!cryptoResult.ok) return cryptoResult;
    const cryptoImpl = cryptoResult.value;
    const jwkResult = await ensurePublicJwk(cryptoImpl, operation, fetchUrl);
    if (!jwkResult.ok) return jwkResult;
    if (!active) {
      return inactiveError(operation, fetchUrl, "OAuth session ended before request dispatch.");
    }

    let htu: string;
    try {
      htu = buildCanonicalHtu(issuer, input.path);
    } catch (cause) {
      return oauthFail({
        kind: "ConfigurationError",
        operation,
        endpoint: fetchUrl,
        message: cause instanceof Error ? cause.message : "Invalid DPoP htu.",
        cause,
      });
    }

    const sendWithNonceRetry = async (tokenForRequest: string): Promise<OAuthResult<Response>> => {
      const sendOnce = async (): Promise<OAuthResult<Response>> => {
        if (!active || tokenForRequest.length === 0) {
          return inactiveError(operation, fetchUrl, "OAuth session is no longer active.");
        }
        const proofResult = await createDpopProof({
          keyPair: options.dpopKeyPair,
          publicJwk: jwkResult.value,
          method: input.method,
          htu,
          nonce: rsNonce,
          accessToken: tokenForRequest,
          cryptoImpl,
          now,
          operation,
        });
        if (!proofResult.ok) return proofResult;
        if (!active) {
          return inactiveError(operation, fetchUrl, "OAuth session ended before request dispatch.");
        }

        const headers = new Headers(input.headers);
        headers.set("authorization", `DPoP ${tokenForRequest}`);
        headers.set("dpop", proofResult.value);

        let response: Response;
        try {
          response = await fetchFn(fetchUrl, {
            method: input.method,
            headers,
            body: input.body,
          });
        } catch (cause) {
          return oauthFail({
            kind: "NetworkError",
            operation,
            endpoint: fetchUrl,
            message: cause instanceof Error ? cause.message : "Network request failed.",
            cause,
          });
        }

        const nextNonce = readDpopNonce(response);
        if (active && nextNonce !== undefined) {
          rsNonce = nextNonce;
        }
        return { ok: true, value: response };
      };

      const first = await sendOnce();
      if (!first.ok) return first;
      const firstResponse = first.value;
      const firstNonce = readDpopNonce(firstResponse);
      if ((firstResponse.status === 400 || firstResponse.status === 401) && firstNonce !== undefined) {
        const wwwAuth = firstResponse.headers.get("www-authenticate");
        const errorCode = wwwAuthenticateContainsError(wwwAuth, "use_dpop_nonce")
          ? "use_dpop_nonce"
          : await inspectErrorCodeWithoutConsuming(firstResponse);
        if (isUseDpopNonceChallenge(firstResponse.status, wwwAuth, errorCode)) {
          await drainResponseQuietly(firstResponse);
          if (!active) {
            return inactiveError(operation, fetchUrl, "OAuth session ended before DPoP nonce retry.");
          }
          return sendOnce();
        }
      }
      return first;
    };

    const firstAttempt = await sendWithNonceRetry(initialToken);
    if (!firstAttempt.ok) return firstAttempt;

    const firstResponse = firstAttempt.value;
    if (
      active &&
      firstResponse.status === 401 &&
      (refreshToken !== undefined || inFlightRefresh !== null || accessToken !== initialToken)
    ) {
      const wwwAuth = firstResponse.headers.get("www-authenticate");
      const errorCode = wwwAuthenticateContainsError(wwwAuth, "invalid_token")
        ? "invalid_token"
        : await inspectErrorCodeWithoutConsuming(firstResponse);
      if (isInvalidTokenChallenge(firstResponse.status, wwwAuth, errorCode)) {
        await drainResponseQuietly(firstResponse);
        if (!active) {
          return inactiveError(operation, fetchUrl, "OAuth session ended before token refresh.");
        }
        const refreshed = await refreshIfTokenUnchanged(initialToken);
        if (!refreshed.ok) return refreshed;
        const rotatedToken = accessToken;
        if (!active || rotatedToken.length === 0) {
          return inactiveError(operation, fetchUrl, "OAuth session ended during token refresh.");
        }
        return sendWithNonceRetry(rotatedToken);
      }
    }

    return firstAttempt;
  };

  const clear = async (): Promise<void> => {
    clearMemory();
  };

  const revoke = async (): Promise<OAuthResult<void>> => {
    revokeRequested = true;
    const tokenToRevoke = refreshToken ?? (accessToken.length > 0 ? accessToken : undefined);
    const nonceSnapshot = asNonce;
    const pendingRefresh = inFlightRefresh;
    clearMemory();

    let firstResult: OAuthResult<void> = { ok: true, value: undefined };
    if (tokenToRevoke && tokenToRevoke.length > 0) {
      firstResult = await sendRevokeToken(tokenToRevoke, nonceSnapshot);
    }
    if (pendingRefresh) {
      await pendingRefresh;
      if (postRefreshRevoke) {
        const secondResult = await postRefreshRevoke;
        if (!secondResult.ok) return secondResult;
      }
    }
    return firstResult;
  };

  return { info, authorizedFetch, refresh, revoke, clear, clearMemory };
}

export async function completeAdminOAuthCallback(
  options: CompleteAdminOAuthCallbackOptions,
): Promise<OAuthResult<CompleteAdminOAuthCallbackResult>> {
  const operation = "completeAdminOAuthCallback";
  const callback = parseOAuthCallbackUrl(options.callbackUrl);
  if (callback.kind === "none") {
    return oauthFail({
      kind: "CallbackError",
      operation,
      endpoint: options.callbackUrl,
      message: "URL does not contain OAuth callback parameters.",
      violatedCondition: "callback URL must contain code or error parameter",
    });
  }

  if (callback.kind === "invalid") {
    let cleanupCause: unknown;
    if (callback.state !== null && callback.state.length > 0) {
      try {
        await options.store.deletePending(callback.state);
      } catch (cause) {
        cleanupCause = cause;
      }
    }
    return oauthFail({
      kind: "CallbackError",
      operation,
      endpoint: options.callbackUrl,
      message: callback.message,
      violatedCondition: "callback URL parameters must be unique and mutually exclusive",
      ...(cleanupCause !== undefined ? { cause: cleanupCause } : {}),
    });
  }

  if (callback.kind === "error") {
    let cleanupCause: unknown;
    if (callback.state !== null && callback.state.length > 0) {
      try {
        await options.store.deletePending(callback.state);
      } catch (cause) {
        cleanupCause = cause;
      }
    }
    const detail = callback.errorDescription && callback.errorDescription.trim().length > 0
      ? `${callback.error}: ${callback.errorDescription.trim()}`
      : `Authorization failed (${callback.error}).`;
    return oauthFail({
      kind: "CallbackError",
      operation,
      endpoint: options.callbackUrl,
      oauthError: callback.error,
      message: detail,
      ...(cleanupCause !== undefined ? { cause: cleanupCause } : {}),
    });
  }

  if (callback.code.trim().length === 0) {
    return oauthFail({
      kind: "CallbackError",
      operation,
      endpoint: options.callbackUrl,
      message: "OAuth callback authorization code is empty.",
      violatedCondition: "code must be non-empty",
    });
  }

  if (callback.state === null || callback.state.length === 0) {
    return oauthFail({
      kind: "StateMismatchError",
      operation,
      endpoint: options.callbackUrl,
      message: "OAuth callback is missing required state parameter.",
      violatedCondition: "state parameter is required",
    });
  }

  let pending: PendingOAuthTransaction | null;
  try {
    pending = await options.store.consumePending(callback.state);
  } catch (cause) {
    return oauthFail({
      kind: "StorageError",
      operation,
      endpoint: options.callbackUrl,
      message: cause instanceof Error ? cause.message : "Failed to consume pending OAuth transaction.",
      cause,
    });
  }

  if (!pending || pending.state !== callback.state) {
    return oauthFail({
      kind: "StateMismatchError",
      operation,
      endpoint: options.callbackUrl,
      message: "OAuth callback state does not match any pending sign-in request.",
      violatedCondition: "callback state must match a stored pending transaction",
    });
  }

  const now = options.now ?? (() => Date.now());
  const ttlMs = options.pendingTtlMs ?? DEFAULT_PENDING_TTL_MS;
  if (now() - pending.createdAt > ttlMs) {
    return oauthFail({
      kind: "StateMismatchError",
      operation,
      endpoint: pending.endpoint,
      message: "Pending OAuth sign-in request expired. Please start sign-in again.",
      violatedCondition: "pending transaction age must not exceed TTL",
    });
  }

  if (callback.iss === null || callback.iss.trim().length === 0) {
    return oauthFail({
      kind: "IssuerMismatchError",
      operation,
      endpoint: pending.endpoint,
      message: "OAuth callback is missing required iss parameter.",
      violatedCondition: "iss parameter must be present and match authorization server issuer",
    });
  }

  const normalizedCallbackIss = normalizeOriginString(callback.iss);
  const normalizedPendingIss = normalizeOriginString(pending.issuer);
  if (normalizedCallbackIss !== normalizedPendingIss) {
    return oauthFail({
      kind: "IssuerMismatchError",
      operation,
      endpoint: pending.endpoint,
      message: `OAuth callback issuer mismatch: expected ${normalizedPendingIss}, got ${normalizedCallbackIss}.`,
      violatedCondition: "callback iss must match discovered issuer",
    });
  }

  const tokenTargetsResult = resolveAsRequestTargets(
    pending.endpoint,
    normalizedPendingIss,
    pending.tokenEndpoint,
  );
  if (!tokenTargetsResult.ok) return tokenTargetsResult;
  if (pending.revocationEndpoint !== undefined) {
    const revTargetsCheck = resolveAsRequestTargets(
      pending.endpoint,
      normalizedPendingIss,
      pending.revocationEndpoint,
    );
    if (!revTargetsCheck.ok) return revTargetsCheck;
  }

  const cryptoResult = resolveCrypto(options.cryptoImpl, operation, pending.endpoint);
  if (!cryptoResult.ok) return cryptoResult;
  const cryptoImpl = cryptoResult.value;
  const fetchFn: typeof fetch = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  const publicJwkResult = await exportDpopPublicJwk(
    pending.dpopKeyPair.publicKey,
    cryptoImpl,
    operation,
    pending.endpoint,
  );
  if (!publicJwkResult.ok) return publicJwkResult;

  const form = new URLSearchParams();
  form.set("grant_type", "authorization_code");
  form.set("client_id", pending.clientId);
  form.set("redirect_uri", pending.redirectUri);
  form.set("code", callback.code);
  form.set("code_verifier", pending.codeVerifier);

  let asNonce = pending.asNonce;
  const tokenResult = await postFormWithDpop({
    operation: "exchangeAuthorizationCode",
    fetchUrl: tokenTargetsResult.value.fetchUrl,
    htu: tokenTargetsResult.value.htu,
    form,
    keyPair: pending.dpopKeyPair,
    publicJwk: publicJwkResult.value,
    getNonce: () => asNonce,
    setNonce: next => {
      asNonce = next;
    },
    fetchImpl: fetchFn,
    cryptoImpl,
    now,
    acceptStatuses: [200],
  });
  if (!tokenResult.ok) return tokenResult;

  const decodedToken = decodeTokenResponse(tokenResult.value.parsed);
  if (!decodedToken.ok) {
    return oauthFail({
      kind: "SchemaDecodeError",
      operation: "exchangeAuthorizationCode",
      endpoint: tokenTargetsResult.value.fetchUrl,
      status: tokenResult.value.status,
      message: `Token response validation failed: ${decodedToken.condition}`,
      violatedCondition: decodedToken.condition,
    });
  }

  if (decodedToken.value.iss !== undefined && decodedToken.value.iss !== normalizedPendingIss) {
    return oauthFail({
      kind: "IssuerMismatchError",
      operation: "exchangeAuthorizationCode",
      endpoint: tokenTargetsResult.value.fetchUrl,
      message: `Token response issuer mismatch: expected ${normalizedPendingIss}, got ${decodedToken.value.iss}.`,
      violatedCondition: "token response iss must match discovered issuer",
    });
  }

  const session = createDpopAdminSession({
    endpoint: pending.endpoint,
    issuer: normalizedPendingIss,
    clientId: pending.clientId,
    tokenEndpoint: pending.tokenEndpoint,
    ...(pending.revocationEndpoint !== undefined ? { revocationEndpoint: pending.revocationEndpoint } : {}),
    dpopKeyPair: pending.dpopKeyPair,
    accessToken: decodedToken.value.accessToken,
    ...(decodedToken.value.refreshToken !== undefined ? { refreshToken: decodedToken.value.refreshToken } : {}),
    scope: decodedToken.value.scope,
    sub: decodedToken.value.sub,
    expiresIn: decodedToken.value.expiresIn,
    ...(asNonce !== undefined ? { initialAsNonce: asNonce } : {}),
    fetchImpl: fetchFn,
    cryptoImpl,
    now,
  });

  return {
    ok: true,
    value: {
      session,
      endpoint: pending.endpoint,
      issuer: normalizedPendingIss,
      sub: decodedToken.value.sub,
      scope: decodedToken.value.scope,
    },
  };
}
