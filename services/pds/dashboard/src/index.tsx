import { createEffect, createMemo, createRoot, createSignal, onCleanup } from "@barineco/basalt-reactive";
import { addEventListener, className, mountDomProjection, setAttribute } from "@barineco/basalt-dom";
import {
  createPdsAdminClient,
  type AdminClientError,
  type PdsAdminClient,
} from "./pds-admin-client.ts";
import {
  ADMIN_OAUTH_SCOPE,
  beginAdminOAuth,
  completeAdminOAuthCallback,
  createIndexedDbOAuthStateStore,
  inspectLoopbackRedirectUri,
  isSafeHttpUrl,
  parseHttpBaseUrl,
  parseOAuthCallbackUrl,
  stripOAuthCallbackParams,
  type DpopAdminSession,
  type OAuthStateStore,
} from "./pds-oauth-client.ts";
import { defaultPdsPlugins } from "./panels.ts";
import {
  TOPIC_HEALTH,
  createTopicBus,
  createVersionedQuery,
  type DashboardContext,
  type DashboardPanelPlugin,
  type DashboardTopic,
} from "./plugin.ts";

export {
  createPdsAdminClient,
  type AccountStatusAction,
  type AdminAccountInfo,
  type AdminAuthStrategy,
  type AdminClientError,
  type AdminClientErrorKind,
  type AdminClientResult,
  type AdminRepoEntry,
  type CreateInviteCodeInput,
  type CreateInviteCodeResponse,
  type DisableInviteCodesInput,
  type DisableInviteCodesResponse,
  type HealthResponse,
  type InviteCodeRecord,
  type InviteCodeUse,
  type InviteUseState,
  type ListAccountsResponse,
  type ListInviteCodesResponse,
  type ListReposResponse,
  type PaginationParams,
  type PdsAdminClient,
  type PdsAdminClientOptions,
  type ServerStatsResponse,
  type SubjectRepoRef,
  type SubjectStatusAttr,
  type UpdateAccountStatusInput,
  type UpdateAccountStatusResponse,
  type UpdateSubjectStatusInput,
  type UpdateSubjectStatusResponse,
} from "./pds-admin-client.ts";

export {
  ADMIN_OAUTH_SCOPE,
  beginAdminOAuth,
  buildCanonicalHtu,
  buildLoopbackClientId,
  completeAdminOAuthCallback,
  createDpopAdminSession,
  createDpopProof,
  createIndexedDbOAuthStateStore,
  createMemoryOAuthStateStore,
  decodeAuthorizationServerMetadata,
  discoverAuthorizationServerMetadata,
  exportDpopPublicJwk,
  inspectLoopbackRedirectUri,
  isSafeHttpUrl,
  isSingleLeadingSlashPath,
  parseHttpBaseUrl,
  parseOAuthCallbackUrl,
  resolveAsRequestTargets,
  stripOAuthCallbackParams,
  stripQueryAndFragment,
  type AuthorizationServerMetadata,
  type BeginAdminOAuthOptions,
  type BeginAdminOAuthResult,
  type CompleteAdminOAuthCallbackOptions,
  type CompleteAdminOAuthCallbackResult,
  type DpopAdminSession,
  type DpopAdminSessionOptions,
  type DpopAuthorizedFetchInput,
  type DpopPublicJwk,
  type DpopSessionInfo,
  type LoopbackRedirectInspection,
  type OAuthClientError,
  type OAuthClientErrorKind,
  type OAuthResult,
  type OAuthStateStore,
  type ParsedOAuthCallback,
  type PendingOAuthTransaction,
  type ResolvedAsTargets,
} from "./pds-oauth-client.ts";

export {
  TOPIC_ACCOUNTS,
  TOPIC_CONNECTION,
  TOPIC_HEALTH,
  TOPIC_INVITES,
  TOPIC_REPOS,
  TOPIC_STATS,
  createTopicBus,
  createVersionedQuery,
  type DashboardContext,
  type DashboardPanelPlugin,
  type DashboardTopic,
  type VersionedQueryHandle,
  type VersionedQueryOptions,
  type VersionedQuerySnapshot,
  type VersionedQueryStatus,
} from "./plugin.ts";

export {
  accountsPanelPlugin,
  defaultPdsPlugins,
  invitesPanelPlugin,
  overviewPanelPlugin,
  reposPanelPlugin,
} from "./panels.ts";

export type AuthMode = "oauth" | "password";

export interface PdsDashboardOptions {
  readonly plugins?: readonly DashboardPanelPlugin[];
  readonly initialEndpoint?: string;
  readonly initialPassword?: string;
  readonly initialAuthMode?: AuthMode;
  readonly autoConnect?: boolean;
  readonly initialUrl?: string;
  readonly oauthStore?: OAuthStateStore;
  readonly navigate?: (url: string) => void;
  readonly replaceUrl?: (url: string) => void;
  readonly fetchImpl?: typeof fetch;
  readonly cryptoImpl?: Crypto;
  readonly now?: () => number;
  readonly styles?: boolean;
}

interface GateNotice {
  readonly tone: "error" | "info";
  readonly title: string;
  readonly detail: string;
  readonly linkUrl?: string;
  readonly linkLabel?: string;
}

type GateHealthState =
  | { readonly status: "idle" }
  | { readonly status: "checking" }
  | { readonly status: "ok"; readonly version: string }
  | { readonly status: "error" };

type AuthenticatedIdentity =
  | {
      readonly kind: "password";
      readonly endpoint: string;
      readonly password: string;
    }
  | {
      readonly kind: "oauth";
      readonly endpoint: string;
      readonly issuer: string;
      readonly sub: string;
      readonly scope: string;
      readonly handle: string | null;
      readonly session: DpopAdminSession;
    };

interface AuthenticatedPhase {
  readonly phase: "authenticated";
  readonly sessionId: number;
  readonly identity: AuthenticatedIdentity;
}

type AuthPhase =
  | { readonly phase: "signed_out" }
  | {
      readonly phase: "verifying";
      readonly mode: AuthMode;
      readonly endpoint: string;
      readonly label: string;
    }
  | {
      readonly phase: "oauth_callback";
      readonly message: string;
    }
  | AuthenticatedPhase;

const EMBEDDED_STYLES = `
:root{--pds-bg:#ffffff;--pds-bg-rail:#f6f7f9;--pds-text:#111827;--pds-text-muted:#576273;--pds-border:#e3e7ee;--pds-border-strong:#c6ceda;--pds-accent:#1185fe;--pds-accent-ink:#ffffff;--pds-ok:#15803d;--pds-danger:#b42318;--pds-danger-soft:#fef3f2}
@media(prefers-color-scheme:dark){:root{--pds-bg:#111317;--pds-bg-rail:#161a20;--pds-text:#f1f4f8;--pds-text-muted:#9aa5b4;--pds-border:#252b35;--pds-border-strong:#384150;--pds-accent:#208bfe;--pds-accent-ink:#ffffff;--pds-ok:#4ade80;--pds-danger:#fca5a5;--pds-danger-soft:#271618}}
.pds-gate{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:48px 28px;background:var(--pds-bg);color:var(--pds-text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:14px;line-height:1.5;box-sizing:border-box}
.pds-gate-split{width:100%;max-width:820px;display:grid;grid-template-columns:minmax(0,0.9fr) minmax(0,1.1fr)}
.pds-gate-left{padding-right:40px;border-right:1px solid var(--pds-border);display:flex;flex-direction:column;justify-content:space-between;gap:28px}
.pds-gate-right{padding-left:40px;display:flex;flex-direction:column;gap:18px}
.pds-gate-tabs{display:flex;gap:20px;border-bottom:1px solid var(--pds-border)}
.pds-gate-tab{appearance:none;border:0;border-bottom:2px solid transparent;margin-bottom:-1px;padding:8px 0;background:transparent;color:var(--pds-text-muted);font-size:13px;font-weight:600;cursor:pointer}
.pds-gate-tab[aria-selected="true"]{border-bottom-color:var(--pds-accent);color:var(--pds-text)}
.pds-gate-form{display:grid;gap:14px}
.pds-gate-notice{padding:10px 12px;border-left:2px solid var(--pds-danger);background:var(--pds-danger-soft);color:var(--pds-danger);font-size:13px}
.pds-gate-notice[data-tone="info"]{border-left-color:var(--pds-border-strong);background:var(--pds-bg-rail);color:var(--pds-text-muted)}
.pds-shell{display:grid;grid-template-columns:256px minmax(0,1fr);min-height:100vh;background:var(--pds-bg);color:var(--pds-text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:13px;line-height:1.45}
.pds-rail{display:flex;flex-direction:column;border-right:1px solid var(--pds-border);background:var(--pds-bg-rail)}
.pds-rail-brand{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:14px 16px;border-bottom:1px solid var(--pds-border)}
.pds-rail-title{margin:0;font-size:13px;font-weight:600}
.pds-health-pill{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.pds-health-dot{width:7px;height:7px;border-radius:50%;background:var(--pds-text-muted)}
.pds-health-dot[data-health="ok"]{background:var(--pds-ok)}
.pds-health-dot[data-health="error"]{background:var(--pds-danger)}
.pds-nav{flex:1 1 auto;padding:10px 0}
.pds-nav-list{list-style:none;margin:0;padding:0}
.pds-nav-tab{display:flex;width:100%;padding:7px 16px;border:0;border-left:2px solid transparent;background:transparent;color:var(--pds-text-muted);cursor:pointer;text-align:left}
.pds-nav-tab[aria-current="page"]{border-left-color:var(--pds-accent);color:var(--pds-text);font-weight:600}
.pds-rail-session{display:flex;flex-direction:column;gap:8px;padding:12px 16px;border-top:1px solid var(--pds-border)}
.pds-rail-footer{padding:10px 16px;border-top:1px solid var(--pds-border);font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.pds-main{min-width:0;padding:20px 28px 36px}
.pds-table{width:100%;border-collapse:collapse;font-size:12px}
.pds-table th,.pds-table td{text-align:left;padding:7px 10px 7px 0;border-bottom:1px solid var(--pds-border)}
code,.pds-mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:transparent;border:0;padding:0}
`;

function ensureStyles(doc: Document): void {
  if (!doc.head) return;
  if (doc.head.querySelector('style[data-pds-dashboard-styles="true"]')) return;
  const styleElement = doc.createElement("style");
  setAttribute(styleElement, "data-pds-dashboard-styles", "true");
  styleElement.textContent = EMBEDDED_STYLES;
  doc.head.append(styleElement);
}

function mergePlugins(extra?: readonly DashboardPanelPlugin[]): readonly DashboardPanelPlugin[] {
  const seen = new Set<string>();
  const combined: DashboardPanelPlugin[] = [];
  for (const plugin of [...defaultPdsPlugins, ...(extra ?? [])]) {
    if (seen.has(plugin.id)) continue;
    seen.add(plugin.id);
    combined.push(plugin);
  }
  return combined;
}

function groupPlugins(
  plugins: readonly DashboardPanelPlugin[],
): ReadonlyArray<readonly [string, readonly DashboardPanelPlugin[]]> {
  const buckets = new Map<string, DashboardPanelPlugin[]>();
  for (const plugin of plugins) {
    const group = plugin.group ?? "Extensions";
    let items = buckets.get(group);
    if (!items) {
      items = [];
      buckets.set(group, items);
    }
    items.push(plugin);
  }
  return Array.from(buckets.entries());
}

function normalizeEndpoint(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}

function isValidHttpEndpoint(raw: string): boolean {
  return parseHttpBaseUrl(raw) !== null;
}

function displayHost(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return "-";
  try {
    const parsed = new URL(trimmed);
    return parsed.host || trimmed;
  } catch {
    return trimmed;
  }
}

function formatHandle(handle: string): string {
  const trimmed = handle.trim();
  return trimmed.startsWith("@") ? trimmed : `@${trimmed}`;
}

function formatVerificationErrorNotice(error: AdminClientError, mode: AuthMode): GateNotice {
  if (error.status === 401) {
    return {
      tone: "error",
      title: mode === "password" ? "Invalid admin password" : "Authentication rejected",
      detail: error.xrpcError ? `${error.xrpcError}: ${error.message}` : error.message,
    };
  }
  if (error.status === 403) {
    const isScopeError = error.xrpcError === "insufficient_scope";
    const isAdminRequired = error.xrpcError === "AdminAuthorizationRequired";
    return {
      tone: "error",
      title: isScopeError
        ? "Administrator scope required"
        : isAdminRequired
          ? "Administrator access required"
          : "Administrator access denied",
      detail: isScopeError
        ? `This account or token lacks ${ADMIN_OAUTH_SCOPE} permission (${error.message}).`
        : error.xrpcError
          ? `${error.xrpcError}: ${error.message}`
          : error.message,
    };
  }
  return {
    tone: "error",
    title: "Verification failed",
    detail: error.status !== undefined
      ? `HTTP ${error.status} · ${error.xrpcError ?? error.kind} · ${error.message}`
      : `${error.kind} · ${error.message}`,
  };
}

function formatExpiredSessionNotice(error: AdminClientError): GateNotice {
  if (error.status === 403) {
    const isScopeError = error.xrpcError === "insufficient_scope";
    return {
      tone: "error",
      title: isScopeError ? "Administrator scope required" : "Administrator access revoked",
      detail: isScopeError
        ? `Signed out because the session lacks ${ADMIN_OAUTH_SCOPE} (${error.message}).`
        : `Signed out because administrator authorization was revoked (${error.xrpcError ?? error.message}).`,
    };
  }
  return {
    tone: "error",
    title: "Session expired",
    detail: error.xrpcError
      ? `Authentication was rejected (${error.xrpcError}: ${error.message}). Sign in again.`
      : `Authentication was rejected (${error.message}). Sign in again.`,
  };
}

function createNoticeElement(doc: Document, notice: GateNotice, dataAttr?: string): HTMLElement {
  const box = doc.createElement("div");
  className(box, "pds-gate-notice");
  setAttribute(box, "data-tone", notice.tone);
  setAttribute(box, "role", notice.tone === "error" ? "alert" : "status");
  if (dataAttr) {
    setAttribute(box, dataAttr, "true");
  }
  const titleEl = doc.createElement("p");
  className(titleEl, "pds-gate-notice-title");
  titleEl.textContent = notice.title;
  const detailEl = doc.createElement("p");
  className(detailEl, "pds-gate-notice-detail");
  detailEl.textContent = notice.detail;
  box.append(titleEl, detailEl);
  if (notice.linkUrl && isSafeHttpUrl(notice.linkUrl)) {
    const link = doc.createElement("a");
    className(link, "pds-gate-notice-link pds-mono");
    link.href = notice.linkUrl;
    link.textContent = notice.linkLabel ?? notice.linkUrl;
    box.append(link);
  }
  return box;
}

export function mountPdsDashboard(host: HTMLElement, options: PdsDashboardOptions = {}): () => void {
  const doc = host.ownerDocument;
  const allPlugins = mergePlugins(options.plugins);
  const groupedPlugins = groupPlugins(allPlugins);
  const defaultEndpoint = normalizeEndpoint(options.initialEndpoint ?? "http://127.0.0.1:2583") || "http://127.0.0.1:2583";

  const initialHref =
    options.initialUrl ??
    (typeof globalThis.location?.href === "string" && globalThis.location.href.length > 0
      ? globalThis.location.href
      : "http://127.0.0.1/");
  const cleanInitialHref = stripOAuthCallbackParams(initialHref);

  const navigateFn =
    options.navigate ??
    ((url: string) => {
      if (globalThis.location && typeof globalThis.location.assign === "function") {
        globalThis.location.assign(url);
      }
    });
  const replaceUrlFn =
    options.replaceUrl ??
    ((url: string) => {
      if (globalThis.history && typeof globalThis.history.replaceState === "function") {
        globalThis.history.replaceState(null, "", url);
      }
    });

  let cachedDefaultStore: OAuthStateStore | undefined;
  const getOAuthStore = (): OAuthStateStore => {
    if (options.oauthStore) return options.oauthStore;
    if (!cachedDefaultStore) {
      cachedDefaultStore = createIndexedDbOAuthStateStore();
    }
    return cachedDefaultStore;
  };

  const resolveCurrentRedirectUri = (): string => {
    if (options.initialUrl !== undefined) {
      return cleanInitialHref;
    }
    if (typeof globalThis.location?.href === "string" && globalThis.location.href.length > 0) {
      return stripOAuthCallbackParams(globalThis.location.href);
    }
    return cleanInitialHref;
  };

  return createRoot(dispose => {
    mountDomProjection({ document: doc });
    if (options.styles !== false) {
      ensureStyles(doc);
    }

    const [endpointDraft, setEndpointDraft] = createSignal(defaultEndpoint);
    const [probeTarget, setProbeTarget] = createSignal(defaultEndpoint);
    const [authMode, setAuthMode] = createSignal<AuthMode>(options.initialAuthMode ?? "oauth");
    const [loginHintDraft, setLoginHintDraft] = createSignal("");
    const [passwordDraft, setPasswordDraft] = createSignal(options.initialPassword ?? "");
    const [gateNotice, setGateNotice] = createSignal<GateNotice | null>(null);
    const [gateHealth, setGateHealth] = createSignal<GateHealthState>({ status: "idle" });
    const [authPhase, setAuthPhase] = createSignal<AuthPhase>({ phase: "signed_out" });

    let disposed = false;
    let authAttemptSeq = 0;
    let sessionSeq = 0;
    let healthProbeSeq = 0;

    const probeGateHealth = (rawEndpoint: string): void => {
      const target = normalizeEndpoint(rawEndpoint);
      healthProbeSeq += 1;
      const sequence = healthProbeSeq;
      if (!isValidHttpEndpoint(target)) {
        setGateHealth({ status: "error" });
        return;
      }
      setGateHealth({ status: "checking" });
      const probeClient = createPdsAdminClient({
        endpoint: target,
        fetchImpl: options.fetchImpl,
      });
      void probeClient.getHealth().then(result => {
        if (disposed || sequence !== healthProbeSeq) return;
        if (result.ok) {
          setGateHealth({ status: "ok", version: result.value.version });
        } else {
          setGateHealth({ status: "error" });
        }
      });
    };

    const endSession = (mode: "manual_sign_out" | "auth_rejected", notice: GateNotice): void => {
      const current = authPhase();
      authAttemptSeq += 1;
      sessionSeq += 1;
      setPasswordDraft("");
      setGateNotice(notice);
      setAuthPhase({ phase: "signed_out" });

      if (current.phase === "authenticated" && current.identity.kind === "oauth") {
        if (mode === "manual_sign_out") {
          void current.identity.session.revoke();
        } else {
          void current.identity.session.clear();
        }
      }
    };

    const submitPasswordSignIn = (rawEndpoint: string, submittedPassword: string): void => {
      const target = normalizeEndpoint(rawEndpoint);
      setEndpointDraft(target);
      setProbeTarget(target);
      if (!isValidHttpEndpoint(target)) {
        setGateNotice({
          tone: "error",
          title: "Invalid endpoint",
          detail: "Enter a valid http:// or https:// PDS endpoint URL.",
        });
        return;
      }
      if (submittedPassword.length === 0) {
        setGateNotice({
          tone: "error",
          title: "Password required",
          detail: "Enter the administrator password for this PDS.",
        });
        return;
      }

      authAttemptSeq += 1;
      const attempt = authAttemptSeq;
      setGateNotice(null);
      setAuthPhase({
        phase: "verifying",
        mode: "password",
        endpoint: target,
        label: "Verifying admin password...",
      });

      const verifyClient = createPdsAdminClient({
        endpoint: target,
        auth: { kind: "basic", password: submittedPassword },
        fetchImpl: options.fetchImpl,
      });

      void verifyClient.getServerStats().then(result => {
        if (disposed || attempt !== authAttemptSeq) return;
        if (!result.ok) {
          setAuthPhase({ phase: "signed_out" });
          setGateNotice(formatVerificationErrorNotice(result.error, "password"));
          return;
        }
        sessionSeq += 1;
        setPasswordDraft("");
        setGateNotice(null);
        setAuthPhase({
          phase: "authenticated",
          sessionId: sessionSeq,
          identity: {
            kind: "password",
            endpoint: target,
            password: submittedPassword,
          },
        });
      });
    };

    const submitOAuthSignIn = (rawEndpoint: string, rawHint: string): void => {
      const target = normalizeEndpoint(rawEndpoint);
      const hint = rawHint.trim();
      setEndpointDraft(target);
      setProbeTarget(target);
      setLoginHintDraft(hint);
      if (!isValidHttpEndpoint(target)) {
        setGateNotice({
          tone: "error",
          title: "Invalid endpoint",
          detail: "Enter a valid http:// or https:// PDS endpoint URL.",
        });
        return;
      }

      const redirectUri = resolveCurrentRedirectUri();
      const loopbackCheck = inspectLoopbackRedirectUri(redirectUri);
      if (!loopbackCheck.ok) {
        setGateNotice({
          tone: "error",
          title: "Loopback IP origin required",
          detail: loopbackCheck.message,
          ...(loopbackCheck.suggestedUrl !== undefined
            ? {
                linkUrl: loopbackCheck.suggestedUrl,
                linkLabel: `Open ${displayHost(loopbackCheck.suggestedUrl)}`,
              }
            : {}),
        });
        return;
      }

      authAttemptSeq += 1;
      const attempt = authAttemptSeq;
      setGateNotice(null);
      setAuthPhase({
        phase: "verifying",
        mode: "oauth",
        endpoint: target,
        label: "Starting OAuth sign-in...",
      });

      const store = getOAuthStore();
      void (async () => {
        try {
          const result = await beginAdminOAuth({
            endpoint: target,
            redirectUri: loopbackCheck.redirectUri,
            ...(hint.length > 0 ? { loginHint: hint } : {}),
            scope: ADMIN_OAUTH_SCOPE,
            store,
            fetchImpl: options.fetchImpl,
            cryptoImpl: options.cryptoImpl,
            now: options.now,
          });
          if (disposed || attempt !== authAttemptSeq) {
            if (result.ok) {
              try {
                await store.deletePending(result.value.state);
              } catch {
                return;
              }
            }
            return;
          }
          if (!result.ok) {
            setAuthPhase({ phase: "signed_out" });
            setGateNotice({
              tone: "error",
              title: result.error.kind === "LoopbackHostError" ? "Loopback IP origin required" : "OAuth sign-in failed",
              detail: result.error.oauthError
                ? `${result.error.oauthError}: ${result.error.message}`
                : result.error.message,
              ...(result.error.suggestedUrl !== undefined && isSafeHttpUrl(result.error.suggestedUrl)
                ? {
                    linkUrl: result.error.suggestedUrl,
                    linkLabel: `Open ${displayHost(result.error.suggestedUrl)}`,
                  }
                : {}),
            });
            return;
          }

          if (!isSafeHttpUrl(result.value.authorizationUrl)) {
            try {
              await store.deletePending(result.value.state);
            } catch {
              setAuthPhase({ phase: "signed_out" });
            }
            if (disposed || attempt !== authAttemptSeq) return;
            setAuthPhase({ phase: "signed_out" });
            setGateNotice({
              tone: "error",
              title: "Unsafe redirect blocked",
              detail: "Authorization endpoint URL must use the http:// or https:// scheme.",
            });
            return;
          }

          setAuthPhase({
            phase: "verifying",
            mode: "oauth",
            endpoint: target,
            label: "Redirecting to authorization server...",
          });
          try {
            navigateFn(result.value.authorizationUrl);
          } catch (cause) {
            let cleanupSuffix = "";
            try {
              await store.deletePending(result.value.state);
            } catch (cleanupCause) {
              const msg = cleanupCause instanceof Error ? cleanupCause.message : "cleanup failed";
              cleanupSuffix = ` (pending state cleanup failed: ${msg})`;
            }
            if (disposed || attempt !== authAttemptSeq) return;
            setAuthPhase({ phase: "signed_out" });
            const baseMessage = cause instanceof Error ? cause.message : "Unable to navigate to authorization endpoint.";
            setGateNotice({
              tone: "error",
              title: "Redirect failed",
              detail: `${baseMessage}${cleanupSuffix}`,
            });
          }
        } catch (cause) {
          if (disposed || attempt !== authAttemptSeq) return;
          setAuthPhase({ phase: "signed_out" });
          setGateNotice({
            tone: "error",
            title: "OAuth sign-in failed",
            detail: cause instanceof Error ? cause.message : "Unexpected error starting OAuth sign-in.",
          });
        }
      })();
    };

    const runOAuthCallback = (callbackUrl: string): void => {
      authAttemptSeq += 1;
      const attempt = authAttemptSeq;
      setAuthMode("oauth");
      setGateNotice(null);
      setAuthPhase({
        phase: "oauth_callback",
        message: "Completing OAuth sign-in...",
      });

      void (async () => {
        let activePendingSession: DpopAdminSession | null = null;
        try {
          const store = getOAuthStore();
          const completed = await completeAdminOAuthCallback({
            callbackUrl,
            store,
            fetchImpl: options.fetchImpl,
            cryptoImpl: options.cryptoImpl,
            now: options.now,
          });
          if (disposed || attempt !== authAttemptSeq) {
            if (completed.ok) {
              await completed.value.session.revoke();
            }
            return;
          }
          if (!completed.ok) {
            setAuthPhase({ phase: "signed_out" });
            const title =
              completed.error.kind === "StateMismatchError"
                ? "OAuth state mismatch"
                : completed.error.kind === "IssuerMismatchError"
                  ? "OAuth issuer mismatch"
                  : completed.error.oauthError === "access_denied"
                    ? "Authorization denied"
                    : "OAuth sign-in failed";
            setGateNotice({
              tone: "error",
              title,
              detail: completed.error.message,
            });
            return;
          }

          const { session, endpoint, issuer, sub, scope } = completed.value;
          activePendingSession = session;
          setEndpointDraft(endpoint);
          setProbeTarget(endpoint);
          setAuthPhase({
            phase: "oauth_callback",
            message: "Verifying administrator access...",
          });

          const verifyClient = createPdsAdminClient({
            endpoint,
            auth: { kind: "dpop", session },
            fetchImpl: options.fetchImpl,
          });

          const statsResult = await verifyClient.getServerStats();
          if (disposed || attempt !== authAttemptSeq) {
            await session.revoke();
            return;
          }
          if (!statsResult.ok) {
            await session.revoke();
            if (disposed || attempt !== authAttemptSeq) return;
            setAuthPhase({ phase: "signed_out" });
            setGateNotice(formatVerificationErrorNotice(statsResult.error, "oauth"));
            return;
          }

          let handle: string | null = null;
          const infoResult = await verifyClient.getAccountInfo(sub);
          if (disposed || attempt !== authAttemptSeq) {
            await session.revoke();
            return;
          }
          if (infoResult.ok) {
            handle = infoResult.value.handle;
          } else if (
            infoResult.error.status === 401 ||
            (infoResult.error.status === 403 &&
              (infoResult.error.xrpcError === "insufficient_scope" ||
                infoResult.error.xrpcError === "AdminAuthorizationRequired"))
          ) {
            await session.revoke();
            if (disposed || attempt !== authAttemptSeq) return;
            setAuthPhase({ phase: "signed_out" });
            setGateNotice(formatVerificationErrorNotice(infoResult.error, "oauth"));
            return;
          }

          activePendingSession = null;
          sessionSeq += 1;
          setPasswordDraft("");
          setGateNotice(null);
          setAuthPhase({
            phase: "authenticated",
            sessionId: sessionSeq,
            identity: {
              kind: "oauth",
              endpoint,
              issuer,
              sub,
              scope,
              handle,
              session,
            },
          });
        } catch (cause) {
          if (activePendingSession !== null) {
            try {
              await activePendingSession.revoke();
            } catch {
              activePendingSession.clearMemory();
            }
          }
          if (disposed || attempt !== authAttemptSeq) return;
          setAuthPhase({ phase: "signed_out" });
          setGateNotice({
            tone: "error",
            title: "OAuth sign-in failed",
            detail: cause instanceof Error ? cause.message : "Unexpected error completing OAuth sign-in.",
          });
        }
      })();
    };

    const mountAuthGate = (): (() => void) => {
      const gate = doc.createElement("main");
      className(gate, "pds-gate");
      setAttribute(gate, "data-auth-gate", "true");

      const split = doc.createElement("div");
      className(split, "pds-gate-split");

      const leftPane = doc.createElement("section");
      className(leftPane, "pds-gate-left");

      const leftTop = doc.createElement("div");
      const issuerBar = doc.createElement("div");
      className(issuerBar, "pds-gate-host-row");
      const hostLabel = doc.createElement("p");
      className(hostLabel, "pds-gate-host pds-mono");
      setAttribute(hostLabel, "data-gate-host", "true");

      const healthPill = doc.createElement("span");
      className(healthPill, "pds-health-pill");
      const healthDot = doc.createElement("span");
      className(healthDot, "pds-health-dot");
      setAttribute(healthDot, "data-health", "checking");
      const healthText = doc.createElement("span");
      healthText.textContent = "checking";
      healthPill.append(healthDot, healthText);
      issuerBar.append(hostLabel, healthPill);

      const heading = doc.createElement("h1");
      className(heading, "pds-gate-title");
      heading.textContent = "PDS Admin";

      const lead = doc.createElement("p");
      className(lead, "pds-gate-lead");
      lead.textContent =
        "Sign in with an administrator account via OAuth 2.0 (PKCE + DPoP) or with the server administrator password.";

      leftTop.append(issuerBar, heading, lead);

      const metaList = doc.createElement("dl");
      className(metaList, "pds-gate-meta");

      const endpointRow = doc.createElement("div");
      className(endpointRow, "pds-gate-meta-row");
      const endpointDt = doc.createElement("dt");
      endpointDt.textContent = "Endpoint";
      const endpointDd = doc.createElement("dd");
      className(endpointDd, "pds-mono");
      endpointRow.append(endpointDt, endpointDd);

      const scopeRow = doc.createElement("div");
      className(scopeRow, "pds-gate-meta-row");
      const scopeDt = doc.createElement("dt");
      scopeDt.textContent = "Scope";
      const scopeDd = doc.createElement("dd");
      className(scopeDd, "pds-mono");
      scopeDd.textContent = ADMIN_OAUTH_SCOPE;
      scopeRow.append(scopeDt, scopeDd);

      const sessionRow = doc.createElement("div");
      className(sessionRow, "pds-gate-meta-row");
      const sessionDt = doc.createElement("dt");
      sessionDt.textContent = "Session";
      const sessionDd = doc.createElement("dd");
      sessionDd.textContent = "In-memory tokens only";
      sessionRow.append(sessionDt, sessionDd);

      metaList.append(endpointRow, scopeRow, sessionRow);
      leftPane.append(leftTop, metaList);

      const rightPane = doc.createElement("section");
      className(rightPane, "pds-gate-right");

      const tabList = doc.createElement("div");
      className(tabList, "pds-gate-tabs");
      setAttribute(tabList, "role", "tablist");
      setAttribute(tabList, "aria-label", "Authentication method");

      const oauthTab = doc.createElement("button");
      className(oauthTab, "pds-gate-tab");
      oauthTab.type = "button";
      oauthTab.textContent = "OAuth";
      setAttribute(oauthTab, "role", "tab");
      setAttribute(oauthTab, "data-auth-tab", "oauth");

      const passwordTab = doc.createElement("button");
      className(passwordTab, "pds-gate-tab");
      passwordTab.type = "button";
      passwordTab.textContent = "Admin password";
      setAttribute(passwordTab, "role", "tab");
      setAttribute(passwordTab, "data-auth-tab", "password");

      addEventListener(oauthTab, "click", () => {
        if (authPhase().phase !== "signed_out") return;
        setAuthMode("oauth");
      });
      addEventListener(passwordTab, "click", () => {
        if (authPhase().phase !== "signed_out") return;
        setAuthMode("password");
      });

      tabList.append(oauthTab, passwordTab);

      const noticeSlot = doc.createElement("div");
      className(noticeSlot, "pds-gate-notices");

      const callbackBlock = doc.createElement("div");
      className(callbackBlock, "pds-gate-callback");
      setAttribute(callbackBlock, "role", "status");
      const callbackTitle = doc.createElement("p");
      className(callbackTitle, "pds-gate-panel-lead");
      callbackTitle.textContent = "Completing sign-in";
      const callbackMessage = doc.createElement("p");
      className(callbackMessage, "pds-gate-callback-detail");
      callbackBlock.append(callbackTitle, callbackMessage);

      const oauthPanel = doc.createElement("div");
      className(oauthPanel, "pds-gate-panel");
      setAttribute(oauthPanel, "role", "tabpanel");
      const oauthLead = doc.createElement("p");
      className(oauthLead, "pds-gate-panel-lead");
      oauthLead.textContent = "Sign in with PDS account";

      const oauthForm = doc.createElement("form");
      className(oauthForm, "pds-gate-form");
      setAttribute(oauthForm, "data-auth-form", "oauth");

      const oauthEndpointField = doc.createElement("label");
      className(oauthEndpointField, "pds-gate-field");
      const oauthEndpointLabel = doc.createElement("span");
      className(oauthEndpointLabel, "pds-gate-label");
      oauthEndpointLabel.textContent = "Endpoint";
      const oauthEndpointInput = doc.createElement("input");
      className(oauthEndpointInput, "pds-gate-input pds-mono");
      oauthEndpointInput.type = "url";
      oauthEndpointInput.name = "endpoint";
      oauthEndpointInput.placeholder = "http://127.0.0.1:2583";
      oauthEndpointInput.required = true;
      oauthEndpointField.append(oauthEndpointLabel, oauthEndpointInput);

      const hintField = doc.createElement("label");
      className(hintField, "pds-gate-field");
      const hintLabel = doc.createElement("span");
      className(hintLabel, "pds-gate-label");
      hintLabel.textContent = "Handle or DID hint (optional)";
      const hintInput = doc.createElement("input");
      className(hintInput, "pds-gate-input");
      hintInput.type = "text";
      hintInput.name = "loginHint";
      hintInput.placeholder = "alice.example.com or did:plc:...";
      setAttribute(hintInput, "autocomplete", "username");
      setAttribute(hintInput, "autocapitalize", "none");
      setAttribute(hintInput, "spellcheck", "false");
      hintField.append(hintLabel, hintInput);

      const oauthSubmit = doc.createElement("button");
      className(oauthSubmit, "pds-gate-submit");
      oauthSubmit.type = "submit";
      oauthSubmit.textContent = "Continue with OAuth";

      oauthForm.append(oauthEndpointField, hintField, oauthSubmit);
      oauthPanel.append(oauthLead, oauthForm);

      addEventListener(oauthEndpointInput, "input", () => {
        setEndpointDraft(oauthEndpointInput.value);
      });
      addEventListener(oauthEndpointInput, "change", () => {
        setProbeTarget(oauthEndpointInput.value);
      });
      addEventListener(hintInput, "input", () => {
        setLoginHintDraft(hintInput.value);
      });
      addEventListener(oauthForm, "submit", event => {
        event.preventDefault();
        if (authPhase().phase !== "signed_out") return;
        submitOAuthSignIn(oauthEndpointInput.value, hintInput.value);
      });

      const passwordPanel = doc.createElement("div");
      className(passwordPanel, "pds-gate-panel");
      setAttribute(passwordPanel, "role", "tabpanel");
      const passwordLead = doc.createElement("p");
      className(passwordLead, "pds-gate-panel-lead");
      passwordLead.textContent = "Sign in with admin password";

      const passwordForm = doc.createElement("form");
      className(passwordForm, "pds-gate-form");
      setAttribute(passwordForm, "data-auth-form", "password");

      const pwEndpointField = doc.createElement("label");
      className(pwEndpointField, "pds-gate-field");
      const pwEndpointLabel = doc.createElement("span");
      className(pwEndpointLabel, "pds-gate-label");
      pwEndpointLabel.textContent = "Endpoint";
      const pwEndpointInput = doc.createElement("input");
      className(pwEndpointInput, "pds-gate-input pds-mono");
      pwEndpointInput.type = "url";
      pwEndpointInput.name = "endpoint";
      pwEndpointInput.placeholder = "http://127.0.0.1:2583";
      pwEndpointInput.required = true;
      pwEndpointField.append(pwEndpointLabel, pwEndpointInput);

      const pwField = doc.createElement("label");
      className(pwField, "pds-gate-field");
      const pwLabel = doc.createElement("span");
      className(pwLabel, "pds-gate-label");
      pwLabel.textContent = "Password";
      const pwInput = doc.createElement("input");
      className(pwInput, "pds-gate-input");
      pwInput.type = "password";
      pwInput.name = "password";
      pwInput.placeholder = "Admin password";
      setAttribute(pwInput, "autocomplete", "current-password");
      pwField.append(pwLabel, pwInput);

      const passwordSubmit = doc.createElement("button");
      className(passwordSubmit, "pds-gate-submit");
      passwordSubmit.type = "submit";
      passwordSubmit.textContent = "Sign in";

      passwordForm.append(pwEndpointField, pwField, passwordSubmit);
      passwordPanel.append(passwordLead, passwordForm);

      addEventListener(pwEndpointInput, "input", () => {
        setEndpointDraft(pwEndpointInput.value);
      });
      addEventListener(pwEndpointInput, "change", () => {
        setProbeTarget(pwEndpointInput.value);
      });
      addEventListener(pwInput, "input", () => {
        setPasswordDraft(pwInput.value);
      });
      addEventListener(passwordForm, "submit", event => {
        event.preventDefault();
        if (authPhase().phase !== "signed_out") return;
        submitPasswordSignIn(pwEndpointInput.value, pwInput.value);
      });

      rightPane.append(tabList, noticeSlot, callbackBlock, oauthPanel, passwordPanel);
      split.append(leftPane, rightPane);
      gate.append(split);
      host.replaceChildren(gate);

      const loopbackInspection = inspectLoopbackRedirectUri(resolveCurrentRedirectUri());

      createEffect(() => {
        probeGateHealth(probeTarget());
      });

      createEffect(() => {
        const currentHint = loginHintDraft();
        if (hintInput.value !== currentHint) {
          hintInput.value = currentHint;
        }
      });

      createEffect(() => {
        const currentEndpoint = endpointDraft();
        const normalized = normalizeEndpoint(currentEndpoint);
        hostLabel.textContent = displayHost(normalized);
        hostLabel.title = normalized;
        endpointDd.textContent = normalized || "-";
        if (oauthEndpointInput.value !== currentEndpoint) {
          oauthEndpointInput.value = currentEndpoint;
        }
        if (pwEndpointInput.value !== currentEndpoint) {
          pwEndpointInput.value = currentEndpoint;
        }
      });

      createEffect(() => {
        const currentPassword = passwordDraft();
        if (pwInput.value !== currentPassword) {
          pwInput.value = currentPassword;
        }
      });

      createEffect(() => {
        const health = gateHealth();
        if (health.status === "ok") {
          setAttribute(healthDot, "data-health", "ok");
          healthText.textContent = `v${health.version}`;
        } else if (health.status === "error") {
          setAttribute(healthDot, "data-health", "error");
          healthText.textContent = "offline";
        } else {
          setAttribute(healthDot, "data-health", "checking");
          healthText.textContent = "checking";
        }
      });

      createEffect(() => {
        const phase = authPhase();
        const mode = authMode();
        const notice = gateNotice();
        setAttribute(gate, "data-auth-phase", phase.phase);

        const isCallback = phase.phase === "oauth_callback";
        const isVerifying = phase.phase === "verifying";

        setAttribute(oauthTab, "aria-selected", mode === "oauth" ? "true" : "false");
        setAttribute(passwordTab, "aria-selected", mode === "password" ? "true" : "false");
        oauthTab.disabled = isCallback || isVerifying;
        passwordTab.disabled = isCallback || isVerifying;
        tabList.hidden = isCallback;

        callbackBlock.hidden = !isCallback;
        if (isCallback) {
          callbackMessage.textContent = phase.message;
        }

        oauthPanel.hidden = isCallback || mode !== "oauth";
        passwordPanel.hidden = isCallback || mode !== "password";

        oauthEndpointInput.disabled = isVerifying || isCallback;
        hintInput.disabled = isVerifying || isCallback;
        oauthSubmit.disabled = isVerifying || isCallback;
        oauthSubmit.textContent =
          phase.phase === "verifying" && phase.mode === "oauth"
            ? phase.label
            : "Continue with OAuth";

        pwEndpointInput.disabled = isVerifying || isCallback;
        pwInput.disabled = isVerifying || isCallback;
        passwordSubmit.disabled = isVerifying || isCallback;
        passwordSubmit.textContent =
          phase.phase === "verifying" && phase.mode === "password"
            ? phase.label
            : "Sign in";

        const noticeNodes: HTMLElement[] = [];
        if (notice) {
          noticeNodes.push(createNoticeElement(doc, notice, "data-gate-notice"));
        }
        if (!isCallback && mode === "oauth" && !loopbackInspection.ok && notice?.title !== "Loopback IP origin required") {
          noticeNodes.push(
            createNoticeElement(
              doc,
              {
                tone: "info",
                title: "Loopback IP origin required for OAuth",
                detail: loopbackInspection.message,
                ...(loopbackInspection.suggestedUrl !== undefined
                  ? {
                      linkUrl: loopbackInspection.suggestedUrl,
                      linkLabel: `Open ${displayHost(loopbackInspection.suggestedUrl)}`,
                    }
                  : {}),
              },
              "data-loopback-notice",
            ),
          );
        }
        noticeSlot.replaceChildren(...noticeNodes);
        noticeSlot.hidden = noticeNodes.length === 0;
      });

      return () => {
        gate.remove();
      };
    };

    const mountAuthenticatedWorkspace = (authenticated: AuthenticatedPhase): (() => void) => {
      const { sessionId, identity } = authenticated;
      const [activeTabId, setActiveTabId] = createSignal(allPlugins[0]!.id);
      const initialStatus =
        identity.kind === "oauth"
          ? `Signed in via OAuth (${identity.handle ? formatHandle(identity.handle) : identity.sub})`
          : `Signed in to ${displayHost(identity.endpoint)}`;
      const [statusMessage, setStatusMessage] = createSignal(initialStatus);

      let workspaceDisposed = false;
      onCleanup(() => {
        workspaceDisposed = true;
      });

      const handleAuthRejected = (error: AdminClientError): void => {
        if (disposed || workspaceDisposed) return;
        const current = authPhase();
        if (current.phase !== "authenticated" || current.sessionId !== sessionId) return;
        endSession("auth_rejected", formatExpiredSessionNotice(error));
      };

      const topicBus = createTopicBus();
      const client: PdsAdminClient = createPdsAdminClient({
        endpoint: identity.endpoint,
        auth:
          identity.kind === "oauth"
            ? { kind: "dpop", session: identity.session }
            : { kind: "basic", password: identity.password },
        fetchImpl: options.fetchImpl,
        onAuthRejected: handleAuthRejected,
      });

      const ctx: DashboardContext = {
        client,
        onInvalidate: topicBus.onInvalidate,
        invalidate: (topics: readonly DashboardTopic[]) => topicBus.invalidate(topics),
        reportStatus: (message: string) => setStatusMessage(message),
      };

      const shell = doc.createElement("div");
      className(shell, "pds-shell");
      setAttribute(shell, "data-pds-dashboard", "true");
      setAttribute(shell, "data-auth-kind", identity.kind);

      const rail = doc.createElement("aside");
      className(rail, "pds-rail");

      const brand = doc.createElement("div");
      className(brand, "pds-rail-brand");
      const title = doc.createElement("h1");
      className(title, "pds-rail-title");
      title.textContent = "PDS Admin";

      const healthPill = doc.createElement("span");
      className(healthPill, "pds-health-pill");
      const healthDot = doc.createElement("span");
      className(healthDot, "pds-health-dot");
      setAttribute(healthDot, "data-health", "checking");
      const healthLabel = doc.createElement("span");
      healthLabel.textContent = "checking";
      healthPill.append(healthDot, healthLabel);
      brand.append(title, healthPill);

      const nav = doc.createElement("nav");
      className(nav, "pds-nav");
      setAttribute(nav, "aria-label", "Dashboard sections");

      const tabButtons = new Map<string, HTMLButtonElement>();
      for (const [groupName, plugins] of groupedPlugins) {
        const groupSection = doc.createElement("div");
        className(groupSection, "pds-nav-group");
        const groupHeading = doc.createElement("p");
        className(groupHeading, "pds-nav-group-label");
        groupHeading.textContent = groupName;
        const list = doc.createElement("ul");
        className(list, "pds-nav-list");

        for (const plugin of plugins) {
          const item = doc.createElement("li");
          const button = doc.createElement("button");
          className(button, "pds-nav-tab");
          button.type = "button";
          button.textContent = plugin.label;
          setAttribute(button, "data-tab", plugin.id);
          addEventListener(button, "click", () => {
            setActiveTabId(plugin.id);
          });
          tabButtons.set(plugin.id, button);
          item.append(button);
          list.append(item);
        }

        groupSection.append(groupHeading, list);
        nav.append(groupSection);
      }

      const sessionBox = doc.createElement("div");
      className(sessionBox, "pds-rail-session");
      setAttribute(sessionBox, "data-session-summary", "true");

      const hostRow = doc.createElement("div");
      className(hostRow, "pds-session-host-row");
      const sessionHealthDot = doc.createElement("span");
      className(sessionHealthDot, "pds-health-dot");
      setAttribute(sessionHealthDot, "data-health", "checking");
      const sessionHost = doc.createElement("span");
      className(sessionHost, "pds-session-host pds-mono");
      setAttribute(sessionHost, "data-session-host", "true");
      sessionHost.textContent = displayHost(identity.endpoint);
      sessionHost.title = identity.endpoint;
      hostRow.append(sessionHealthDot, sessionHost);

      const authSummary = doc.createElement("div");
      className(authSummary, "pds-session-auth");
      const authMethodLabel = doc.createElement("span");
      className(authMethodLabel, "pds-session-method");
      setAttribute(authMethodLabel, "data-session-auth-method", identity.kind);
      authMethodLabel.textContent = identity.kind === "oauth" ? "OAuth" : "Admin password";
      authSummary.append(authMethodLabel);

      if (identity.kind === "oauth") {
        if (identity.handle !== null && identity.handle.trim().length > 0) {
          const handleEl = doc.createElement("span");
          className(handleEl, "pds-session-handle");
          setAttribute(handleEl, "data-session-handle", "true");
          handleEl.textContent = formatHandle(identity.handle);
          authSummary.append(handleEl);
        }
        const didEl = doc.createElement("span");
        className(didEl, "pds-session-did pds-mono");
        setAttribute(didEl, "data-session-did", "true");
        didEl.textContent = identity.sub;
        didEl.title = identity.sub;
        authSummary.append(didEl);
      }

      const signOutBtn = doc.createElement("button");
      className(signOutBtn, "pds-btn pds-session-signout");
      signOutBtn.type = "button";
      signOutBtn.textContent = "Sign out";
      setAttribute(signOutBtn, "data-action", "sign-out");
      addEventListener(signOutBtn, "click", () => {
        endSession("manual_sign_out", {
          tone: "info",
          title: "Signed out",
          detail: "Session credentials have been cleared from memory.",
        });
      });

      sessionBox.append(hostRow, authSummary, signOutBtn);

      const railFooter = doc.createElement("div");
      className(railFooter, "pds-rail-footer");
      setAttribute(railFooter, "data-status-line", "true");

      rail.append(brand, nav, sessionBox, railFooter);

      const main = doc.createElement("main");
      className(main, "pds-main");
      setAttribute(main, "data-panel-host", "true");

      shell.append(rail, main);
      host.replaceChildren(shell);

      const healthQuery = createVersionedQuery(ctx, {
        topics: [TOPIC_HEALTH],
        fetch: () => client.getHealth(),
      });

      createEffect(() => {
        const snapshot = healthQuery.state();
        if (snapshot.status === "ready" && snapshot.data) {
          setAttribute(healthDot, "data-health", "ok");
          setAttribute(sessionHealthDot, "data-health", "ok");
          healthLabel.textContent = `v${snapshot.data.version}`;
        } else if (snapshot.status === "error") {
          setAttribute(healthDot, "data-health", "error");
          setAttribute(sessionHealthDot, "data-health", "error");
          healthLabel.textContent = "offline";
        } else {
          setAttribute(healthDot, "data-health", "checking");
          setAttribute(sessionHealthDot, "data-health", "checking");
          healthLabel.textContent = "checking";
        }
      });

      createEffect(() => {
        railFooter.textContent = statusMessage();
      });

      createEffect(() => {
        const current = activeTabId();
        for (const [id, button] of tabButtons) {
          if (id === current) {
            setAttribute(button, "aria-current", "page");
          } else {
            button.removeAttribute("aria-current");
          }
        }
      });

      createEffect(() => {
        const currentId = activeTabId();
        main.replaceChildren();

        const plugin = allPlugins.find(entry => entry.id === currentId);
        if (!plugin) return;

        const pluginUnmount = plugin.mount(main, ctx);
        return () => {
          pluginUnmount();
        };
      });

      return () => {
        main.replaceChildren();
        shell.remove();
      };
    };

    const activeSession = createMemo<AuthenticatedPhase | null>(() => {
      const current = authPhase();
      return current.phase === "authenticated" ? current : null;
    });

    createEffect(() => {
      const authenticated = activeSession();
      if (authenticated === null) {
        return mountAuthGate();
      }
      return mountAuthenticatedWorkspace(authenticated);
    });

    const initialCallback = parseOAuthCallbackUrl(initialHref);
    if (initialCallback.kind !== "none") {
      replaceUrlFn(cleanInitialHref);
      runOAuthCallback(initialHref);
    } else if (
      options.autoConnect === true &&
      typeof options.initialPassword === "string" &&
      options.initialPassword.length > 0
    ) {
      setAuthMode("password");
      submitPasswordSignIn(defaultEndpoint, options.initialPassword);
    }

    onCleanup(() => {
      disposed = true;
      authAttemptSeq += 1;
      sessionSeq += 1;
      healthProbeSeq += 1;
      const current = authPhase();
      if (current.phase === "authenticated" && current.identity.kind === "oauth") {
        current.identity.session.clearMemory();
      }
      setPasswordDraft("");
      host.replaceChildren();
    });

    return dispose;
  });
}
