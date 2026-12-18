// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { networkEffect, semanticValues as V } from "necoherence";
import * as adapter from "./adapter.js";
import * as goals from "./goals.js";
import type * as lexicon from "./lexicon.js";
import * as networkBinding from "./network-binding.js";
import {
  type ExchangeOperation,
  type RefreshCredential,
  type RefreshExchange,
  credentialFromResponseToken,
  exchangeDeleteSessionWithExecution,
  exchangeRefreshSessionWithExecution,
} from "./refresh-exchange.js";
import {
  type AccessSession,
  type RefreshState,
  SessionHolder,
  availableRefresh,
  consumedRefresh,
  unavailableRefresh,
} from "./session-state.js";
import * as wire from "./wire.js";

const GET_PROFILE_OUTPUT_TYPE = "app.bsky.actor.getProfile@/defs/main/output/schema" as const;
const GET_TIMELINE_OUTPUT_TYPE = "app.bsky.feed.getTimeline@/defs/main/output/schema" as const;
const CREATE_POST_OUTPUT_TYPE = "com.atproto.repo.createRecord@/defs/main/output/schema" as const;
const GET_POST_THREAD_OUTPUT_TYPE = "app.bsky.feed.getPostThread@/defs/main/output/schema" as const;

export type GetProfileOutput = lexicon.TypeMap[typeof GET_PROFILE_OUTPUT_TYPE];
export type GetTimelineOutput = lexicon.TypeMap[typeof GET_TIMELINE_OUTPUT_TYPE];
export type CreatePostOutput = lexicon.TypeMap[typeof CREATE_POST_OUTPUT_TYPE];
export type GetPostThreadOutput = lexicon.TypeMap[typeof GET_POST_THREAD_OUTPUT_TYPE];

const DEFAULT_BODY_LIMIT = 16n * 1024n * 1024n;
const DEFAULT_PROVENANCE = "neco-atproto-ts-client@1";
const NO_AUTH_OPERATIONS = new Set([
  "com.atproto.server.createSession",
  "com.atproto.server.createAccount",
]);

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

export const CLIENT_SESSION_FAILURE_KINDS = [
  "missing_session",
  "missing_refresh_token",
  "refresh_consumed",
  "session_superseded",
  "refresh_via_recipe_only",
  "status",
  "schema",
  "transport",
] as const;

export type ClientSessionFailureKind = (typeof CLIENT_SESSION_FAILURE_KINDS)[number];

const SESSION_FAILURE_KIND_SET: ReadonlySet<string> = new Set(CLIENT_SESSION_FAILURE_KINDS);

export interface Session {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
}

export interface RestoreSessionInput {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
  readonly refreshToken?: string | null;
}

function sessionToJson(this: Session): Record<string, unknown> {
  return {
    did: this.did,
    handle: this.handle,
    accessJwt: "<redacted>",
  };
}

function sessionInspect(this: Session): string {
  return `Session { did: ${JSON.stringify(this.did)}, handle: ${JSON.stringify(this.handle)}, accessJwt: '<redacted>' }`;
}

function makeRedactedSession(access: AccessSession): Session {
  const normalized: Session = {
    did: access.did,
    handle: access.handle,
    accessJwt: access.accessJwt,
  };
  Object.defineProperty(normalized, "toJSON", { value: sessionToJson, enumerable: false });
  Object.defineProperty(normalized, INSPECT_CUSTOM, { value: sessionInspect, enumerable: false });
  return Object.freeze(normalized);
}

export interface LoginResult {
  readonly client: AtprotoClient;
  readonly session: Session;
}

export class ClientError extends Error {
  public constructor(
    public readonly kind: string,
    message: string,
    public readonly detail: unknown = null,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "ClientError";
  }

  public sessionKind(): ClientSessionFailureKind | null {
    if (SESSION_FAILURE_KIND_SET.has(this.kind)) {
      return this.kind as ClientSessionFailureKind;
    }
    if (this.kind === "xrpc_error") {
      return "status";
    }
    if (this.kind === "response_shape") {
      return "schema";
    }
    return null;
  }
}

export interface AtprotoClientOptions {
  readonly executor?: networkBinding.OperationExecutor | null;
}

function defaultConfiguration(): networkEffect.HostConfiguration {
  return {
    requestBodyLimit: DEFAULT_BODY_LIMIT,
    responseBodyLimit: DEFAULT_BODY_LIMIT,
    cancellation: null,
    monotonicClock: null,
  };
}

function extractContentType(headers: readonly networkEffect.RawHeaderField[]): string {
  const match = headers.find((header) => header.name.toLowerCase() === "content-type");
  return match === undefined ? "" : new TextDecoder().decode(match.value);
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function mapUnknownCauseToSessionKind(causeTag: string): ClientSessionFailureKind {
  if (causeTag === "ServerErrorStatus" || causeTag === "UnexpectedStatus") {
    return "status";
  }
  if (causeTag === "MalformedResponseBody" || causeTag === "InvalidResponseSchema") {
    return "schema";
  }
  return "transport";
}

function parseCreateSessionPayload(value: unknown): {
  readonly access: AccessSession;
  readonly refresh: RefreshState;
} {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ClientError("schema", "createSession response must be an object");
  }
  const rec = value as Record<string, unknown>;
  const did = nonEmptyString(rec.did);
  const handle = nonEmptyString(rec.handle);
  const accessJwt = nonEmptyString(rec.accessJwt);
  if (did === null || handle === null || accessJwt === null) {
    throw new ClientError("schema", "createSession response missing session fields");
  }
  const cred = credentialFromResponseToken(rec.refreshJwt);
  const refresh = cred !== null ? availableRefresh(cred) : unavailableRefresh();
  return {
    access: { did, handle, accessJwt },
    refresh,
  };
}

function redactSessionOutputValue(value: unknown): unknown {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return value;
  }
  const rec = value as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(rec, "refreshJwt")) {
    return value;
  }
  const out: Record<string, unknown> = { ...rec };
  out["refreshJwt"] = "<redacted>";
  return out;
}

let pendingHolder: SessionHolder | null = null;

export class AtprotoClient {
  public readonly endpoint: string;
  readonly #holder: SessionHolder;
  readonly #executor: networkBinding.OperationExecutor | null;

  public constructor(endpoint: string, options: AtprotoClientOptions = {}) {
    const initialHolder = pendingHolder ?? new SessionHolder();
    pendingHolder = null;
    const normalized = endpoint.replace(/\/+$/, "");
    if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
      throw new ClientError("invalid_endpoint", `invalid service endpoint: ${endpoint}`, endpoint);
    }
    this.endpoint = normalized;
    this.#holder = initialHolder;
    this.#executor = options.executor ?? null;
  }

  public get session(): Session | null {
    const state = this.#holder.snapshot();
    if (state.tag === "Absent") {
      return null;
    }
    return makeRedactedSession(state.access);
  }

  #spawnWithHolder(holder: SessionHolder): AtprotoClient {
    try {
      pendingHolder = holder;
      return new AtprotoClient(this.endpoint, { executor: this.#executor });
    } finally {
      pendingHolder = null;
    }
  }

  public restoreSession(saved: RestoreSessionInput): AtprotoClient {
    const did = nonEmptyString(saved.did);
    const handle = nonEmptyString(saved.handle);
    const accessJwt = nonEmptyString(saved.accessJwt);
    if (did === null || handle === null || accessJwt === null) {
      throw new ClientError("request_invalid", "restoreSession requires non-empty did, handle, and accessJwt");
    }
    let refresh: RefreshState;
    if (saved.refreshToken === undefined || saved.refreshToken === null) {
      refresh = unavailableRefresh();
    } else {
      const cred = credentialFromResponseToken(saved.refreshToken);
      if (cred === null) {
        throw new ClientError("request_invalid", "invalid refresh token in restoreSession");
      }
      refresh = availableRefresh(cred);
    }
    return this.#spawnWithHolder(
      new SessionHolder({ did, handle, accessJwt }, refresh),
    );
  }

  public withBearer(did: string, handle: string, accessJwt: string): AtprotoClient {
    return this.#spawnWithHolder(
      new SessionHolder({ did, handle, accessJwt }, unavailableRefresh()),
    );
  }

  public withoutSession(): AtprotoClient {
    return this.#spawnWithHolder(new SessionHolder());
  }

  public async refreshSessionExchange(): Promise<RefreshExchange<LoginResult>> {
    const operation: ExchangeOperation = "com.atproto.server.refreshSession";
    const before = this.#holder.snapshot();
    if (before.tag === "Absent" || before.refresh.tag === "Unavailable") {
      return {
        tag: "NotSent",
        failure: { operation, cause: "MissingCredential" },
      };
    }
    if (before.refresh.tag === "Consumed") {
      return {
        tag: "NotSent",
        failure: { operation, cause: "RefreshConsumed" },
      };
    }
    const credential = before.refresh.credential;
    const prevAccess = before.access;
    const consumeCas = this.#holder.compareAndSet(
      before.revision,
      prevAccess,
      consumedRefresh(),
    );
    if (!consumeCas.ok) {
      throw new ClientError(
        "session_superseded",
        `session superseded before ${operation}`,
        { operation, completedResults: [] },
      );
    }
    const consumedRevision = consumeCas.revision;
    const result = await exchangeRefreshSessionWithExecution(credential, this.#getExecutor());
    if (result.exchange.tag === "Accepted") {
      const payload = result.exchange.value;
      const nextAccess: AccessSession = {
        did: payload.did,
        handle: payload.handle,
        accessJwt: payload.accessJwt,
      };
      const commitCas = this.#holder.compareAndSet(
        consumedRevision,
        nextAccess,
        availableRefresh(payload.refreshCredential),
      );
      if (!commitCas.ok) {
        throw new ClientError(
          "session_superseded",
          `session superseded during ${operation}`,
          { operation, completedResults: [] },
        );
      }
      return {
        tag: "Accepted",
        value: { client: this, session: makeRedactedSession(nextAccess) },
      };
    }
    if (result.exchange.tag === "NotSent") {
      const restoreCas = this.#holder.compareAndSet(
        consumedRevision,
        prevAccess,
        availableRefresh(credential),
      );
      if (!restoreCas.ok) {
        throw new ClientError(
          "session_superseded",
          `session superseded during ${operation} restore`,
          { operation, completedResults: [] },
        );
      }
      return result.exchange;
    }
    return result.exchange;
  }

  public async deleteSessionExchange(): Promise<RefreshExchange<void>> {
    const operation: ExchangeOperation = "com.atproto.server.deleteSession";
    const before = this.#holder.snapshot();
    if (before.tag === "Absent" || before.refresh.tag === "Unavailable") {
      return {
        tag: "NotSent",
        failure: { operation, cause: "MissingCredential" },
      };
    }
    if (before.refresh.tag === "Consumed") {
      return {
        tag: "NotSent",
        failure: { operation, cause: "RefreshConsumed" },
      };
    }
    const credential = before.refresh.credential;
    const prevAccess = before.access;
    const consumeCas = this.#holder.compareAndSet(
      before.revision,
      prevAccess,
      consumedRefresh(),
    );
    if (!consumeCas.ok) {
      throw new ClientError(
        "session_superseded",
        `session superseded before ${operation}`,
        { operation, completedResults: [] },
      );
    }
    const consumedRevision = consumeCas.revision;
    const result = await exchangeDeleteSessionWithExecution(credential, this.#getExecutor());
    if (result.exchange.tag === "Accepted") {
      const clearCas = this.#holder.compareAndSet(
        consumedRevision,
        null,
        unavailableRefresh(),
      );
      if (!clearCas.ok) {
        throw new ClientError(
          "session_superseded",
          `session superseded during ${operation}`,
          { operation, completedResults: [] },
        );
      }
      return result.exchange;
    }
    if (result.exchange.tag === "NotSent") {
      const restoreCas = this.#holder.compareAndSet(
        consumedRevision,
        prevAccess,
        availableRefresh(credential),
      );
      if (!restoreCas.ok) {
        throw new ClientError(
          "session_superseded",
          `session superseded during ${operation} restore`,
          { operation, completedResults: [] },
        );
      }
      return result.exchange;
    }
    return result.exchange;
  }

  #getExecutor(): networkBinding.OperationExecutor {
    if (this.#executor !== null) return this.#executor;
    return new networkBinding.FetchNetworkExecutor(
      this.endpoint,
      DEFAULT_PROVENANCE,
      defaultConfiguration(),
    );
  }

  #currentAccess(): AccessSession | null {
    const state = this.#holder.snapshot();
    return state.tag === "Present" ? state.access : null;
  }

  #authFor(operationId: string, accessOverride: AccessSession | null): networkBinding.DirectAuth {
    if (NO_AUTH_OPERATIONS.has(operationId)) return networkBinding.DirectAuth.none();
    if (adapter.refreshAuthOperations.has(operationId)) {
      throw new ClientError(
        "refresh_via_recipe_only",
        `refresh operation ${operationId} must be executed via recipe or exchange method`,
        operationId,
      );
    }
    const active = accessOverride ?? this.#currentAccess();
    if (active === null) return networkBinding.DirectAuth.none();
    return networkBinding.DirectAuth.bearer(active.accessJwt);
  }

  public async call(
    operationId: string,
    options: {
      readonly params?: unknown;
      readonly body?: unknown;
      readonly contentType?: string | null;
    } = {},
  ): Promise<unknown> {
    return this.#callWithSession(operationId, options, null);
  }

  async #callWithSession(
    operationId: string,
    options: {
      readonly params?: unknown;
      readonly body?: unknown;
      readonly contentType?: string | null;
    },
    accessOverride: AccessSession | null,
  ): Promise<unknown>;
  async #callWithSession<K extends keyof lexicon.TypeMap>(
    operationId: string,
    options: {
      readonly params?: unknown;
      readonly body?: unknown;
      readonly contentType?: string | null;
    },
    accessOverride: AccessSession | null,
    outputTypeId: K,
  ): Promise<lexicon.TypeMap[K]>;
  async #callWithSession<K extends keyof lexicon.TypeMap>(
    operationId: string,
    options: {
      readonly params?: unknown;
      readonly body?: unknown;
      readonly contentType?: string | null;
    },
    accessOverride: AccessSession | null,
    outputTypeId?: K,
  ): Promise<unknown> {
    if (adapter.refreshAuthOperations.has(operationId)) {
      throw new ClientError(
        "refresh_via_recipe_only",
        `refresh operation ${operationId} must be executed via recipe or exchange method`,
        operationId,
      );
    }
    const descriptor = networkBinding.operationDescriptor(operationId);
    if (descriptor === undefined) {
      throw new ClientError("unknown_operation", `unknown AT Protocol operation: ${operationId}`, operationId);
    }
    const auth = this.#authFor(operationId, accessOverride);
    const executor = this.#getExecutor();
    let result: networkBinding.NetworkOperationResult;
    try {
      result = await networkBinding.executeNetworkOperation(
        descriptor,
        options.params === undefined ? {} : options.params,
        auth,
        executor,
        options.body,
        options.contentType ?? null,
      );
    } catch (error) {
      if (error instanceof networkBinding.NetworkOperationFailure) {
        if (error.phase === "status" && error.execution.terminal.outcome.tag === "Response") {
          const response = error.execution.terminal.outcome.response;
          const decoded = wire.decodeError(
            operationId,
            Number(response.status),
            extractContentType(response.headers),
            new Uint8Array(response.body),
          );
          throw new ClientError(
            "xrpc_error",
            `XRPC error for ${operationId} (HTTP ${String(response.status)})`,
            decoded,
            { cause: error },
          );
        }
        throw new ClientError(
          error.phase,
          `request failed for ${operationId}: ${error.phase}`,
          error.detail,
          { cause: error },
        );
      }
      if (error instanceof networkBinding.NetworkBindingError) {
        throw new ClientError(
          "request_invalid",
          `invalid request for ${operationId}: ${error.kind}`,
          error.detail,
          { cause: error },
        );
      }
      throw error;
    }
    const decoded =
      outputTypeId === undefined
        ? wire.decodeOutput(operationId, result.contentType, result.body)
        : wire.decodeOutput(operationId, result.contentType, result.body, outputTypeId);
    if (decoded.kind !== "output") {
      throw new ClientError(
        "response_shape",
        `invalid response for ${operationId}: ${decoded.kind}`,
        decoded,
        { cause: decoded.source },
      );
    }
    return decoded.value;
  }

  async #executeCreateSession(options: {
    readonly params?: unknown;
    readonly body?: unknown;
    readonly contentType?: string | null;
  }): Promise<unknown> {
    try {
      return await this.#callWithSession("com.atproto.server.createSession", options, null);
    } catch (error) {
      if (error instanceof ClientError) {
        if (error.kind === "xrpc_error") {
          const detailKind =
            error.detail !== null && typeof error.detail === "object"
              ? (error.detail as { kind?: unknown }).kind
              : undefined;
          if (detailKind === "declared_error" || detailKind === "unknown_error") {
            throw error;
          }
          throw new ClientError(
            "status",
            "request failed for com.atproto.server.createSession: status",
            error.detail,
            { cause: error },
          );
        }
      }
      throw error;
    }
  }

  public httpDispatcher(): goals.AsyncSiteDispatcher {
    const initial = this.#holder.snapshot();
    let workingRevision = initial.revision;
    let workingAccess: AccessSession | null = initial.tag === "Present" ? initial.access : null;
    let workingRefresh: RefreshState = initial.tag === "Present" ? initial.refresh : unavailableRefresh();

    return async (call: goals.SiteCall): Promise<goals.SiteOutcome> => {
      const params = call.params !== null && call.params.tag !== "Null" ? V.fromExact(call.params) : undefined;
      const body = call.body !== null && call.body.tag !== "Null" ? V.fromExact(call.body) : undefined;
      try {
        if (call.operation === "com.atproto.server.createSession") {
          const value = await this.#executeCreateSession({ params, body });
          const parsed = parseCreateSessionPayload(value);
          const cas = this.#holder.compareAndSet(workingRevision, parsed.access, parsed.refresh);
          if (!cas.ok) {
            throw new ClientError(
              "session_superseded",
              `session superseded during ${call.operation}`,
              { operation: call.operation, completedResults: [] },
            );
          }
          workingRevision = cas.revision;
          workingAccess = parsed.access;
          workingRefresh = parsed.refresh;
          return goals.siteSuccess(redactSessionOutputValue(value));
        }

        if (call.operation === "com.atproto.server.refreshSession") {
          if (workingAccess === null) {
            throw new ClientError("missing_session", `authenticated session required for ${call.operation}`);
          }
          if (workingRefresh.tag === "Unavailable") {
            throw new ClientError("missing_refresh_token", `refresh token required for ${call.operation}`);
          }
          if (workingRefresh.tag === "Consumed") {
            throw new ClientError("refresh_consumed", `refresh token already consumed for ${call.operation}`);
          }
          const credential = workingRefresh.credential;
          const prevAccess = workingAccess;
          const consumeCas = this.#holder.compareAndSet(workingRevision, prevAccess, consumedRefresh());
          if (!consumeCas.ok) {
            throw new ClientError(
              "session_superseded",
              `session superseded before ${call.operation}`,
              { operation: call.operation, completedResults: [] },
            );
          }
          const consumedRevision = consumeCas.revision;
          workingRevision = consumedRevision;
          workingRefresh = consumedRefresh();
          const result = await exchangeRefreshSessionWithExecution(credential, this.#getExecutor(), { params, body });
          if (result.exchange.tag === "Accepted") {
            const payload = result.exchange.value;
            const nextAccess: AccessSession = {
              did: payload.did,
              handle: payload.handle,
              accessJwt: payload.accessJwt,
            };
            const nextRefresh = availableRefresh(payload.refreshCredential);
            const commitCas = this.#holder.compareAndSet(consumedRevision, nextAccess, nextRefresh);
            if (!commitCas.ok) {
              throw new ClientError(
                "session_superseded",
                `session superseded during ${call.operation}`,
                { operation: call.operation, completedResults: [] },
              );
            }
            workingRevision = commitCas.revision;
            workingAccess = nextAccess;
            workingRefresh = nextRefresh;
            const sitePayload: Record<string, unknown> = {
              did: payload.did,
              handle: payload.handle,
              accessJwt: payload.accessJwt,
            };
            sitePayload["refreshJwt"] = "<redacted>";
            return goals.siteSuccess(sitePayload);
          }
          if (result.exchange.tag === "NotSent") {
            const restoreCas = this.#holder.compareAndSet(
              consumedRevision,
              prevAccess,
              availableRefresh(credential),
            );
            if (!restoreCas.ok) {
              throw new ClientError(
                "session_superseded",
                `session superseded during ${call.operation} restore`,
                { operation: call.operation, completedResults: [] },
              );
            }
            workingRevision = restoreCas.revision;
            workingRefresh = availableRefresh(credential);
            throw new ClientError("transport", `request failed for ${call.operation}: transport`, result.exchange.failure);
          }
          if (result.exchange.tag === "Rejected") {
            throw new ClientError(
              "status",
              `request failed for ${call.operation}: HTTP ${String(result.exchange.rejection.status)}`,
              result.exchange.rejection,
            );
          }
          const kind = mapUnknownCauseToSessionKind(result.exchange.failure.cause.tag);
          throw new ClientError(kind, `request failed for ${call.operation}: ${kind}`, result.exchange.failure);
        }

        if (call.operation === "com.atproto.server.deleteSession") {
          if (workingAccess === null) {
            throw new ClientError("missing_session", `authenticated session required for ${call.operation}`);
          }
          if (workingRefresh.tag === "Unavailable") {
            throw new ClientError("missing_refresh_token", `refresh token required for ${call.operation}`);
          }
          if (workingRefresh.tag === "Consumed") {
            throw new ClientError("refresh_consumed", `refresh token already consumed for ${call.operation}`);
          }
          const credential = workingRefresh.credential;
          const prevAccess = workingAccess;
          const consumeCas = this.#holder.compareAndSet(workingRevision, prevAccess, consumedRefresh());
          if (!consumeCas.ok) {
            throw new ClientError(
              "session_superseded",
              `session superseded before ${call.operation}`,
              { operation: call.operation, completedResults: [] },
            );
          }
          const consumedRevision = consumeCas.revision;
          workingRevision = consumedRevision;
          workingRefresh = consumedRefresh();
          const result = await exchangeDeleteSessionWithExecution(credential, this.#getExecutor(), { params, body });
          if (result.exchange.tag === "Accepted") {
            const clearCas = this.#holder.compareAndSet(consumedRevision, null, unavailableRefresh());
            if (!clearCas.ok) {
              throw new ClientError(
                "session_superseded",
                `session superseded during ${call.operation}`,
                { operation: call.operation, completedResults: [] },
              );
            }
            workingRevision = clearCas.revision;
            workingAccess = null;
            workingRefresh = unavailableRefresh();
            return goals.siteSuccess(null);
          }
          if (result.exchange.tag === "NotSent") {
            const restoreCas = this.#holder.compareAndSet(
              consumedRevision,
              prevAccess,
              availableRefresh(credential),
            );
            if (!restoreCas.ok) {
              throw new ClientError(
                "session_superseded",
                `session superseded during ${call.operation} restore`,
                { operation: call.operation, completedResults: [] },
              );
            }
            workingRevision = restoreCas.revision;
            workingRefresh = availableRefresh(credential);
            throw new ClientError("transport", `request failed for ${call.operation}: transport`, result.exchange.failure);
          }
          if (result.exchange.tag === "Rejected") {
            throw new ClientError(
              "status",
              `request failed for ${call.operation}: HTTP ${String(result.exchange.rejection.status)}`,
              result.exchange.rejection,
            );
          }
          const kind = mapUnknownCauseToSessionKind(result.exchange.failure.cause.tag);
          throw new ClientError(kind, `request failed for ${call.operation}: ${kind}`, result.exchange.failure);
        }

        const value = await this.#callWithSession(call.operation, { params, body }, workingAccess);
        return goals.siteSuccess(value);
      } catch (error) {
        if (
          error instanceof ClientError
          && error.kind === "xrpc_error"
          && error.detail !== null
          && typeof error.detail === "object"
          && (error.detail as { kind?: string }).kind === "declared_error"
        ) {
          const declared = error.detail as { error: string; message?: string | null };
          const payload: Record<string, unknown> = { error: declared.error };
          if (typeof declared.message === "string") payload.message = declared.message;
          return goals.siteError(declared.error, payload);
        }
        throw error;
      }
    };
  }

  public async runRecipe(
    recipeId: string,
    inputs: Readonly<Record<string, unknown>>,
  ): Promise<goals.GoalResult> {
    return goals.executeRecipeAsync(recipeId, inputs, this.httpDispatcher());
  }

  public async login(identifier: string, password: string): Promise<LoginResult> {
    const before = this.#holder.snapshot();
    const value = await this.#executeCreateSession({
      body: { identifier, password },
    });
    const parsed = parseCreateSessionPayload(value);
    const cas = this.#holder.compareAndSet(before.revision, parsed.access, parsed.refresh);
    if (!cas.ok) {
      throw new ClientError(
        "session_superseded",
        "session superseded during com.atproto.server.createSession",
        { operation: "com.atproto.server.createSession", completedResults: [] },
      );
    }
    return { client: this, session: makeRedactedSession(parsed.access) };
  }

  public async getProfile(actor: string): Promise<GetProfileOutput> {
    return this.#callWithSession(
      "app.bsky.actor.getProfile",
      { params: { actor } },
      null,
      GET_PROFILE_OUTPUT_TYPE,
    );
  }

  public async getTimeline(
    options: { readonly limit?: number; readonly cursor?: string } = {},
  ): Promise<GetTimelineOutput> {
    const params: Record<string, unknown> = {};
    if (options.limit !== undefined) params.limit = options.limit;
    if (options.cursor !== undefined) params.cursor = options.cursor;
    return this.#callWithSession(
      "app.bsky.feed.getTimeline",
      { params },
      null,
      GET_TIMELINE_OUTPUT_TYPE,
    );
  }

  public async createPost(
    text: string,
    options: { readonly createdAt?: string } = {},
  ): Promise<CreatePostOutput> {
    const active = this.session;
    if (active === null) {
      throw new ClientError("missing_session", "authenticated session required for createPost");
    }
    const createdAt = options.createdAt ?? new Date().toISOString();
    return this.#callWithSession(
      "com.atproto.repo.createRecord",
      {
        body: {
          repo: active.did,
          collection: "app.bsky.feed.post",
          record: {
            $type: "app.bsky.feed.post",
            text,
            createdAt,
          },
        },
      },
      null,
      CREATE_POST_OUTPUT_TYPE,
    );
  }

  public async getPostThread(
    uri: string,
    options: { readonly depth?: number } = {},
  ): Promise<GetPostThreadOutput> {
    const params: Record<string, unknown> = { uri };
    if (options.depth !== undefined) params.depth = options.depth;
    return this.#callWithSession(
      "app.bsky.feed.getPostThread",
      { params },
      null,
      GET_POST_THREAD_OUTPUT_TYPE,
    );
  }
}
