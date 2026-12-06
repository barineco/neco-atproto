import { networkEffect, semanticValues as V } from "necoherence";
import * as adapter from "./adapter.js";
import * as goals from "./goals.js";
import type * as lexicon from "./lexicon.js";
import * as networkBinding from "./network-binding.js";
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
const REFRESH_OPERATIONS = new Set(["com.atproto.server.refreshSession"]);

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

export interface Session {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
  readonly refreshJwt?: string | null;
}

function sessionToJson(this: Session): Record<string, unknown> {
  return {
    did: this.did,
    handle: this.handle,
    accessJwt: "<redacted>",
    refreshJwt: this.refreshJwt ? "<redacted>" : null,
  };
}

function sessionInspect(this: Session): string {
  return `Session { did: ${JSON.stringify(this.did)}, handle: ${JSON.stringify(this.handle)}, accessJwt: '<redacted>', refreshJwt: ${this.refreshJwt ? "'<redacted>'" : "null"} }`;
}

function makeRedactedSession(session: Session): Session {
  const normalized: Session = {
    did: session.did,
    handle: session.handle,
    accessJwt: session.accessJwt,
    refreshJwt: session.refreshJwt ?? null,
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
}

export interface AtprotoClientOptions {
  readonly session?: Session | null;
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

export class AtprotoClient {
  public readonly endpoint: string;
  public readonly session: Session | null;
  readonly #executor: networkBinding.OperationExecutor | null;

  public constructor(endpoint: string, options: AtprotoClientOptions = {}) {
    const normalized = endpoint.replace(/\/+$/, "");
    if (!normalized.startsWith("http://") && !normalized.startsWith("https://")) {
      throw new ClientError("invalid_endpoint", `invalid service endpoint: ${endpoint}`, endpoint);
    }
    this.endpoint = normalized;
    this.session = options.session ? makeRedactedSession(options.session) : null;
    this.#executor = options.executor ?? null;
  }

  public withSession(session: Session): AtprotoClient {
    return new AtprotoClient(this.endpoint, { session: makeRedactedSession(session), executor: this.#executor });
  }

  public withBearer(did: string, handle: string, accessJwt: string): AtprotoClient {
    return this.withSession({ did, handle, accessJwt, refreshJwt: null });
  }

  public withoutSession(): AtprotoClient {
    return new AtprotoClient(this.endpoint, { session: null, executor: this.#executor });
  }

  #getExecutor(): networkBinding.OperationExecutor {
    if (this.#executor !== null) return this.#executor;
    return new networkBinding.FetchNetworkExecutor(
      this.endpoint,
      DEFAULT_PROVENANCE,
      defaultConfiguration(),
    );
  }

  #authFor(operationId: string, sessionOverride: Session | null): networkBinding.DirectAuth {
    if (NO_AUTH_OPERATIONS.has(operationId)) return networkBinding.DirectAuth.none();
    const active = sessionOverride ?? this.session;
    if (active === null) return networkBinding.DirectAuth.none();
    if (REFRESH_OPERATIONS.has(operationId) && active.refreshJwt) {
      return networkBinding.DirectAuth.bearer(active.refreshJwt);
    }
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
    sessionOverride: Session | null,
  ): Promise<unknown> {
    const descriptor = networkBinding.operationDescriptor(operationId);
    if (descriptor === undefined) {
      throw new ClientError("unknown_operation", `unknown AT Protocol operation: ${operationId}`, operationId);
    }
    const auth = this.#authFor(operationId, sessionOverride);
    const executor = this.#getExecutor();
    try {
      const result = await networkBinding.executeNetworkOperation(
        descriptor,
        options.params === undefined ? {} : options.params,
        auth,
        executor,
        options.body,
        options.contentType ?? null,
      );
      return result.value;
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
  }

  public httpDispatcher(): goals.AsyncSiteDispatcher {
    let activeSession: Session | null = this.session;
    return async (call: goals.SiteCall): Promise<goals.SiteOutcome> => {
      const params = call.params !== null && call.params.tag !== "Null" ? V.fromExact(call.params) : undefined;
      const body = call.body !== null && call.body.tag !== "Null" ? V.fromExact(call.body) : undefined;
      try {
        const value = await this.#callWithSession(call.operation, { params, body }, activeSession);
        if (
          call.operation === "com.atproto.server.createSession"
          && value !== null
          && typeof value === "object"
        ) {
          const rec = value as Record<string, unknown>;
          if (
            typeof rec.did === "string"
            && typeof rec.handle === "string"
            && typeof rec.accessJwt === "string"
          ) {
            activeSession = {
              did: rec.did,
              handle: rec.handle,
              accessJwt: rec.accessJwt,
              refreshJwt: typeof rec.refreshJwt === "string" ? rec.refreshJwt : null,
            };
          }
        }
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
    const value = await this.call("com.atproto.server.createSession", {
      body: { identifier, password },
    });
    if (value === null || typeof value !== "object") {
      throw new ClientError("response_shape", "createSession response must be an object", value);
    }
    const rec = value as Record<string, unknown>;
    if (
      typeof rec.did !== "string"
      || typeof rec.handle !== "string"
      || typeof rec.accessJwt !== "string"
    ) {
      throw new ClientError("response_shape", "createSession response missing session fields", value);
    }
    const session = makeRedactedSession({
      did: rec.did,
      handle: rec.handle,
      accessJwt: rec.accessJwt,
      refreshJwt: typeof rec.refreshJwt === "string" ? rec.refreshJwt : null,
    });
    return { client: this.withSession(session), session };
  }

  async #callTyped<K extends keyof lexicon.TypeMap>(
    operationId: string,
    typeId: K,
    options: {
      readonly params?: unknown;
      readonly body?: unknown;
      readonly contentType?: string | null;
    } = {},
  ): Promise<lexicon.TypeMap[K]> {
    const descriptor = networkBinding.operationDescriptor(operationId);
    if (descriptor === undefined) {
      throw new ClientError("unknown_operation", `unknown AT Protocol operation: ${operationId}`, operationId);
    }
    const encoded = wire.encodeRequest(
      descriptor.descriptor_id,
      options.params === undefined ? {} : options.params,
      options.body,
      options.contentType ?? null,
    );
    if (encoded.kind === "failure") {
      throw new ClientError("request_invalid", `invalid request for ${operationId}: InvalidRequest`, encoded);
    }
    const encoder = new TextEncoder();
    const path = encoded.query.length > 0 ? `${encoded.path}?${encoded.query}` : encoded.path;
    const auth = this.#authFor(operationId, null);
    const headers: networkEffect.RawHeaderField[] = [...auth.headers()];
    if (encoded.content_type !== null) {
      headers.push({ name: "Content-Type", value: encoder.encode(encoded.content_type) });
    }
    if (descriptor.output.encoding !== null) {
      headers.push({ name: "Accept", value: encoder.encode(descriptor.output.encoding) });
    }
    const executor = this.#getExecutor();
    const instruction: networkEffect.HttpWireInstruction = {
      method: encoded.method,
      target: networkBinding.absoluteTarget(executor.endpoint, path),
      headers,
      body: encoded.body,
    };
    let execution: networkBinding.OperationExecution;
    try {
      execution = await executor.execute(descriptor.descriptor_id, instruction);
    } catch (error) {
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
    const outcome = execution.terminal.outcome;
    if (outcome.tag !== "Response") {
      throw new ClientError(
        "transport",
        `request failed for ${operationId}: transport`,
        outcome,
        { cause: outcome },
      );
    }
    const response = outcome.response;
    const responseBody = new Uint8Array(response.body);
    if (response.status < 200n || response.status >= 300n) {
      const decoded = wire.decodeError(
        operationId,
        Number(response.status),
        extractContentType(response.headers),
        responseBody,
      );
      throw new ClientError(
        "xrpc_error",
        `XRPC error for ${operationId} (HTTP ${String(response.status)})`,
        decoded,
        { cause: decoded },
      );
    }
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(responseBody);
    } catch (error) {
      throw new ClientError(
        "response_shape",
        `response body for ${operationId} is not valid UTF-8`,
        error,
        { cause: error },
      );
    }
    try {
      return adapter.lexiconRuntime.decodeWithDefaults(typeId, text);
    } catch (error) {
      if (
        error instanceof V.SemanticValueError
        || error instanceof V.SemanticEvidenceError
        || error instanceof SyntaxError
      ) {
        throw new ClientError(
          "response_shape",
          `invalid typed response for ${operationId}: ${error.message}`,
          error,
          { cause: error },
        );
      }
      throw new ClientError(
        "response_shape",
        `invalid typed response for ${operationId}`,
        error,
        { cause: error },
      );
    }
  }

  public async getProfile(actor: string): Promise<GetProfileOutput> {
    return this.#callTyped("app.bsky.actor.getProfile", GET_PROFILE_OUTPUT_TYPE, {
      params: { actor },
    });
  }

  public async getTimeline(
    options: { readonly limit?: number; readonly cursor?: string } = {},
  ): Promise<GetTimelineOutput> {
    const params: Record<string, unknown> = {};
    if (options.limit !== undefined) params.limit = options.limit;
    if (options.cursor !== undefined) params.cursor = options.cursor;
    return this.#callTyped("app.bsky.feed.getTimeline", GET_TIMELINE_OUTPUT_TYPE, { params });
  }

  public async createPost(
    text: string,
    options: { readonly createdAt?: string } = {},
  ): Promise<CreatePostOutput> {
    if (this.session === null) {
      throw new ClientError("missing_session", "authenticated session required for createPost");
    }
    const createdAt = options.createdAt ?? new Date().toISOString();
    return this.#callTyped("com.atproto.repo.createRecord", CREATE_POST_OUTPUT_TYPE, {
      body: {
        repo: this.session.did,
        collection: "app.bsky.feed.post",
        record: {
          $type: "app.bsky.feed.post",
          text,
          createdAt,
        },
      },
    });
  }

  public async getPostThread(
    uri: string,
    options: { readonly depth?: number } = {},
  ): Promise<GetPostThreadOutput> {
    const params: Record<string, unknown> = { uri };
    if (options.depth !== undefined) params.depth = options.depth;
    return this.#callTyped("app.bsky.feed.getPostThread", GET_POST_THREAD_OUTPUT_TYPE, { params });
  }
}
