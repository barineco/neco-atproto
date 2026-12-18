// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import { networkEffect } from "necoherence";
import * as networkBinding from "./network-binding.js";

export type ExchangeOperation =
  | "com.atproto.server.refreshSession"
  | "com.atproto.server.deleteSession";

export type NotSentCause =
  | "MissingCredential"
  | "RefreshConsumed"
  | "InvalidEndpoint"
  | "InvalidRequest"
  | "UnsupportedUriScheme"
  | "InvalidHostConfiguration"
  | "DeadlineControlUnavailable"
  | "ExecutionStartFailed"
  | "NameResolutionFailed"
  | "ConnectionRefused"
  | "ConnectTimeout"
  | "CancelledBeforeSend"
  | "DeadlineBeforeSend";

export interface NotSentFailure {
  readonly operation: ExchangeOperation;
  readonly cause: NotSentCause;
}

export type UnknownCause =
  | { readonly tag: "TransportFailed" }
  | { readonly tag: "TimeoutAfterSend" }
  | { readonly tag: "CancelledAfterSend" }
  | { readonly tag: "DeadlineAfterSend" }
  | { readonly tag: "ServerErrorStatus"; readonly status: number }
  | { readonly tag: "UnexpectedStatus"; readonly status: number }
  | { readonly tag: "ResponseBodyLimitExceeded" }
  | { readonly tag: "MalformedResponseBody" }
  | { readonly tag: "InvalidResponseSchema" };

export interface UnknownFailure {
  readonly operation: ExchangeOperation;
  readonly cause: UnknownCause;
}

export type OAuthErrorName =
  | "invalid_request"
  | "invalid_client"
  | "invalid_grant"
  | "unauthorized_client"
  | "unsupported_grant_type"
  | "invalid_scope"
  | "invalid_token"
  | "invalid_dpop_proof"
  | "use_dpop_nonce"
  | "ExpiredToken"
  | "AccountTakedown"
  | "other";

export interface Rejection {
  readonly status: number;
  readonly error: OAuthErrorName | null;
}

export type RefreshExchange<T> =
  | { readonly tag: "NotSent"; readonly failure: NotSentFailure }
  | { readonly tag: "Rejected"; readonly rejection: Rejection }
  | { readonly tag: "Accepted"; readonly value: T }
  | { readonly tag: "Unknown"; readonly failure: UnknownFailure };

const INSPECT_CUSTOM = Symbol.for("nodejs.util.inspect.custom");

let buildCredential!: (token: string) => RefreshCredential;
let readCredentialToken!: (credential: RefreshCredential) => string;

export class RefreshCredential {
  readonly #token: string;

  private constructor(token: string) {
    this.#token = token;
  }

  static {
    buildCredential = (token: string): RefreshCredential => new RefreshCredential(token);
    readCredentialToken = (credential: RefreshCredential): string => credential.#token;
  }

  public toString(): string {
    return "RefreshCredential(<redacted>)";
  }

  public toJSON(): string {
    return "<redacted>";
  }

  public [INSPECT_CUSTOM](): string {
    return "RefreshCredential(<redacted>)";
  }
}

export interface RefreshSessionPayload {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
  readonly refreshCredential: RefreshCredential;
}

export interface RefreshExecutionResult<T> {
  readonly exchange: RefreshExchange<T>;
  readonly execution: networkBinding.OperationExecution | null;
}

export function credentialFromResponseToken(token: unknown): RefreshCredential | null {
  if (typeof token !== "string" || token.length === 0) {
    return null;
  }
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      return null;
    }
  }
  return buildCredential(token);
}

function oauthErrorNameFromWire(name: unknown): OAuthErrorName | null {
  if (typeof name !== "string" || name.length === 0) {
    return null;
  }
  switch (name) {
    case "invalid_request":
    case "invalid_client":
    case "invalid_grant":
    case "unauthorized_client":
    case "unsupported_grant_type":
    case "invalid_scope":
    case "invalid_token":
    case "invalid_dpop_proof":
    case "use_dpop_nonce":
    case "ExpiredToken":
    case "AccountTakedown":
      return name;
    default:
      return "other";
  }
}

function extractJsonErrorName(body: Uint8Array): OAuthErrorName | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  return oauthErrorNameFromWire((parsed as Record<string, unknown>).error);
}

function hasJsonContentType(response: networkEffect.RawHttpResponse): boolean {
  const contentTypeHeaders = response.headers.filter(
    (field) => field.name.toLowerCase() === "content-type",
  );
  if (contentTypeHeaders.length === 0) {
    return true;
  }
  if (contentTypeHeaders.length !== 1) {
    return false;
  }
  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(contentTypeHeaders[0]!.value);
    const media = decoded.split(";")[0]?.trim().toLowerCase();
    return media === "application/json";
  } catch {
    return false;
  }
}

function nonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function validateRefreshSessionResponse(
  operation: ExchangeOperation,
  response: networkEffect.RawHttpResponse,
): RefreshExchange<RefreshSessionPayload> {
  if (!hasJsonContentType(response)) {
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "MalformedResponseBody" } },
    };
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(response.body);
  } catch {
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "MalformedResponseBody" } },
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "MalformedResponseBody" } },
    };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "InvalidResponseSchema" } },
    };
  }
  const rec = parsed as Record<string, unknown>;
  const did = nonEmptyString(rec.did);
  const handle = nonEmptyString(rec.handle);
  const accessJwt = nonEmptyString(rec.accessJwt);
  const refreshCredential = credentialFromResponseToken(rec.refreshJwt);
  if (did === null || handle === null || accessJwt === null || refreshCredential === null) {
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "InvalidResponseSchema" } },
    };
  }
  return {
    tag: "Accepted",
    value: { did, handle, accessJwt, refreshCredential },
  };
}

function validateDeleteSessionResponse(
  operation: ExchangeOperation,
  response: networkEffect.RawHttpResponse,
): RefreshExchange<void> {
  if (response.body.length === 0) {
    return { tag: "Accepted", value: undefined };
  }
  return {
    tag: "Unknown",
    failure: { operation, cause: { tag: "InvalidResponseSchema" } },
  };
}

function classifyStartFailureCause(cause: networkEffect.HostFailure): NotSentCause | null {
  switch (cause.tag) {
    case "UnsupportedUriScheme":
      return "UnsupportedUriScheme";
    case "InvalidHostConfiguration":
      return "InvalidHostConfiguration";
    case "DeadlineControlUnavailable":
      return "DeadlineControlUnavailable";
    case "ExecutionStartFailed":
      return "ExecutionStartFailed";
    case "HostRuntimeFailure":
      return "ExecutionStartFailed";
    default:
      return null;
  }
}

export function classifyNetworkOutcome<T>(
  operation: ExchangeOperation,
  outcome: networkEffect.NetworkOutcome,
  started: boolean,
  validateSuccess: (response: networkEffect.RawHttpResponse) => RefreshExchange<T>,
): RefreshExchange<T> {
  if (outcome.tag === "Response") {
    const status = Number(outcome.response.status);
    if (!Number.isInteger(status) || status < 100 || status > 999) {
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "MalformedResponseBody" } },
      };
    }
    if (status >= 200 && status < 300) {
      return validateSuccess(outcome.response);
    }
    if (status >= 400 && status < 500) {
      return {
        tag: "Rejected",
        rejection: {
          status,
          error: extractJsonErrorName(outcome.response.body),
        },
      };
    }
    if (status >= 500 && status < 600) {
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "ServerErrorStatus", status } },
      };
    }
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "UnexpectedStatus", status } },
    };
  }
  if (outcome.tag === "Failed") {
    const failure = outcome.failure;
    if (failure.stage === "Start") {
      if (!started) {
        const startCause = classifyStartFailureCause(failure.cause);
        if (startCause !== null) {
          return {
            tag: "NotSent",
            failure: { operation, cause: startCause },
          };
        }
      }
      if (failure.cause.tag === "NameResolutionFailed") {
        return {
          tag: "NotSent",
          failure: { operation, cause: "NameResolutionFailed" },
        };
      }
      if (failure.cause.tag === "ConnectionFailed") {
        return {
          tag: "NotSent",
          failure: { operation, cause: "ConnectionRefused" },
        };
      }
      if (failure.cause.tag === "Timeout" && failure.cause.cause === "LibraryReported") {
        return {
          tag: "NotSent",
          failure: { operation, cause: "ConnectTimeout" },
        };
      }
      if (failure.cause.tag === "Timeout") {
        return {
          tag: "Unknown",
          failure: { operation, cause: { tag: "TimeoutAfterSend" } },
        };
      }
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "TransportFailed" } },
      };
    }
    if (failure.cause.tag === "Timeout") {
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "TimeoutAfterSend" } },
      };
    }
    if (failure.cause.tag === "ResponseBodyLimitExceeded") {
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "ResponseBodyLimitExceeded" } },
      };
    }
    if (failure.cause.tag === "MalformedResponse") {
      return {
        tag: "Unknown",
        failure: { operation, cause: { tag: "MalformedResponseBody" } },
      };
    }
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "TransportFailed" } },
    };
  }
  if (outcome.tag === "Cancelled") {
    if (!started) {
      return {
        tag: "NotSent",
        failure: { operation, cause: "CancelledBeforeSend" },
      };
    }
    return {
      tag: "Unknown",
      failure: { operation, cause: { tag: "CancelledAfterSend" } },
    };
  }
  if (!started) {
    return {
      tag: "NotSent",
      failure: { operation, cause: "DeadlineBeforeSend" },
    };
  }
  return {
    tag: "Unknown",
    failure: { operation, cause: { tag: "DeadlineAfterSend" } },
  };
}

function classifyExecution<T>(
  operation: ExchangeOperation,
  execution: networkBinding.OperationExecution,
  validateSuccess: (response: networkEffect.RawHttpResponse) => RefreshExchange<T>,
): RefreshExchange<T> {
  const started = execution.causalIdentity.handle !== null;
  return classifyNetworkOutcome(operation, execution.terminal.outcome, started, validateSuccess);
}

function classifyBindingError<T>(
  operation: ExchangeOperation,
  error: networkBinding.NetworkBindingError,
): RefreshExchange<T> {
  if (error.kind === "InvalidAbsoluteTarget") {
    return {
      tag: "NotSent",
      failure: { operation, cause: "InvalidEndpoint" },
    };
  }
  if (error.kind === "InvalidRequest") {
    return {
      tag: "NotSent",
      failure: { operation, cause: "InvalidRequest" },
    };
  }
  if (error.kind === "ReducerRejected") {
    const detail = error.detail as { tag?: string } | null | undefined;
    if (detail?.tag === "InvalidWireInstruction") {
      return {
        tag: "NotSent",
        failure: { operation, cause: "InvalidRequest" },
      };
    }
    return {
      tag: "NotSent",
      failure: { operation, cause: "ExecutionStartFailed" },
    };
  }
  return {
    tag: "Unknown",
    failure: { operation, cause: { tag: "TransportFailed" } },
  };
}

export async function executeRefreshOperation<T>(
  operation: ExchangeOperation,
  credential: RefreshCredential | null | undefined,
  executor: networkBinding.OperationExecutor,
  validateSuccess: (response: networkEffect.RawHttpResponse) => RefreshExchange<T>,
  options: {
    readonly params?: unknown;
    readonly body?: unknown;
    readonly contentType?: string | null;
  } = {},
): Promise<RefreshExecutionResult<T>> {
  if (credential === null || credential === undefined) {
    return {
      exchange: {
        tag: "NotSent",
        failure: { operation, cause: "MissingCredential" },
      },
      execution: null,
    };
  }
  const descriptor = networkBinding.operationDescriptor(operation);
  if (descriptor === undefined) {
    return {
      exchange: {
        tag: "NotSent",
        failure: { operation, cause: "InvalidRequest" },
      },
      execution: null,
    };
  }
  const auth = networkBinding.DirectAuth.bearer(readCredentialToken(credential));
  try {
    const result = await networkBinding.executeNetworkOperation(
      descriptor,
      options.params === undefined ? {} : options.params,
      auth,
      executor,
      options.body,
      options.contentType ?? null,
    );
    return {
      exchange: classifyExecution(operation, result.execution, validateSuccess),
      execution: result.execution,
    };
  } catch (error) {
    if (error instanceof networkBinding.NetworkOperationFailure) {
      return {
        exchange: classifyExecution(operation, error.execution, validateSuccess),
        execution: error.execution,
      };
    }
    if (error instanceof networkBinding.NetworkBindingError) {
      return {
        exchange: classifyBindingError(operation, error),
        execution: null,
      };
    }
    throw error;
  }
}

export async function exchangeRefreshSessionWithExecution(
  credential: RefreshCredential | null | undefined,
  executor: networkBinding.OperationExecutor,
  options: {
    readonly params?: unknown;
    readonly body?: unknown;
    readonly contentType?: string | null;
  } = {},
): Promise<RefreshExecutionResult<RefreshSessionPayload>> {
  return executeRefreshOperation(
    "com.atproto.server.refreshSession",
    credential,
    executor,
    (response) => validateRefreshSessionResponse("com.atproto.server.refreshSession", response),
    options,
  );
}

export async function exchangeDeleteSessionWithExecution(
  credential: RefreshCredential | null | undefined,
  executor: networkBinding.OperationExecutor,
  options: {
    readonly params?: unknown;
    readonly body?: unknown;
    readonly contentType?: string | null;
  } = {},
): Promise<RefreshExecutionResult<void>> {
  return executeRefreshOperation(
    "com.atproto.server.deleteSession",
    credential,
    executor,
    (response) => validateDeleteSessionResponse("com.atproto.server.deleteSession", response),
    options,
  );
}

export async function exchangeRefreshSession(
  credential: RefreshCredential | null | undefined,
  executor: networkBinding.OperationExecutor,
): Promise<RefreshExchange<RefreshSessionPayload>> {
  const result = await exchangeRefreshSessionWithExecution(credential, executor);
  return result.exchange;
}

export async function exchangeDeleteSession(
  credential: RefreshCredential | null | undefined,
  executor: networkBinding.OperationExecutor,
): Promise<RefreshExchange<void>> {
  const result = await exchangeDeleteSessionWithExecution(credential, executor);
  return result.exchange;
}
