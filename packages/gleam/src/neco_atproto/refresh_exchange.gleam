// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/network_effect as effect
import necoherence/semantic_generation_values as values
import network_binding

pub type ExchangeOperation {
  RefreshSession
  DeleteSession
}

pub fn operation_id(operation: ExchangeOperation) -> String {
  case operation {
    RefreshSession -> "com.atproto.server.refreshSession"
    DeleteSession -> "com.atproto.server.deleteSession"
  }
}

pub type NotSentCause {
  MissingCredential
  RefreshConsumed
  InvalidEndpoint
  InvalidRequest
  UnsupportedUriScheme
  InvalidHostConfiguration
  DeadlineControlUnavailable
  ExecutionStartFailed
  CancelledBeforeSend
  DeadlineBeforeSend
}

pub type NotSentFailure {
  NotSentFailure(operation: ExchangeOperation, cause: NotSentCause)
}

pub type UnknownCause {
  TransportFailed
  TimeoutAfterSend
  CancelledAfterSend
  DeadlineAfterSend
  ServerErrorStatus(status: Int)
  UnexpectedStatus(status: Int)
  ResponseBodyLimitExceeded
  MalformedResponseBody
  InvalidResponseSchema
}

pub type UnknownFailure {
  UnknownFailure(operation: ExchangeOperation, cause: UnknownCause)
}

pub type OAuthErrorName {
  OAuthInvalidRequest
  OAuthInvalidClient
  OAuthInvalidGrant
  OAuthUnauthorizedClient
  OAuthUnsupportedGrantType
  OAuthInvalidScope
  OAuthInvalidToken
  OAuthInvalidDpopProof
  OAuthUseDpopNonce
  OAuthExpiredToken
  OAuthAccountTakedown
  OAuthOther
}

pub fn oauth_error_name_from_wire(name: String) -> Option(OAuthErrorName) {
  case name {
    "" -> None
    "invalid_request" -> Some(OAuthInvalidRequest)
    "invalid_client" -> Some(OAuthInvalidClient)
    "invalid_grant" -> Some(OAuthInvalidGrant)
    "unauthorized_client" -> Some(OAuthUnauthorizedClient)
    "unsupported_grant_type" -> Some(OAuthUnsupportedGrantType)
    "invalid_scope" -> Some(OAuthInvalidScope)
    "invalid_token" -> Some(OAuthInvalidToken)
    "invalid_dpop_proof" -> Some(OAuthInvalidDpopProof)
    "use_dpop_nonce" -> Some(OAuthUseDpopNonce)
    "ExpiredToken" -> Some(OAuthExpiredToken)
    "AccountTakedown" -> Some(OAuthAccountTakedown)
    _ -> Some(OAuthOther)
  }
}

pub fn oauth_error_name_to_string(name: OAuthErrorName) -> String {
  case name {
    OAuthInvalidRequest -> "invalid_request"
    OAuthInvalidClient -> "invalid_client"
    OAuthInvalidGrant -> "invalid_grant"
    OAuthUnauthorizedClient -> "unauthorized_client"
    OAuthUnsupportedGrantType -> "unsupported_grant_type"
    OAuthInvalidScope -> "invalid_scope"
    OAuthInvalidToken -> "invalid_token"
    OAuthInvalidDpopProof -> "invalid_dpop_proof"
    OAuthUseDpopNonce -> "use_dpop_nonce"
    OAuthExpiredToken -> "ExpiredToken"
    OAuthAccountTakedown -> "AccountTakedown"
    OAuthOther -> "other"
  }
}

pub type Rejection {
  Rejection(status: Int, error: Option(OAuthErrorName))
}

pub type RefreshExchange(a) {
  NotSent(NotSentFailure)
  Rejected(Rejection)
  Accepted(a)
  Unknown(UnknownFailure)
}

pub opaque type RefreshCredential {
  RefreshCredential(token: String)
}

pub fn redact_credential(_credential: RefreshCredential) -> String {
  "RefreshCredential(<redacted>)"
}

pub type RefreshSessionPayload {
  RefreshSessionPayload(
    did: String,
    handle: String,
    access_jwt: String,
    refresh_credential: RefreshCredential,
  )
}

pub type RefreshExecutionResult(a) {
  RefreshExecutionResult(
    exchange: RefreshExchange(a),
    execution: Option(network_binding.OperationExecution),
  )
}

pub fn credential_from_session_json(
  payload: json.JsonValue,
) -> Option(RefreshCredential) {
  case payload {
    json.JsonValueObj(fields) ->
      case list.key_find(fields, "refreshJwt") {
        Ok(json.JsonValueStr(token)) -> credential_from_valid_token(token)
        _ -> None
      }
    _ -> None
  }
}

fn credential_from_valid_token(token: String) -> Option(RefreshCredential) {
  let bytes = bit_array.from_string(token)
  case bytes != <<>> && is_valid_token_bytes(bytes) {
    True -> Some(RefreshCredential(token))
    False -> None
  }
}

fn is_valid_token_bytes(bytes: BitArray) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bits>> if byte >= 0x21 && byte <= 0x7E ->
      is_valid_token_bytes(rest)
    _ -> False
  }
}

fn extract_json_error_name(body: BitArray) -> Option(OAuthErrorName) {
  case bit_array.to_string(body) {
    Error(_) -> None
    Ok(text) ->
      case values.parse_wire(text) {
        Ok(json.JsonValueObj(fields)) ->
          case list.key_find(fields, "error") {
            Ok(json.JsonValueStr(name)) -> oauth_error_name_from_wire(name)
            _ -> None
          }
        _ -> None
      }
  }
}

fn has_json_content_type(response: effect.RawHttpResponse) -> Bool {
  let content_types =
    list.filter(response.headers, fn(field) {
      string.lowercase(field.name) == "content-type"
    })
  case content_types {
    [] -> True
    [single] ->
      case bit_array.to_string(single.value) {
        Error(_) -> False
        Ok(text) ->
          case string.split(text, ";") {
            [media, ..] ->
              string.lowercase(string.trim(media)) == "application/json"
            [] -> False
          }
      }
    _ -> False
  }
}

fn find_non_empty_string(
  fields: List(#(String, json.JsonValue)),
  key: String,
) -> Option(String) {
  case list.key_find(fields, key) {
    Ok(json.JsonValueStr(text)) if text != "" -> Some(text)
    _ -> None
  }
}

fn validate_refresh_session_response(
  operation: ExchangeOperation,
  response: effect.RawHttpResponse,
) -> RefreshExchange(RefreshSessionPayload) {
  case has_json_content_type(response) {
    False -> Unknown(UnknownFailure(operation, MalformedResponseBody))
    True ->
      case bit_array.to_string(response.body) {
        Error(_) -> Unknown(UnknownFailure(operation, MalformedResponseBody))
        Ok(text) ->
          case values.parse_wire(text) {
            Error(_) ->
              Unknown(UnknownFailure(operation, MalformedResponseBody))
            Ok(json.JsonValueObj(fields)) -> {
              let did = find_non_empty_string(fields, "did")
              let handle = find_non_empty_string(fields, "handle")
              let access_jwt = find_non_empty_string(fields, "accessJwt")
              let credential =
                credential_from_session_json(json.JsonValueObj(fields))
              case did, handle, access_jwt, credential {
                Some(d), Some(h), Some(a), Some(cred) ->
                  Accepted(RefreshSessionPayload(d, h, a, cred))
                _, _, _, _ ->
                  Unknown(UnknownFailure(operation, InvalidResponseSchema))
              }
            }
            Ok(_) -> Unknown(UnknownFailure(operation, InvalidResponseSchema))
          }
      }
  }
}

fn validate_delete_session_response(
  operation: ExchangeOperation,
  response: effect.RawHttpResponse,
) -> RefreshExchange(Nil) {
  case response.body {
    <<>> -> Accepted(Nil)
    _ -> Unknown(UnknownFailure(operation, InvalidResponseSchema))
  }
}

fn classify_start_failure_cause(
  cause: effect.HostFailure,
) -> Option(NotSentCause) {
  case cause {
    effect.UnsupportedUriScheme -> Some(UnsupportedUriScheme)
    effect.InvalidHostConfiguration -> Some(InvalidHostConfiguration)
    effect.DeadlineControlUnavailable -> Some(DeadlineControlUnavailable)
    effect.ExecutionStartFailed
    | effect.HostRuntimeFailure
    | effect.HostClosed -> Some(ExecutionStartFailed)
    _ -> None
  }
}

fn classify_observed_failure(
  operation: ExchangeOperation,
  cause: effect.HostFailure,
) -> RefreshExchange(a) {
  case cause {
    effect.Timeout(_, _) -> Unknown(UnknownFailure(operation, TimeoutAfterSend))
    effect.ResponseBodyLimitExceeded ->
      Unknown(UnknownFailure(operation, ResponseBodyLimitExceeded))
    effect.MalformedResponse ->
      Unknown(UnknownFailure(operation, MalformedResponseBody))
    _ -> Unknown(UnknownFailure(operation, TransportFailed))
  }
}

fn classify_binding_error(
  operation: ExchangeOperation,
  error: network_binding.NetworkBindingError,
) -> RefreshExchange(a) {
  case error {
    network_binding.InvalidAbsoluteTarget ->
      NotSent(NotSentFailure(operation, InvalidEndpoint))
    network_binding.ReducerRejected(effect.InvalidWireInstruction(_)) ->
      NotSent(NotSentFailure(operation, InvalidRequest))
    network_binding.ReducerRejected(_) ->
      NotSent(NotSentFailure(operation, ExecutionStartFailed))
    network_binding.AdapterUnavailable
    | network_binding.UnexpectedNetworkStep ->
      Unknown(UnknownFailure(operation, TransportFailed))
  }
}

pub fn classify_network_outcome(
  operation: ExchangeOperation,
  outcome: effect.NetworkOutcome,
  started: Bool,
  validate_success: fn(effect.RawHttpResponse) -> RefreshExchange(a),
) -> RefreshExchange(a) {
  case outcome {
    effect.Response(response, _) -> {
      let status = response.status
      case status >= 200 && status < 300 {
        True -> validate_success(response)
        False ->
          case status >= 400 && status < 500 {
            True ->
              Rejected(Rejection(status, extract_json_error_name(response.body)))
            False ->
              case status >= 500 && status < 600 {
                True ->
                  Unknown(UnknownFailure(operation, ServerErrorStatus(status)))
                False ->
                  Unknown(UnknownFailure(operation, UnexpectedStatus(status)))
              }
          }
      }
    }
    effect.Failed(host_failure) ->
      case !started && host_failure.stage == effect.Start {
        True ->
          case classify_start_failure_cause(host_failure.cause) {
            Some(cause) -> NotSent(NotSentFailure(operation, cause))
            None -> classify_observed_failure(operation, host_failure.cause)
          }
        False -> classify_observed_failure(operation, host_failure.cause)
      }
    effect.Cancelled ->
      case started {
        False -> NotSent(NotSentFailure(operation, CancelledBeforeSend))
        True -> Unknown(UnknownFailure(operation, CancelledAfterSend))
      }
    effect.DeadlineExceeded(_, _) ->
      case started {
        False -> NotSent(NotSentFailure(operation, DeadlineBeforeSend))
        True -> Unknown(UnknownFailure(operation, DeadlineAfterSend))
      }
  }
}

fn execute_refresh_operation(
  operation: ExchangeOperation,
  credential: Option(RefreshCredential),
  executor: network_binding.OperationExecutor,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  validate_success: fn(effect.RawHttpResponse) -> RefreshExchange(a),
) -> RefreshExecutionResult(a) {
  case credential {
    None ->
      RefreshExecutionResult(
        NotSent(NotSentFailure(operation, MissingCredential)),
        None,
      )
    Some(RefreshCredential(token)) -> {
      let op_id = operation_id(operation)
      case cached_wire_context(wire.initialize) {
        Error(_) ->
          RefreshExecutionResult(
            NotSent(NotSentFailure(operation, ExecutionStartFailed)),
            None,
          )
        Ok(wire_ctx) ->
          case wire.operation(wire_ctx, op_id) {
            Error(_) ->
              RefreshExecutionResult(
                NotSent(NotSentFailure(operation, InvalidRequest)),
                None,
              )
            Ok(op) -> {
              let params_json = case params {
                Some(json.JsonValueNull) | None -> json.JsonValueObj([])
                Some(value) -> value
              }
              let body_value = case body {
                Some(json.JsonValueNull) | None -> wire.Empty
                Some(value) -> wire.Json(value)
              }
              case wire.encode_request(op, params_json, body_value, None) {
                Error(_) ->
                  RefreshExecutionResult(
                    NotSent(NotSentFailure(operation, InvalidRequest)),
                    None,
                  )
                Ok(req) -> {
                  let full_path = case req.query {
                    "" -> req.path
                    q -> req.path <> "?" <> q
                  }
                  case
                    network_binding.absolute_target(
                      network_binding.endpoint(executor),
                      full_path,
                    )
                  {
                    Error(err) ->
                      RefreshExecutionResult(
                        classify_binding_error(operation, err),
                        None,
                      )
                    Ok(target) -> {
                      let auth_header =
                        effect.RawHeaderField(
                          "Authorization",
                          bit_array.from_string("Bearer " <> token),
                        )
                      let headers = case req.content_type {
                        Some(ct) -> [
                          auth_header,
                          effect.RawHeaderField(
                            "Content-Type",
                            bit_array.from_string(ct),
                          ),
                        ]
                        None -> [auth_header]
                      }
                      let instruction =
                        effect.HttpWireInstruction(
                          req.method,
                          target,
                          headers,
                          req.body,
                        )
                      case
                        network_binding.execute(executor, op_id, instruction)
                      {
                        Error(err) ->
                          RefreshExecutionResult(
                            classify_binding_error(operation, err),
                            None,
                          )
                        Ok(execution) -> {
                          let started =
                            execution.causal_identity.handle
                            != effect.ExecutionHandle("pre-handle")
                          let exchange =
                            classify_network_outcome(
                              operation,
                              execution.terminal.outcome,
                              started,
                              validate_success,
                            )
                          RefreshExecutionResult(exchange, Some(execution))
                        }
                      }
                    }
                  }
                }
              }
            }
          }
      }
    }
  }
}

pub fn exchange_refresh_session_with_execution(
  credential: Option(RefreshCredential),
  executor: network_binding.OperationExecutor,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
) -> RefreshExecutionResult(RefreshSessionPayload) {
  execute_refresh_operation(
    RefreshSession,
    credential,
    executor,
    params,
    body,
    fn(response) { validate_refresh_session_response(RefreshSession, response) },
  )
}

pub fn exchange_delete_session_with_execution(
  credential: Option(RefreshCredential),
  executor: network_binding.OperationExecutor,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
) -> RefreshExecutionResult(Nil) {
  execute_refresh_operation(
    DeleteSession,
    credential,
    executor,
    params,
    body,
    fn(response) { validate_delete_session_response(DeleteSession, response) },
  )
}

pub fn exchange_refresh_session(
  credential: Option(RefreshCredential),
  executor: network_binding.OperationExecutor,
) -> RefreshExchange(RefreshSessionPayload) {
  exchange_refresh_session_with_execution(credential, executor, None, None).exchange
}

pub fn exchange_delete_session(
  credential: Option(RefreshCredential),
  executor: network_binding.OperationExecutor,
) -> RefreshExchange(Nil) {
  exchange_delete_session_with_execution(credential, executor, None, None).exchange
}

@external(erlang, "client_ffi", "cached_wire_context")
fn cached_wire_context(
  init: fn() -> Result(wire.Context, wire.InitializationFailure),
) -> Result(wire.Context, wire.InitializationFailure)
