import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import neco_atproto/adapter
import neco_atproto/goals
import neco_atproto/lexicon
import neco_atproto/refresh_exchange
import neco_atproto/session_state
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/network_effect as effect
import network_binding

const default_body_limit = 16_777_216

const default_provenance = "neco-atproto-gleam-client@1"

pub type Session {
  Session(
    did: String,
    handle: String,
    access_jwt: String,
    refresh_credential: Option(refresh_exchange.RefreshCredential),
  )
}

pub type SavedSession {
  SavedSession(
    did: String,
    handle: String,
    access_jwt: String,
    refresh_token: Option(String),
  )
}

pub type SessionFailureKind {
  KindMissingSession
  KindMissingRefreshToken
  KindRefreshConsumed
  KindSessionSuperseded
  KindRefreshViaRecipeOnly
  KindSessionHolderStopped
  KindStatus
  KindSchema
  KindTransport
}

pub fn all_session_failure_kinds() -> List(SessionFailureKind) {
  [
    KindMissingSession,
    KindMissingRefreshToken,
    KindRefreshConsumed,
    KindSessionSuperseded,
    KindRefreshViaRecipeOnly,
    KindSessionHolderStopped,
    KindStatus,
    KindSchema,
    KindTransport,
  ]
}

pub fn session_failure_kind_to_string(kind: SessionFailureKind) -> String {
  case kind {
    KindMissingSession -> "missing_session"
    KindMissingRefreshToken -> "missing_refresh_token"
    KindRefreshConsumed -> "refresh_consumed"
    KindSessionSuperseded -> "session_superseded"
    KindRefreshViaRecipeOnly -> "refresh_via_recipe_only"
    KindSessionHolderStopped -> "session_holder_stopped"
    KindStatus -> "status"
    KindSchema -> "schema"
    KindTransport -> "transport"
  }
}

pub type ClientError {
  InvalidEndpoint(String)
  InitializationError(wire.InitializationFailure)
  WireError(wire.WireFailure)
  MissingSession(String)
  MissingRefreshToken(String)
  RefreshConsumed(String)
  SessionSuperseded(
    operation: String,
    completed_result: Option(goals.GoalResult),
  )
  RefreshViaRecipeOnly(String)
  SessionHolderStopped
  TransportError(network_binding.NetworkBindingError)
  NonResponseOutcome(effect.NetworkOutcome)
  XrpcError(Int, wire.XrpcFailure)
  ResponseShape(operation: String, detail: String)
}

pub fn session_kind(err: ClientError) -> Option(SessionFailureKind) {
  case err {
    MissingSession(_) -> Some(KindMissingSession)
    MissingRefreshToken(_) -> Some(KindMissingRefreshToken)
    RefreshConsumed(_) -> Some(KindRefreshConsumed)
    SessionSuperseded(_, _) -> Some(KindSessionSuperseded)
    RefreshViaRecipeOnly(_) -> Some(KindRefreshViaRecipeOnly)
    SessionHolderStopped -> Some(KindSessionHolderStopped)
    XrpcError(_, _) -> Some(KindStatus)
    ResponseShape(_, _) -> Some(KindSchema)
    WireError(wire.ValueFailure(_, "output", _))
    | WireError(wire.CodecFailure(_, "output", _))
    | WireError(wire.InvalidWire(_, "output", _)) -> Some(KindSchema)
    TransportError(_) | NonResponseOutcome(_) -> Some(KindTransport)
    InvalidEndpoint(_) | InitializationError(_) | WireError(_) -> None
  }
}

/// Client for AT Protocol XRPC operations and goal recipes.
/// Copies of a client share the same holder process, so authentication state
/// updates are visible through every copy.
pub opaque type Client {
  Client(
    endpoint: String,
    holder: session_state.SessionHolder,
    executor: Option(network_binding.OperationExecutor),
  )
}

pub fn new(endpoint: String) -> Result(Client, ClientError) {
  let normalized = trim_trailing_slashes(endpoint)
  case
    string.starts_with(normalized, "http://")
    || string.starts_with(normalized, "https://")
  {
    True ->
      Ok(Client(normalized, session_state.start(session_state.Absent(0)), None))
    False -> Error(InvalidEndpoint(endpoint))
  }
}

pub fn with_executor(
  client: Client,
  executor: network_binding.OperationExecutor,
) -> Client {
  Client(client.endpoint, client.holder, Some(executor))
}

pub fn endpoint(client: Client) -> String {
  client.endpoint
}

pub fn session(client: Client) -> Result(Option(Session), ClientError) {
  use state <- result.try(get_holder_state(client.holder))
  case state {
    session_state.Absent(_) -> Ok(None)
    session_state.Present(_, _, access) ->
      Ok(Some(Session(access.did, access.handle, access.access_jwt, None)))
  }
}

pub fn restore_session(client: Client, saved: SavedSession) -> Client {
  let refresh = case saved.refresh_token {
    Some(token) ->
      case
        refresh_exchange.credential_from_session_json(
          json.JsonValueObj([#("refreshJwt", json.JsonValueStr(token))]),
        )
      {
        Some(cred) -> session_state.Available(cred)
        None -> session_state.Unavailable
      }
    None -> session_state.Unavailable
  }
  let access =
    session_state.AccessView(saved.did, saved.handle, saved.access_jwt)
  let holder = session_state.start(session_state.Present(1, refresh, access))
  Client(client.endpoint, holder, client.executor)
}

pub fn with_bearer(
  client: Client,
  did: String,
  handle: String,
  access_jwt: String,
) -> Client {
  let access = session_state.AccessView(did, handle, access_jwt)
  let holder =
    session_state.start(session_state.Present(
      1,
      session_state.Unavailable,
      access,
    ))
  Client(client.endpoint, holder, client.executor)
}

pub fn without_session(client: Client) -> Client {
  let holder = session_state.start(session_state.Absent(0))
  Client(client.endpoint, holder, client.executor)
}

pub fn close(client: Client) -> Nil {
  session_state.stop(client.holder)
}

pub fn current_holder_state(
  client: Client,
) -> Result(session_state.HolderState, ClientError) {
  get_holder_state(client.holder)
}

fn get_holder_state(
  holder: session_state.SessionHolder,
) -> Result(session_state.HolderState, ClientError) {
  session_state.get(holder)
  |> result.replace_error(SessionHolderStopped)
}

fn cas_holder(
  holder: session_state.SessionHolder,
  expected_revision: Int,
  next: session_state.NextState,
  operation_id: String,
) -> Result(session_state.HolderState, ClientError) {
  case session_state.compare_and_set(holder, expected_revision, next) {
    Error(session_state.HolderStopped) -> Error(SessionHolderStopped)
    Ok(Error(Nil)) -> Error(SessionSuperseded(operation_id, None))
    Ok(Ok(updated)) -> Ok(updated)
  }
}

pub fn call(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
) -> Result(Option(json.JsonValue), ClientError) {
  case list.contains(adapter.refresh_auth_operations, operation_id) {
    True -> Error(RefreshViaRecipeOnly(operation_id))
    False -> {
      use active_state <- result.try(get_holder_state(client.holder))
      call_with_state(client, operation_id, params, body, active_state)
    }
  }
}

pub fn refresh_session_exchange(
  client: Client,
) -> Result(refresh_exchange.RefreshExchange(Session), ClientError) {
  let op = refresh_exchange.RefreshSession
  let op_id = refresh_exchange.operation_id(op)
  case session_state.consume_for_refresh(client.holder, None) {
    Error(session_state.HolderStopped) -> Error(SessionHolderStopped)
    Ok(session_state.ConsumeMissingSession)
    | Ok(session_state.ConsumeMissingRefreshToken) ->
      Ok(
        refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
          op,
          refresh_exchange.MissingCredential,
        )),
      )
    Ok(session_state.ConsumeAlreadyConsumed) ->
      Ok(
        refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
          op,
          refresh_exchange.RefreshConsumed,
        )),
      )
    Ok(session_state.ConsumeSuperseded) -> Error(SessionSuperseded(op_id, None))
    Ok(session_state.ConsumeGranted(consumed_rev, cred, access)) -> {
      let executor = default_or_custom_executor(client)
      let result =
        refresh_exchange.exchange_refresh_session_with_execution(
          Some(cred),
          executor,
          None,
          None,
        )
      case result.exchange {
        refresh_exchange.Accepted(payload) -> {
          let next_access =
            session_state.AccessView(
              payload.did,
              payload.handle,
              payload.access_jwt,
            )
          let next_refresh = session_state.Available(payload.refresh_credential)
          use _updated <- result.try(cas_holder(
            client.holder,
            consumed_rev,
            session_state.NextPresent(next_refresh, next_access),
            op_id,
          ))
          Ok(
            refresh_exchange.Accepted(Session(
              payload.did,
              payload.handle,
              payload.access_jwt,
              None,
            )),
          )
        }
        refresh_exchange.NotSent(failure) -> {
          use _restored <- result.try(cas_holder(
            client.holder,
            consumed_rev,
            session_state.NextPresent(session_state.Available(cred), access),
            op_id,
          ))
          Ok(refresh_exchange.NotSent(failure))
        }
        refresh_exchange.Rejected(rejection) ->
          Ok(refresh_exchange.Rejected(rejection))
        refresh_exchange.Unknown(failure) ->
          Ok(refresh_exchange.Unknown(failure))
      }
    }
  }
}

pub fn delete_session_exchange(
  client: Client,
) -> Result(refresh_exchange.RefreshExchange(Nil), ClientError) {
  let op = refresh_exchange.DeleteSession
  let op_id = refresh_exchange.operation_id(op)
  case session_state.consume_for_refresh(client.holder, None) {
    Error(session_state.HolderStopped) -> Error(SessionHolderStopped)
    Ok(session_state.ConsumeMissingSession)
    | Ok(session_state.ConsumeMissingRefreshToken) ->
      Ok(
        refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
          op,
          refresh_exchange.MissingCredential,
        )),
      )
    Ok(session_state.ConsumeAlreadyConsumed) ->
      Ok(
        refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
          op,
          refresh_exchange.RefreshConsumed,
        )),
      )
    Ok(session_state.ConsumeSuperseded) -> Error(SessionSuperseded(op_id, None))
    Ok(session_state.ConsumeGranted(consumed_rev, cred, access)) -> {
      let executor = default_or_custom_executor(client)
      let result =
        refresh_exchange.exchange_delete_session_with_execution(
          Some(cred),
          executor,
          None,
          None,
        )
      case result.exchange {
        refresh_exchange.Accepted(Nil) -> {
          use _updated <- result.try(cas_holder(
            client.holder,
            consumed_rev,
            session_state.NextAbsent,
            op_id,
          ))
          Ok(refresh_exchange.Accepted(Nil))
        }
        refresh_exchange.NotSent(failure) -> {
          use _restored <- result.try(cas_holder(
            client.holder,
            consumed_rev,
            session_state.NextPresent(session_state.Available(cred), access),
            op_id,
          ))
          Ok(refresh_exchange.NotSent(failure))
        }
        refresh_exchange.Rejected(rejection) ->
          Ok(refresh_exchange.Rejected(rejection))
        refresh_exchange.Unknown(failure) ->
          Ok(refresh_exchange.Unknown(failure))
      }
    }
  }
}

fn default_or_custom_executor(
  client: Client,
) -> network_binding.OperationExecutor {
  case client.executor {
    Some(custom) -> custom
    None ->
      network_binding.http_executor(
        client.endpoint,
        default_provenance,
        effect.HostConfiguration(
          default_body_limit,
          default_body_limit,
          None,
          None,
        ),
      )
  }
}

fn execute_raw(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  active_state: session_state.HolderState,
) -> Result(
  #(wire.Context, wire.WireOperation, effect.RawHttpResponse),
  ClientError,
) {
  case list.contains(adapter.refresh_auth_operations, operation_id) {
    True -> Error(RefreshViaRecipeOnly(operation_id))
    False -> {
      use wire_ctx <- result.try(result.map_error(
        cached_wire_context(wire.initialize),
        InitializationError,
      ))
      use op <- result.try(result.map_error(
        wire.operation(wire_ctx, operation_id),
        WireError,
      ))
      let params_json = case params {
        Some(json.JsonValueNull) | None -> json.JsonValueObj([])
        Some(value) -> value
      }
      let body_value = case body {
        Some(json.JsonValueNull) | None -> wire.Empty
        Some(value) -> wire.Json(value)
      }
      use req <- result.try(result.map_error(
        wire.encode_request(op, params_json, body_value, None),
        WireError,
      ))
      let full_path = case req.query {
        "" -> req.path
        q -> req.path <> "?" <> q
      }
      use target <- result.try(result.map_error(
        network_binding.absolute_target(client.endpoint, full_path),
        TransportError,
      ))
      use auth_headers <- result.try(auth_headers_for(
        operation_id,
        active_state,
      ))
      let headers = case req.content_type {
        Some(ct) ->
          list.append(auth_headers, [
            effect.RawHeaderField("Content-Type", bit_array.from_string(ct)),
          ])
        None -> auth_headers
      }
      let instruction =
        effect.HttpWireInstruction(req.method, target, headers, req.body)
      let executor = default_or_custom_executor(client)
      use execution <- result.try(result.map_error(
        network_binding.execute(executor, operation_id, instruction),
        TransportError,
      ))
      case execution.terminal.outcome {
        effect.Response(response, _) -> {
          let content_type = find_content_type(response.headers)
          case response.status >= 200 && response.status < 300 {
            False -> {
              use decoded_err <- result.try(result.map_error(
                wire.decode_error(
                  op,
                  response.status,
                  content_type,
                  response.body,
                ),
                WireError,
              ))
              Error(XrpcError(response.status, decoded_err))
            }
            True -> Ok(#(wire_ctx, op, response))
          }
        }
        other -> Error(NonResponseOutcome(other))
      }
    }
  }
}

fn call_with_state_projected(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  active_state: session_state.HolderState,
  project: fn(wire.WireOperation, String, BitArray) -> Result(a, ClientError),
) -> Result(a, ClientError) {
  use #(_wire_ctx, op, response) <- result.try(execute_raw(
    client,
    operation_id,
    params,
    body,
    active_state,
  ))
  let content_type = find_content_type(response.headers)
  project(op, content_type, response.body)
}

fn call_with_state(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  active_state: session_state.HolderState,
) -> Result(Option(json.JsonValue), ClientError) {
  call_with_state_projected(
    client,
    operation_id,
    params,
    body,
    active_state,
    fn(op, content_type, raw_body) {
      use decoded <- result.try(result.map_error(
        wire.decode_output(op, content_type, raw_body),
        WireError,
      ))
      case decoded {
        wire.Empty -> Ok(None)
        wire.Json(value) -> Ok(Some(value))
        wire.Bytes(_) ->
          Error(ResponseShape(
            operation_id,
            "expected JSON or empty response body",
          ))
      }
    },
  )
}

fn call_with_projection(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  from_value: wire.TypedDecoder(a),
) -> Result(a, ClientError) {
  case list.contains(adapter.refresh_auth_operations, operation_id) {
    True -> Error(RefreshViaRecipeOnly(operation_id))
    False -> {
      use active_state <- result.try(get_holder_state(client.holder))
      call_with_state_projected(
        client,
        operation_id,
        params,
        body,
        active_state,
        fn(op, content_type, raw_body) {
          wire.decode_output_typed(op, content_type, raw_body, from_value)
          |> result.map_error(WireError)
        },
      )
    }
  }
}

pub fn run_recipe(
  client: Client,
  recipe_id: String,
  inputs: List(#(String, json.JsonValue)),
) -> Result(goals.GoalResult, ClientError) {
  use initial_state <- result.try(get_holder_state(client.holder))
  case
    goals.execute_recipe_with_state(
      recipe_id,
      inputs,
      initial_state,
      fn(work_state, site_call) {
        dispatch_recipe_site(client, work_state, site_call)
      },
    )
  {
    Ok(result_val) -> Ok(result_val)
    Error(#(SessionSuperseded(op, _), completed)) ->
      Error(SessionSuperseded(op, completed))
    Error(#(err, _completed)) -> Error(err)
  }
}

pub fn dispatch_recipe_site(
  client: Client,
  work_state: session_state.HolderState,
  site_call: goals.SiteCall,
) -> Result(#(session_state.HolderState, goals.SiteOutcome), ClientError) {
  case list.contains(adapter.refresh_auth_operations, site_call.operation) {
    True -> dispatch_refresh_site(client, work_state, site_call)
    False -> {
      case
        call_with_state(
          client,
          site_call.operation,
          site_call.params,
          site_call.body,
          work_state,
        )
      {
        Ok(value) ->
          case site_call.operation, value {
            "com.atproto.server.createSession", Some(payload) -> {
              use #(refresh, access) <- result.try(parse_session(payload))
              let expected_rev = session_state.state_revision(work_state)
              use updated_state <- result.try(cas_holder(
                client.holder,
                expected_rev,
                session_state.NextPresent(refresh, access),
                site_call.operation,
              ))
              Ok(#(
                updated_state,
                goals.site_success(Some(redact_refresh_jwt_in_json(payload))),
              ))
            }
            "com.atproto.server.createSession", None ->
              Error(ResponseShape(
                site_call.operation,
                "missing createSession payload",
              ))
            _, _ -> Ok(#(work_state, goals.site_success(value)))
          }
        Error(XrpcError(_, wire.DeclaredError(_, err_name, message))) -> {
          let fields = case message {
            Some(msg) -> [
              #("error", json.JsonValueStr(err_name)),
              #("message", json.JsonValueStr(msg)),
            ]
            None -> [#("error", json.JsonValueStr(err_name))]
          }
          Ok(#(
            work_state,
            goals.site_error(err_name, json.JsonValueObj(fields)),
          ))
        }
        Error(err) -> Error(err)
      }
    }
  }
}

fn dispatch_refresh_site(
  client: Client,
  work_state: session_state.HolderState,
  site_call: goals.SiteCall,
) -> Result(#(session_state.HolderState, goals.SiteOutcome), ClientError) {
  let op_id = site_call.operation
  let expected_rev = session_state.state_revision(work_state)
  case session_state.consume_for_refresh(client.holder, Some(expected_rev)) {
    Error(session_state.HolderStopped) -> Error(SessionHolderStopped)
    Ok(session_state.ConsumeMissingSession) -> Error(MissingSession(op_id))
    Ok(session_state.ConsumeMissingRefreshToken) ->
      Error(MissingRefreshToken(op_id))
    Ok(session_state.ConsumeAlreadyConsumed) -> Error(RefreshConsumed(op_id))
    Ok(session_state.ConsumeSuperseded) -> Error(SessionSuperseded(op_id, None))
    Ok(session_state.ConsumeGranted(consumed_rev, cred, access)) -> {
      let consumed_state =
        session_state.Present(consumed_rev, session_state.Consumed, access)
      let executor = default_or_custom_executor(client)
      case op_id == "com.atproto.server.deleteSession" {
        True -> {
          let res =
            refresh_exchange.exchange_delete_session_with_execution(
              Some(cred),
              executor,
              site_call.params,
              site_call.body,
            )
          case res.exchange {
            refresh_exchange.Accepted(Nil) -> {
              use next_state <- result.try(cas_holder(
                client.holder,
                consumed_rev,
                session_state.NextAbsent,
                op_id,
              ))
              Ok(#(next_state, goals.site_success(None)))
            }
            refresh_exchange.NotSent(failure) -> {
              use _restored <- result.try(cas_holder(
                client.holder,
                consumed_rev,
                session_state.NextPresent(session_state.Available(cred), access),
                op_id,
              ))
              Error(error_from_not_sent(op_id, failure))
            }
            refresh_exchange.Rejected(rejection) ->
              handle_rejected_site(
                op_id,
                consumed_state,
                res.execution,
                rejection,
              )
            refresh_exchange.Unknown(failure) ->
              Error(error_from_unknown(op_id, failure))
          }
        }
        False -> {
          let res =
            refresh_exchange.exchange_refresh_session_with_execution(
              Some(cred),
              executor,
              site_call.params,
              site_call.body,
            )
          case res.exchange {
            refresh_exchange.Accepted(payload) -> {
              let next_access =
                session_state.AccessView(
                  payload.did,
                  payload.handle,
                  payload.access_jwt,
                )
              let next_refresh =
                session_state.Available(payload.refresh_credential)
              use next_state <- result.try(cas_holder(
                client.holder,
                consumed_rev,
                session_state.NextPresent(next_refresh, next_access),
                op_id,
              ))
              let out_json =
                json.JsonValueObj([
                  #("did", json.JsonValueStr(payload.did)),
                  #("handle", json.JsonValueStr(payload.handle)),
                  #("accessJwt", json.JsonValueStr(payload.access_jwt)),
                  #("refreshJwt", json.JsonValueStr("<redacted>")),
                ])
              Ok(#(next_state, goals.site_success(Some(out_json))))
            }
            refresh_exchange.NotSent(failure) -> {
              use _restored <- result.try(cas_holder(
                client.holder,
                consumed_rev,
                session_state.NextPresent(session_state.Available(cred), access),
                op_id,
              ))
              Error(error_from_not_sent(op_id, failure))
            }
            refresh_exchange.Rejected(rejection) ->
              handle_rejected_site(
                op_id,
                consumed_state,
                res.execution,
                rejection,
              )
            refresh_exchange.Unknown(failure) ->
              Error(error_from_unknown(op_id, failure))
          }
        }
      }
    }
  }
}

fn handle_rejected_site(
  op_id: String,
  consumed_state: session_state.HolderState,
  execution: Option(network_binding.OperationExecution),
  rejection: refresh_exchange.Rejection,
) -> Result(#(session_state.HolderState, goals.SiteOutcome), ClientError) {
  case execution {
    Some(exec) ->
      case exec.terminal.outcome {
        effect.Response(response, _) ->
          case cached_wire_context(wire.initialize) {
            Ok(wire_ctx) ->
              case wire.operation(wire_ctx, op_id) {
                Ok(op) -> {
                  let ct = find_content_type(response.headers)
                  case
                    wire.decode_error(op, response.status, ct, response.body)
                  {
                    Ok(wire.DeclaredError(_, err_name, message)) -> {
                      let fields = case message {
                        Some(msg) -> [
                          #("error", json.JsonValueStr(err_name)),
                          #("message", json.JsonValueStr(msg)),
                        ]
                        None -> [#("error", json.JsonValueStr(err_name))]
                      }
                      Ok(#(
                        consumed_state,
                        goals.site_error(err_name, json.JsonValueObj(fields)),
                      ))
                    }
                    Ok(other_xrpc) ->
                      Error(XrpcError(response.status, other_xrpc))
                    Error(wire_err) -> Error(WireError(wire_err))
                  }
                }
                Error(wire_err) -> Error(WireError(wire_err))
              }
            Error(init_err) -> Error(InitializationError(init_err))
          }
        other -> Error(NonResponseOutcome(other))
      }
    None ->
      Error(XrpcError(
        rejection.status,
        wire.NonJsonFailure(op_id, rejection.status, <<>>, ""),
      ))
  }
}

fn error_from_not_sent(
  op_id: String,
  failure: refresh_exchange.NotSentFailure,
) -> ClientError {
  case failure.cause {
    refresh_exchange.MissingCredential -> MissingRefreshToken(op_id)
    refresh_exchange.RefreshConsumed -> RefreshConsumed(op_id)
    refresh_exchange.InvalidEndpoint ->
      TransportError(network_binding.InvalidAbsoluteTarget)
    _ -> TransportError(network_binding.AdapterUnavailable)
  }
}

fn error_from_unknown(
  op_id: String,
  failure: refresh_exchange.UnknownFailure,
) -> ClientError {
  case failure.cause {
    refresh_exchange.ServerErrorStatus(status)
    | refresh_exchange.UnexpectedStatus(status) ->
      XrpcError(status, wire.NonJsonFailure(op_id, status, <<>>, ""))
    refresh_exchange.MalformedResponseBody
    | refresh_exchange.InvalidResponseSchema ->
      ResponseShape(op_id, "invalid refresh response")
    _ -> TransportError(network_binding.AdapterUnavailable)
  }
}

fn redact_refresh_jwt_in_json(value: json.JsonValue) -> json.JsonValue {
  case value {
    json.JsonValueObj(fields) ->
      json.JsonValueObj(
        list.map(fields, fn(entry) {
          case entry.0 == "refreshJwt" {
            True -> #(entry.0, json.JsonValueStr("<redacted>"))
            False -> entry
          }
        }),
      )
    other -> other
  }
}

pub fn client_error_summary(err: ClientError) -> String {
  case err {
    InvalidEndpoint(_) -> "invalid_endpoint"
    InitializationError(_) -> "initialization_error"
    WireError(_) -> "wire_error"
    MissingSession(_) -> "missing_session"
    MissingRefreshToken(_) -> "missing_refresh_token"
    RefreshConsumed(_) -> "refresh_consumed"
    SessionSuperseded(_, _) -> "session_superseded"
    RefreshViaRecipeOnly(_) -> "refresh_via_recipe_only"
    SessionHolderStopped -> "session_holder_stopped"
    TransportError(_) -> "transport_error"
    NonResponseOutcome(_) -> "non_response_outcome"
    XrpcError(status, _) -> "xrpc_error_" <> int_to_string(status)
    ResponseShape(_, detail) -> detail
  }
}

fn int_to_string(value: Int) -> String {
  string.inspect(value)
}

pub fn login(
  client: Client,
  identifier: String,
  password: String,
) -> Result(Session, ClientError) {
  use before <- result.try(get_holder_state(client.holder))
  let before_rev = session_state.state_revision(before)
  let body =
    json.JsonValueObj([
      #("identifier", json.JsonValueStr(identifier)),
      #("password", json.JsonValueStr(password)),
    ])
  use response <- result.try(call_with_state(
    client,
    "com.atproto.server.createSession",
    None,
    Some(body),
    session_state.Absent(0),
  ))
  case response {
    Some(payload) -> {
      use #(refresh, access) <- result.try(parse_session(payload))
      use _updated <- result.try(cas_holder(
        client.holder,
        before_rev,
        session_state.NextPresent(refresh, access),
        "com.atproto.server.createSession",
      ))
      Ok(Session(access.did, access.handle, access.access_jwt, None))
    }
    None ->
      Error(ResponseShape(
        "com.atproto.server.createSession",
        "missing createSession payload",
      ))
  }
}

pub fn get_profile(
  client: Client,
  actor: String,
) -> Result(lexicon.AppBskyActorGetProfileDefsMainOutputSchema, ClientError) {
  let params = json.JsonValueObj([#("actor", json.JsonValueStr(actor))])
  call_with_projection(
    client,
    "app.bsky.actor.getProfile",
    Some(params),
    None,
    lexicon.from_value_appbskyactorgetprofiledefsmainoutputschema,
  )
}

pub fn get_timeline(
  client: Client,
  limit: Option(Int),
  cursor: Option(String),
) -> Result(lexicon.AppBskyFeedGetTimelineDefsMainOutputSchema, ClientError) {
  let fields = []
  let fields = case limit {
    Some(n) -> list.append(fields, [#("limit", json.JsonValueNum(n))])
    None -> fields
  }
  let fields = case cursor {
    Some(c) -> list.append(fields, [#("cursor", json.JsonValueStr(c))])
    None -> fields
  }
  call_with_projection(
    client,
    "app.bsky.feed.getTimeline",
    Some(json.JsonValueObj(fields)),
    None,
    lexicon.from_value_appbskyfeedgettimelinedefsmainoutputschema,
  )
}

pub fn create_post(
  client: Client,
  text: String,
  created_at: Option(String),
) -> Result(lexicon.ComAtprotoRepoCreateRecordDefsMainOutputSchema, ClientError) {
  use current_session <- result.try(session(client))
  case current_session {
    None -> Error(MissingSession("com.atproto.repo.createRecord"))
    Some(active) -> {
      let timestamp = case created_at {
        Some(value) -> value
        None -> utc_rfc3339_now()
      }
      let record =
        json.JsonValueObj([
          #("$type", json.JsonValueStr("app.bsky.feed.post")),
          #("text", json.JsonValueStr(text)),
          #("createdAt", json.JsonValueStr(timestamp)),
        ])
      let body =
        json.JsonValueObj([
          #("repo", json.JsonValueStr(active.did)),
          #("collection", json.JsonValueStr("app.bsky.feed.post")),
          #("record", record),
        ])
      call_with_projection(
        client,
        "com.atproto.repo.createRecord",
        None,
        Some(body),
        lexicon.from_value_comatprotorepocreaterecorddefsmainoutputschema,
      )
    }
  }
}

pub fn get_post_thread(
  client: Client,
  uri: String,
  depth: Option(Int),
) -> Result(lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchema, ClientError) {
  let fields = [#("uri", json.JsonValueStr(uri))]
  let fields = case depth {
    Some(d) -> list.append(fields, [#("depth", json.JsonValueNum(d))])
    None -> fields
  }
  call_with_projection(
    client,
    "app.bsky.feed.getPostThread",
    Some(json.JsonValueObj(fields)),
    None,
    lexicon.from_value_appbskyfeedgetpostthreaddefsmainoutputschema,
  )
}

fn auth_headers_for(
  operation_id: String,
  active_state: session_state.HolderState,
) -> Result(List(effect.RawHeaderField), ClientError) {
  case
    operation_id == "com.atproto.server.createSession"
    || operation_id == "com.atproto.server.createAccount"
  {
    True -> Ok([])
    False ->
      case list.contains(adapter.refresh_auth_operations, operation_id) {
        True -> Error(RefreshViaRecipeOnly(operation_id))
        False ->
          case active_state {
            session_state.Absent(_) -> Ok([])
            session_state.Present(_, _, access) ->
              Ok([
                effect.RawHeaderField(
                  "Authorization",
                  bit_array.from_string("Bearer " <> access.access_jwt),
                ),
              ])
          }
      }
  }
}

fn find_content_type(headers: List(effect.RawHeaderField)) -> String {
  case headers {
    [] -> ""
    [head, ..rest] ->
      case string.lowercase(head.name) == "content-type" {
        True ->
          case bit_array.to_string(head.value) {
            Ok(text) -> text
            Error(_) -> ""
          }
        False -> find_content_type(rest)
      }
  }
}

fn parse_session(
  value: json.JsonValue,
) -> Result(
  #(session_state.RefreshState, session_state.AccessView),
  ClientError,
) {
  case value {
    json.JsonValueObj(fields) -> {
      let did = find_non_empty_string(fields, "did")
      let handle = find_non_empty_string(fields, "handle")
      let access = find_non_empty_string(fields, "accessJwt")
      let refresh = case refresh_exchange.credential_from_session_json(value) {
        Some(cred) -> session_state.Available(cred)
        None -> session_state.Unavailable
      }
      case did, handle, access {
        Some(d), Some(h), Some(a) ->
          Ok(#(refresh, session_state.AccessView(d, h, a)))
        _, _, _ ->
          Error(ResponseShape(
            "com.atproto.server.createSession",
            "createSession response missing session fields",
          ))
      }
    }
    _ ->
      Error(ResponseShape(
        "com.atproto.server.createSession",
        "createSession response must be an object",
      ))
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

fn trim_trailing_slashes(value: String) -> String {
  case string.ends_with(value, "/") {
    True -> trim_trailing_slashes(string.drop_end(value, 1))
    False -> value
  }
}

@external(erlang, "client_ffi", "utc_rfc3339_now")
fn utc_rfc3339_now() -> String

@external(erlang, "client_ffi", "cached_wire_context")
fn cached_wire_context(
  init: fn() -> Result(wire.Context, wire.InitializationFailure),
) -> Result(wire.Context, wire.InitializationFailure)
