import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import neco_atproto/goals
import neco_atproto/lexicon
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
    refresh_jwt: Option(String),
  )
}

pub type ClientError {
  InvalidEndpoint(String)
  InitializationError(wire.InitializationFailure)
  WireError(wire.WireFailure)
  MissingSession(String)
  TransportError(network_binding.NetworkBindingError)
  NonResponseOutcome(effect.NetworkOutcome)
  XrpcError(Int, wire.XrpcFailure)
  ResponseShape(String)
}

pub opaque type Client {
  Client(
    endpoint: String,
    session: Option(Session),
    executor: Option(network_binding.OperationExecutor),
  )
}

pub fn new(endpoint: String) -> Result(Client, ClientError) {
  let normalized = trim_trailing_slashes(endpoint)
  case
    string.starts_with(normalized, "http://")
    || string.starts_with(normalized, "https://")
  {
    True -> Ok(Client(normalized, None, None))
    False -> Error(InvalidEndpoint(endpoint))
  }
}

pub fn with_executor(
  client: Client,
  executor: network_binding.OperationExecutor,
) -> Client {
  Client(client.endpoint, client.session, Some(executor))
}

pub fn endpoint(client: Client) -> String {
  client.endpoint
}

pub fn session(client: Client) -> Option(Session) {
  client.session
}

pub fn with_session(client: Client, session: Session) -> Client {
  Client(client.endpoint, Some(session), client.executor)
}

pub fn with_bearer(
  client: Client,
  did: String,
  handle: String,
  access_jwt: String,
) -> Client {
  with_session(client, Session(did, handle, access_jwt, None))
}

pub fn without_session(client: Client) -> Client {
  Client(client.endpoint, None, client.executor)
}

pub fn call(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
) -> Result(Option(json.JsonValue), ClientError) {
  call_with_override(client, operation_id, params, body, client.session)
}

fn execute_raw(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  active_session: Option(Session),
) -> Result(#(wire.Context, wire.WireOperation, effect.RawHttpResponse), ClientError) {
  use wire_ctx <- result.try(
    result.map_error(cached_wire_context(wire.initialize), InitializationError),
  )
  use op <- result.try(
    result.map_error(wire.operation(wire_ctx, operation_id), WireError),
  )
  let params_json = case params {
    Some(json.JsonValueNull) | None -> json.JsonValueObj([])
    Some(value) -> value
  }
  let body_value = case body {
    Some(json.JsonValueNull) | None -> wire.Empty
    Some(value) -> wire.Json(value)
  }
  use req <- result.try(
    result.map_error(
      wire.encode_request(op, params_json, body_value, None),
      WireError,
    ),
  )
  let full_path = case req.query {
    "" -> req.path
    q -> req.path <> "?" <> q
  }
  use target <- result.try(
    result.map_error(
      network_binding.absolute_target(client.endpoint, full_path),
      TransportError,
    ),
  )
  let auth_headers = auth_headers_for(operation_id, active_session)
  let headers = case req.content_type {
    Some(ct) ->
      list.append(auth_headers, [
        effect.RawHeaderField("Content-Type", bit_array.from_string(ct)),
      ])
    None -> auth_headers
  }
  let instruction =
    effect.HttpWireInstruction(req.method, target, headers, req.body)
  let executor = case client.executor {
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
  use execution <- result.try(
    result.map_error(
      network_binding.execute(executor, operation_id, instruction),
      TransportError,
    ),
  )
  case execution.terminal.outcome {
    effect.Response(response, _) -> {
      let content_type = find_content_type(response.headers)
      case response.status >= 200 && response.status < 300 {
        False -> {
          use decoded_err <- result.try(
            result.map_error(
              wire.decode_error(op, response.status, content_type, response.body),
              WireError,
            ),
          )
          Error(XrpcError(response.status, decoded_err))
        }
        True -> Ok(#(wire_ctx, op, response))
      }
    }
    other -> Error(NonResponseOutcome(other))
  }
}

fn call_with_override(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  active_session: Option(Session),
) -> Result(Option(json.JsonValue), ClientError) {
  use #(_wire_ctx, op, response) <- result.try(execute_raw(
    client,
    operation_id,
    params,
    body,
    active_session,
  ))
  let content_type = find_content_type(response.headers)
  use decoded <- result.try(
    result.map_error(
      wire.decode_output(op, content_type, response.body),
      WireError,
    ),
  )
  case decoded {
    wire.Empty -> Ok(None)
    wire.Json(value) -> Ok(Some(value))
    wire.Bytes(_) ->
      Error(ResponseShape("expected JSON or empty response body"))
  }
}

fn call_typed(
  client: Client,
  operation_id: String,
  params: Option(json.JsonValue),
  body: Option(json.JsonValue),
  decoder: fn(lexicon.Context, String) -> Result(a, lexicon.ValueFailure),
) -> Result(a, ClientError) {
  use #(wire_ctx, _op, response) <- result.try(execute_raw(
    client,
    operation_id,
    params,
    body,
    client.session,
  ))
  use text <- result.try(
    result.replace_error(
      bit_array.to_string(response.body),
      ResponseShape("response body is not valid UTF-8"),
    ),
  )
  decoder(wire.codec_context(wire_ctx), text)
  |> result.map_error(fn(cause) {
    WireError(wire.ValueFailure(operation_id, "output", cause))
  })
}

pub fn run_recipe(
  client: Client,
  recipe_id: String,
  inputs: List(#(String, json.JsonValue)),
) -> goals.GoalResult {
  use cell <- with_cell(client.session)
  goals.execute_recipe(recipe_id, inputs, fn(site_call) {
    let current = cell_get(cell)
    case
      call_with_override(
        client,
        site_call.operation,
        site_call.params,
        site_call.body,
        current,
      )
    {
      Ok(value) -> {
        case site_call.operation, value {
          "com.atproto.server.createSession", Some(payload) ->
            case parse_session(payload) {
              Ok(next) -> cell_set(cell, Some(next))
              Error(_) -> Nil
            }
          _, _ -> Nil
        }
        goals.site_success(value)
      }
      Error(XrpcError(_, wire.DeclaredError(_, err_name, message))) -> {
        let fields = case message {
          Some(msg) -> [
            #("error", json.JsonValueStr(err_name)),
            #("message", json.JsonValueStr(msg)),
          ]
          None -> [#("error", json.JsonValueStr(err_name))]
        }
        goals.site_error(err_name, json.JsonValueObj(fields))
      }
      Error(err) ->
        goals.site_error(
          "ClientError",
          json.JsonValueObj([
            #("error", json.JsonValueStr("ClientError")),
            #("message", json.JsonValueStr(client_error_summary(err))),
          ]),
        )
    }
  })
}

fn client_error_summary(err: ClientError) -> String {
  case err {
    InvalidEndpoint(_) -> "invalid_endpoint"
    InitializationError(_) -> "initialization_error"
    WireError(_) -> "wire_error"
    MissingSession(_) -> "missing_session"
    TransportError(_) -> "transport_error"
    NonResponseOutcome(_) -> "non_response_outcome"
    XrpcError(status, _) -> "xrpc_error_" <> int_to_string(status)
    ResponseShape(detail) -> detail
  }
}

fn int_to_string(value: Int) -> String {
  string.inspect(value)
}

pub fn login(
  client: Client,
  identifier: String,
  password: String,
) -> Result(#(Client, Session), ClientError) {
  let body =
    json.JsonValueObj([
      #("identifier", json.JsonValueStr(identifier)),
      #("password", json.JsonValueStr(password)),
    ])
  use response <- result.try(call(
    client,
    "com.atproto.server.createSession",
    None,
    Some(body),
  ))
  case response {
    Some(payload) -> {
      use parsed <- result.try(parse_session(payload))
      Ok(#(with_session(client, parsed), parsed))
    }
    None -> Error(ResponseShape("missing createSession payload"))
  }
}

pub fn get_profile(
  client: Client,
  actor: String,
) -> Result(lexicon.AppBskyActorGetProfileDefsMainOutputSchema, ClientError) {
  let params = json.JsonValueObj([#("actor", json.JsonValueStr(actor))])
  call_typed(
    client,
    "app.bsky.actor.getProfile",
    Some(params),
    None,
    lexicon.decode_appbskyactorgetprofiledefsmainoutputschema,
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
  call_typed(
    client,
    "app.bsky.feed.getTimeline",
    Some(json.JsonValueObj(fields)),
    None,
    lexicon.decode_appbskyfeedgettimelinedefsmainoutputschema,
  )
}

pub fn create_post(
  client: Client,
  text: String,
  created_at: Option(String),
) -> Result(lexicon.ComAtprotoRepoCreateRecordDefsMainOutputSchema, ClientError) {
  case client.session {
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
      call_typed(
        client,
        "com.atproto.repo.createRecord",
        None,
        Some(body),
        lexicon.decode_comatprotorepocreaterecorddefsmainoutputschema,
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
  call_typed(
    client,
    "app.bsky.feed.getPostThread",
    Some(json.JsonValueObj(fields)),
    None,
    lexicon.decode_appbskyfeedgetpostthreaddefsmainoutputschema,
  )
}

fn auth_headers_for(
  operation_id: String,
  active_session: Option(Session),
) -> List(effect.RawHeaderField) {
  case
    operation_id == "com.atproto.server.createSession"
    || operation_id == "com.atproto.server.createAccount"
  {
    True -> []
    False ->
      case active_session {
        None -> []
        Some(active) -> {
          let token = case
            operation_id == "com.atproto.server.refreshSession",
            active.refresh_jwt
          {
            True, Some(refresh) -> refresh
            _, _ -> active.access_jwt
          }
          [
            effect.RawHeaderField(
              "Authorization",
              bit_array.from_string("Bearer " <> token),
            ),
          ]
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

fn parse_session(value: json.JsonValue) -> Result(Session, ClientError) {
  case value {
    json.JsonValueObj(fields) -> {
      let did = find_string(fields, "did")
      let handle = find_string(fields, "handle")
      let access = find_string(fields, "accessJwt")
      let refresh = find_string(fields, "refreshJwt")
      case did, handle, access {
        Some(d), Some(h), Some(a) -> Ok(Session(d, h, a, refresh))
        _, _, _ ->
          Error(ResponseShape("createSession response missing session fields"))
      }
    }
    _ -> Error(ResponseShape("createSession response must be an object"))
  }
}

fn find_string(
  fields: List(#(String, json.JsonValue)),
  key: String,
) -> Option(String) {
  case list.key_find(fields, key) {
    Ok(json.JsonValueStr(text)) -> Some(text)
    _ -> None
  }
}

fn trim_trailing_slashes(value: String) -> String {
  case string.ends_with(value, "/") {
    True -> trim_trailing_slashes(string.drop_end(value, 1))
    False -> value
  }
}

type Cell

@external(erlang, "client_ffi", "utc_rfc3339_now")
fn utc_rfc3339_now() -> String

@external(erlang, "client_ffi", "with_cell")
fn with_cell(initial: Option(Session), fun: fn(Cell) -> a) -> a

@external(erlang, "client_ffi", "cell_get")
fn cell_get(cell: Cell) -> Option(Session)

@external(erlang, "client_ffi", "cell_set")
fn cell_set(cell: Cell, value: Option(Session)) -> Nil

@external(erlang, "client_ffi", "cached_wire_context")
fn cached_wire_context(
  init: fn() -> Result(wire.Context, wire.InitializationFailure),
) -> Result(wire.Context, wire.InitializationFailure)
