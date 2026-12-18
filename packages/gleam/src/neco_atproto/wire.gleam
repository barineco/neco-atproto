import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import neco_atproto/adapter
import neco_atproto/drisl
import neco_atproto/lexicon
import necoherence/exact_json as json
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_generation_values as values
import necoherence/semantic_signatures as signatures
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

pub type ResponseKind {
  ContentType
  Utf8
  Syntax
  Schema
}

pub fn response_kind_to_string(kind: ResponseKind) -> String {
  case kind {
    ContentType -> "content_type"
    Utf8 -> "utf8"
    Syntax -> "syntax"
    Schema -> "schema"
  }
}

pub fn response_kind(failure: WireFailure) -> Option(ResponseKind) {
  case failure {
    InvalidWire(_, "output", "content_type") -> Some(ContentType)
    InvalidWire(_, "output", "utf8") -> Some(Utf8)
    CodecFailure(_, "output", _) -> Some(Syntax)
    ValueFailure(_, "output", _) -> Some(Schema)
    InvalidWire(_, "output", "absent_output")
    | InvalidWire(_, "output", "subscription")
    | InvalidWire(_, "output", "encoding")
    | InvalidWire(_, "output", "expected_json") -> Some(Schema)
    NonCodec(_, _) | UnknownType(_) -> Some(Schema)
    _ -> None
  }
}

pub type WireFailure {
  UnknownOperation(identity: String)
  UnknownDefinition(identity: String)
  NonCodec(type_id: String, reason: String)
  UnknownType(type_id: String)
  DeclarationFailure(cause: signatures.Failure)
  ValueFailure(identity: String, phase: String, cause: lexicon.ValueFailure)
  CodecFailure(identity: String, phase: String, cause: values.ValueCodecFailure)
  InvalidWire(identity: String, phase: String, condition: String)
}

pub type InitializationFailure {
  GenerationAdmission(cause: signatures.CompressedGraphFailure)
  GenerationMismatch(cause: signatures.GenerationBasisMismatch)
  AdapterLibrary(cause: signatures.Failure)
}

pub opaque type Context {
  Context(codec_context: lexicon.Context, library: adapter.Library)
}

pub type Declaration {
  Operation(adapter.Operation)
  Subscription(adapter.Subscription)
}

pub opaque type WireOperation {
  WireOperation(context: Context, declaration: Declaration)
}

pub type Body {
  Empty
  Json(json.JsonValue)
  Bytes(BitArray)
}

pub type WireRequest {
  WireRequest(
    method: String,
    path: String,
    query: String,
    body_encoding: Option(String),
    content_type: Option(String),
    body: BitArray,
    body_kind: String,
  )
}

pub type XrpcFailure {
  DeclaredError(identity: String, error: String, message: Option(String))
  UnknownError(
    identity: String,
    error: String,
    message: Option(String),
    status: Int,
    raw_body: BitArray,
    content_type: String,
  )
  SchemaViolation(
    identity: String,
    field: String,
    condition: String,
    status: Int,
    raw_body: BitArray,
    content_type: String,
    cause: Option(lexicon.ValueFailure),
  )
  NonJsonFailure(
    identity: String,
    status: Int,
    raw_body: BitArray,
    content_type: String,
  )
}

pub fn initialize_values() -> Result(lexicon.Context, InitializationFailure) {
  use checked <- result.try(result.map_error(
    adapter.admitted_generation(),
    GenerationAdmission,
  ))
  result.map_error(lexicon.initialize(checked), GenerationMismatch)
}

pub fn initialize() -> Result(Context, InitializationFailure) {
  use codec_context <- result.try(initialize_values())
  use library <- result.try(result.map_error(
    adapter.initialize(),
    AdapterLibrary,
  ))
  Ok(Context(codec_context, library))
}

pub fn codec_context(context: Context) -> lexicon.Context {
  context.codec_context
}

pub fn adapter_library(context: Context) -> adapter.Library {
  context.library
}

pub fn operation(
  context: Context,
  identity: String,
) -> Result(WireOperation, WireFailure) {
  use operation <- result.try(result.map_error(
    adapter.operation(context.library, identity),
    DeclarationFailure,
  ))
  case operation {
    Some(value) -> Ok(WireOperation(context, Operation(value)))
    None -> {
      use subscription <- result.try(result.map_error(
        adapter.subscription(context.library, identity),
        DeclarationFailure,
      ))
      case subscription {
        Some(value) -> Ok(WireOperation(context, Subscription(value)))
        None -> Error(UnknownOperation(identity))
      }
    }
  }
}

pub fn declaration(operation: WireOperation) -> Declaration {
  operation.declaration
}

fn identity(operation: WireOperation) -> String {
  case operation.declaration {
    Operation(value) -> value.identity
    Subscription(value) -> value.identity
  }
}

fn parameter_type_id(operation: WireOperation) -> String {
  case operation.declaration {
    Operation(value) -> value.params
    Subscription(value) -> value.params
  }
}

fn raw_declaration(operation: WireOperation) -> json.JsonValue {
  case operation.declaration {
    Operation(value) -> value.declaration
    Subscription(value) -> value.declaration
  }
}

fn declared_errors(
  operation: WireOperation,
) -> Result(List(json.JsonValue), WireFailure) {
  result.map_error(
    adapter.items(raw_declaration(operation), "declared_errors"),
    DeclarationFailure,
  )
}

fn descriptor(type_id: String) -> Result(adapter.TypeDescriptor, WireFailure) {
  case adapter.type_descriptor(type_id) {
    Some(value) -> Ok(value)
    None -> Error(UnknownType(type_id))
  }
}

fn codec(type_id: String) -> Result(adapter.Codec, WireFailure) {
  case adapter.codec(type_id) {
    adapter.ValueCodec(value) -> Ok(value)
    adapter.NonCodec(reason) -> Error(NonCodec(type_id, reason))
    adapter.UnknownType -> Error(UnknownType(type_id))
  }
}

pub fn decode_value(
  context: Context,
  type_id: String,
  text: String,
) -> Result(json.JsonValue, WireFailure) {
  use raw <- result.try(
    result.map_error(values.parse_wire(text), fn(cause) {
      CodecFailure(type_id, "value", cause)
    }),
  )
  validate_json_value(context, type_id, "value", type_id, raw, False)
}

fn validate_json_value(
  context: Context,
  identity: String,
  phase: String,
  type_id: String,
  value: json.JsonValue,
  defaults: Bool,
) -> Result(json.JsonValue, WireFailure) {
  use _ <- result.try(codec(type_id))
  case defaults {
    False -> {
      use _ <- result.try(
        result.map_error(
          lexicon.validate_value(context.codec_context, type_id, value),
          fn(cause) { ValueFailure(identity, phase, cause) },
        ),
      )
      Ok(value)
    }
    True -> {
      let graph =
        signatures.checked_graph(lexicon.checked_generation(
          context.codec_context,
        ))
      case
        list.find(graph.nodes, fn(node) {
          node.reference.definition_name == type_id
        })
      {
        Ok(node) -> {
          let prep = validation.prepare(graph)
          use defaulted <- result.try(
            result.map_error(
              validation.materialize_defaults(prep, node.reference, value),
              fn(cause) {
                ValueFailure(identity, phase, runtime.Constraint(cause))
              },
            ),
          )
          Ok(validation.defaulted_value(defaulted))
        }
        Error(_) -> Error(UnknownType(type_id))
      }
    }
  }
}

fn validated(
  operation: WireOperation,
  phase: String,
  type_id: String,
  value: json.JsonValue,
  defaults: Bool,
) -> Result(json.JsonValue, WireFailure) {
  validate_json_value(
    operation.context,
    identity(operation),
    phase,
    type_id,
    value,
    defaults,
  )
}

pub fn message_type_id(
  operation: WireOperation,
) -> Result(String, WireFailure) {
  case operation.declaration {
    Subscription(subscription) -> Ok(subscription.message.type_id)
    _ ->
      Error(InvalidWire(identity(operation), "message", "absent_message_schema"))
  }
}

pub fn message_tags(
  operation: WireOperation,
) -> Result(List(String), WireFailure) {
  case operation.declaration {
    Subscription(subscription) ->
      result.map(descriptor(subscription.message.type_id), fn(value) {
        value.wire_tags
      })
    _ ->
      Error(InvalidWire(identity(operation), "message", "absent_message_schema"))
  }
}

pub fn source_evidence(
  type_id: String,
) -> Result(List(adapter.Origin), WireFailure) {
  use _ <- result.try(descriptor(type_id))
  Ok(adapter.origins_for(type_id))
}

pub fn encode_query(
  operation: WireOperation,
  params: json.JsonValue,
) -> Result(String, WireFailure) {
  let type_id = parameter_type_id(operation)
  use spec <- result.try(descriptor(type_id))
  case spec.kind {
    "Unit" ->
      case params {
        json.JsonValueObj([]) | json.JsonValueNull -> Ok("")
        _ ->
          Error(InvalidWire(
            identity(operation),
            "parameters",
            "absent_parameters",
          ))
      }
    "Product" -> {
      let projected = case params {
        json.JsonValueObj(members) ->
          json.JsonValueObj(
            list.filter(members, fn(member) {
              list.contains(spec.field_names, member.0)
            }),
          )
        _ -> params
      }
      use checked <- result.try(validated(
        operation,
        "parameters",
        type_id,
        projected,
        True,
      ))
      case checked {
        json.JsonValueObj(members) -> {
          use pairs <- result.try(
            list.try_map(spec.field_names, fn(name) {
              case list.key_find(members, name) {
                Error(_) -> Ok([])
                Ok(json.JsonValueArr(items)) ->
                  list.try_map(items, fn(item) {
                    query_pair(operation, name, item)
                  })
                Ok(value) ->
                  result.map(query_pair(operation, name, value), fn(pair) {
                    [pair]
                  })
              }
            }),
          )
          Ok(string.join(list.flatten(pairs), "&"))
        }
        _ ->
          Error(InvalidWire(
            identity(operation),
            "parameters",
            "object_required",
          ))
      }
    }
    _ ->
      Error(InvalidWire(identity(operation), "parameters", "parameter_schema"))
  }
}

fn query_pair(
  operation: WireOperation,
  name: String,
  value: json.JsonValue,
) -> Result(String, WireFailure) {
  use text <- result.try(case value {
    json.JsonValueStr(text) -> Ok(text)
    json.JsonValueNum(number) -> Ok(int.to_string(number))
    json.JsonValueBool(True) -> Ok("true")
    json.JsonValueBool(False) -> Ok("false")
    _ -> Error(InvalidWire(identity(operation), "parameters", "query_scalar"))
  })
  Ok(uri.query_to_string([#(name, text)]))
}

pub fn encode_request(
  operation: WireOperation,
  params: json.JsonValue,
  body: Body,
  content_type: Option(String),
) -> Result(WireRequest, WireFailure) {
  use query <- result.try(encode_query(operation, params))
  use encoded <- result.try(encode_body(operation, body, content_type))
  let #(encoding, content_type, bytes, kind) = encoded
  use method <- result.try(result.map_error(
    adapter.text(raw_declaration(operation), "method"),
    DeclarationFailure,
  ))
  use path <- result.try(result.map_error(
    adapter.text(raw_declaration(operation), "path"),
    DeclarationFailure,
  ))
  Ok(WireRequest(method, path, query, encoding, content_type, bytes, kind))
}

fn encode_body(
  operation: WireOperation,
  body: Body,
  content_type: Option(String),
) -> Result(#(Option(String), Option(String), BitArray, String), WireFailure) {
  case operation.declaration {
    Subscription(_) ->
      case body {
        Empty -> Ok(#(None, None, <<>>, "empty"))
        _ -> Error(InvalidWire(identity(operation), "input", "body_kind"))
      }
    Operation(value) -> {
      use spec <- result.try(descriptor(value.input.type_id))
      case spec.kind, value.input.encoding, body {
        "Unit", _, Empty -> Ok(#(None, None, <<>>, "empty"))
        _, Some("application/json"), Json(body) -> {
          use chosen <- result.try(select_content_type(
            operation,
            "application/json",
            content_type,
          ))
          use checked <- result.try(validated(
            operation,
            "input",
            value.input.type_id,
            body,
            False,
          ))
          use text <- result.try(
            result.map_error(values.encode_wire(checked), fn(cause) {
              CodecFailure(identity(operation), "input", cause)
            }),
          )
          Ok(#(
            Some("application/json"),
            Some(chosen),
            bit_array.from_string(text),
            "json",
          ))
        }
        "RawBody", _, Bytes(bytes) ->
          case spec.encoding {
            Some(encoding) -> {
              use chosen <- result.try(select_content_type(
                operation,
                encoding,
                content_type,
              ))
              Ok(#(Some(encoding), Some(chosen), bytes, "bytes"))
            }
            None -> Error(InvalidWire(identity(operation), "input", "encoding"))
          }
        _, _, _ -> Error(InvalidWire(identity(operation), "input", "body_kind"))
      }
    }
  }
}

fn select_content_type(
  operation: WireOperation,
  encoding: String,
  content_type: Option(String),
) -> Result(String, WireFailure) {
  let chosen = case content_type {
    Some(chosen) -> Some(chosen)
    None ->
      case string.contains(encoding, "*") {
        True -> None
        False -> Some(encoding)
      }
  }
  case chosen {
    None ->
      Error(InvalidWire(identity(operation), "input", "content-type-required"))
    Some(chosen) -> {
      let mime = case string.split(chosen, ";") {
        [mime, ..] -> string.lowercase(string.trim(mime))
        _ -> ""
      }
      case string.contains(encoding, "*") && string.contains(mime, "*") {
        True ->
          Error(InvalidWire(
            identity(operation),
            "input",
            "content-type-required",
          ))
        False ->
          case
            string.split(string.lowercase(encoding), "/"),
            string.split(mime, "/")
          {
            [expected_type, expected_subtype], [actual_type, actual_subtype] ->
              case
                actual_type != ""
                && actual_subtype != ""
                && { expected_type == "*" || expected_type == actual_type }
                && {
                  expected_subtype == "*" || expected_subtype == actual_subtype
                }
              {
                True -> Ok(chosen)
                False ->
                  Error(InvalidWire(
                    identity(operation),
                    "input",
                    "content-type-mismatch",
                  ))
              }
            _, _ ->
              Error(InvalidWire(
                identity(operation),
                "input",
                "content-type-mismatch",
              ))
          }
      }
    }
  }
}

pub type TypedDecoder(a) =
  fn(lexicon.Context, json.JsonValue) -> Result(a, lexicon.ValueFailure)

pub fn decode_output(
  operation: WireOperation,
  content_type: String,
  bytes: BitArray,
) -> Result(Body, WireFailure) {
  decode_output_projected(
    operation,
    content_type,
    bytes,
    fn() { Ok(Empty) },
    fn(raw_bytes) { Ok(Bytes(raw_bytes)) },
    fn(type_id, raw) {
      use _ <- result.try(codec(type_id))
      use _ <- result.try(
        result.map_error(
          lexicon.validate_value(operation.context.codec_context, type_id, raw),
          fn(cause) { ValueFailure(identity(operation), "output", cause) },
        ),
      )
      Ok(Json(raw))
    },
  )
}

pub fn decode_output_typed(
  operation: WireOperation,
  content_type: String,
  bytes: BitArray,
  from_value: TypedDecoder(a),
) -> Result(a, WireFailure) {
  decode_output_projected(
    operation,
    content_type,
    bytes,
    fn() { Error(InvalidWire(identity(operation), "output", "expected_json")) },
    fn(_) { Error(InvalidWire(identity(operation), "output", "expected_json")) },
    fn(type_id, raw) {
      use _ <- result.try(codec(type_id))
      result.map_error(
        from_value(operation.context.codec_context, raw),
        fn(cause) { ValueFailure(identity(operation), "output", cause) },
      )
    },
  )
}

fn decode_output_projected(
  operation: WireOperation,
  content_type: String,
  bytes: BitArray,
  on_empty: fn() -> Result(a, WireFailure),
  on_bytes: fn(BitArray) -> Result(a, WireFailure),
  on_json: fn(String, json.JsonValue) -> Result(a, WireFailure),
) -> Result(a, WireFailure) {
  case operation.declaration {
    Subscription(_) ->
      Error(InvalidWire(identity(operation), "output", "subscription"))
    Operation(value) -> {
      use spec <- result.try(descriptor(value.output.type_id))
      case spec.kind, value.output.encoding {
        "Unit", _ ->
          case bytes {
            <<>> -> on_empty()
            _ ->
              Error(InvalidWire(identity(operation), "output", "absent_output"))
          }
        "RawBody", _ -> {
          let expected = case value.output.encoding {
            Some(enc) -> enc
            None -> ""
          }
          case mime_matches(expected, content_type) {
            True -> on_bytes(bytes)
            False ->
              Error(InvalidWire(identity(operation), "output", "content_type"))
          }
        }
        _, Some("application/json") -> {
          use _ <- result.try(case json_content_type(content_type) {
            True -> Ok(Nil)
            False ->
              Error(InvalidWire(identity(operation), "output", "content_type"))
          })
          use text <- result.try(
            result.map_error(bit_array.to_string(bytes), fn(_) {
              InvalidWire(identity(operation), "output", "utf8")
            }),
          )
          use raw <- result.try(
            result.map_error(values.parse_wire(text), fn(cause) {
              CodecFailure(identity(operation), "output", cause)
            }),
          )
          on_json(value.output.type_id, raw)
        }
        _, _ -> Error(InvalidWire(identity(operation), "output", "encoding"))
      }
    }
  }
}

fn mime_matches(encoding: String, content_type: String) -> Bool {
  let mime = case string.split(content_type, ";") {
    [head, ..] -> string.trim(head)
    _ -> ""
  }
  case
    string.split(string.lowercase(encoding), "/"),
    string.split(string.lowercase(mime), "/")
  {
    [expected_major, expected_minor], [actual_major, actual_minor] ->
      actual_major != ""
      && actual_minor != ""
      && !string.contains(actual_major, "*")
      && !string.contains(actual_minor, "*")
      && { expected_major == "*" || expected_major == actual_major }
      && { expected_minor == "*" || expected_minor == actual_minor }
    _, _ -> False
  }
}

fn json_content_type(value: String) -> Bool {
  case string.split(value, ";") {
    [mime, ..params] ->
      case string.lowercase(string.trim(mime)) == "application/json" {
        False -> False
        True -> json_params_valid(params)
      }
    _ -> False
  }
}

fn json_params_valid(params: List(String)) -> Bool {
  case params {
    [] -> True
    [param, ..rest] -> {
      let trimmed = string.trim(param)
      case trimmed {
        "" -> json_params_valid(rest)
        _ ->
          case string.split_once(trimmed, "=") {
            Ok(#(name, raw_val)) ->
              case string.lowercase(string.trim(name)) == "charset" {
                True -> {
                  let val = strip_quotes(string.trim(raw_val))
                  case string.lowercase(val) == "utf-8" {
                    True -> json_params_valid(rest)
                    False -> False
                  }
                }
                False -> json_params_valid(rest)
              }
            Error(_) ->
              case string.lowercase(trimmed) == "charset" {
                True -> False
                False -> json_params_valid(rest)
              }
          }
      }
    }
  }
}

fn strip_quotes(value: String) -> String {
  case string.starts_with(value, "\"") && string.ends_with(value, "\"") {
    True ->
      case string.length(value) >= 2 {
        True -> value |> string.drop_start(1) |> string.drop_end(1)
        False -> value
      }
    False -> value
  }
}

fn error_body_type() -> Result(String, WireFailure) {
  case adapter.definition_type_ids("neco.atproto.xrpc#errorBody") {
    [type_id] -> Ok(type_id)
    _ -> Error(UnknownDefinition("neco.atproto.xrpc#errorBody"))
  }
}

pub fn decode_error(
  operation: WireOperation,
  status: Int,
  content_type: String,
  bytes: BitArray,
) -> Result(XrpcFailure, WireFailure) {
  let parsed =
    result.try(bit_array.to_string(bytes), fn(text) {
      result.map_error(values.parse_wire(text), fn(_) { Nil })
    })
  case parsed {
    Ok(json.JsonValueObj(members)) -> {
      use type_id <- result.try(error_body_type())
      case
        validated(
          operation,
          "errors",
          type_id,
          json.JsonValueObj(members),
          False,
        )
      {
        Error(ValueFailure(_, _, cause)) -> {
          let #(path, condition) = error_condition(cause)
          Ok(SchemaViolation(
            identity(operation),
            path,
            condition,
            status,
            bytes,
            content_type,
            Some(cause),
          ))
        }
        Error(cause) -> Error(cause)
        Ok(json.JsonValueObj(checked)) ->
          case list.key_find(checked, "error") {
            Ok(json.JsonValueStr(name)) -> {
              let message = case list.key_find(checked, "message") {
                Ok(json.JsonValueStr(text)) -> Some(text)
                _ -> None
              }
              case error_name_condition(name) {
                Some(condition) ->
                  Ok(SchemaViolation(
                    identity(operation),
                    "/error",
                    condition,
                    status,
                    bytes,
                    content_type,
                    None,
                  ))
                None -> {
                  use errors <- result.try(declared_errors(operation))
                  case
                    list.any(errors, fn(error) {
                      adapter.text(error, "name") == Ok(name)
                    })
                  {
                    True ->
                      Ok(DeclaredError(identity(operation), name, message))
                    False ->
                      Ok(UnknownError(
                        identity(operation),
                        name,
                        message,
                        status,
                        bytes,
                        content_type,
                      ))
                  }
                }
              }
            }
            _ ->
              Error(InvalidWire(
                identity(operation),
                "errors",
                "generated_error_body",
              ))
          }
        Ok(_) ->
          Error(InvalidWire(
            identity(operation),
            "errors",
            "generated_error_body",
          ))
      }
    }
    _ -> Ok(NonJsonFailure(identity(operation), status, bytes, content_type))
  }
}

fn error_name_condition(name: String) -> Option(String) {
  let codes =
    list.map(string.to_utf_codepoints(name), string.utf_codepoint_to_int)
  case list.any(codes, fn(code) { code == 32 || code >= 9 && code <= 13 }) {
    True -> Some("no_whitespace")
    False ->
      case list.any(codes, fn(code) { code > 127 }) {
        True -> Some("ascii")
        False -> None
      }
  }
}

fn error_condition(cause: lexicon.ValueFailure) -> #(String, String) {
  case cause {
    runtime.Constraint(validation.Rejected(failure)) -> #(
      value_path(failure.value_path),
      case failure.condition {
        types.MissingRequiredCondition -> "required"
        _ -> "type"
      },
    )
    _ -> #("", "type")
  }
}

pub fn value_path(path: types.ValuePath) -> String {
  string.concat(
    list.filter_map(path, fn(step) {
      case step {
        types.Field(name) ->
          Ok("/" <> string.replace(string.replace(name, "~", "~0"), "/", "~1"))
        types.Index(index) -> Ok("/" <> int.to_string(index))
        types.Variant(_) -> Error(Nil)
      }
    }),
  )
}

pub fn operation_value(
  operation: WireOperation,
) -> Result(json.JsonValue, WireFailure) {
  use parameter <- result.try(descriptor(parameter_type_id(operation)))
  let parameters = case parameter.kind {
    "Unit" -> []
    _ -> [parameter.type_id]
  }
  use stages <- result.try(case operation.declaration {
    Operation(value) -> {
      use input <- result.try(descriptor(value.input.type_id))
      use output <- result.try(descriptor(value.output.type_id))
      let inputs = case input.kind {
        "Unit" -> []
        _ -> [input.type_id]
      }
      let outputs = case output.kind {
        "Unit" -> []
        _ -> [output.type_id]
      }
      use effect <- result.try(case value.kind {
        "query" ->
          Ok(case value.output.encoding {
            Some("application/json") -> "Q-JSON"
            _ -> "Q-BINARY"
          })
        "procedure" ->
          Ok(case value.input.encoding {
            None | Some("application/json") -> "P-JSON"
            _ -> "P-BINARY"
          })
        _ -> Error(InvalidWire(value.identity, "declaration", "operation_kind"))
      })
      Ok(#(inputs, outputs, [], effect, value.auth_basis.status))
    }
    Subscription(value) ->
      Ok(#([], [], [value.message.type_id], "S-FRAME", value.auth_basis.status))
  })
  let #(inputs, outputs, messages, effect, auth) = stages
  let input_ids = list.append(parameters, inputs)
  let output_ids = list.append(outputs, messages)
  use provenance <- result.try(
    list.try_map(input_ids, fn(type_id) {
      provenance(identity(operation), type_id)
    }),
  )
  use input_schema_ids <- result.try(
    list.try_map(input_ids, fn(type_id) {
      schema_identity(identity(operation), type_id)
    }),
  )
  use output_schema_ids <- result.try(
    list.try_map(output_ids, fn(type_id) {
      schema_identity(identity(operation), type_id)
    }),
  )
  use source <- result.try(result.map_error(
    adapter.field(raw_declaration(operation), "source"),
    DeclarationFailure,
  ))
  use source <- result.try(result.map_error(
    adapter.field(source, "source"),
    DeclarationFailure,
  ))
  use revision <- result.try(result.map_error(
    adapter.text(source, "revision"),
    DeclarationFailure,
  ))
  use errors <- result.try(declared_errors(operation))
  let phases =
    list.flatten([
      case parameters {
        [] -> []
        _ -> ["parameters"]
      },
      case inputs {
        [] -> []
        _ -> ["input"]
      },
      case outputs {
        [] -> []
        _ -> ["output"]
      },
      case messages {
        [] -> []
        _ -> ["message"]
      },
      case errors {
        [] -> []
        _ -> ["errors"]
      },
    ])
  Ok(
    json.JsonValueObj([
      #("operation_identity", json.JsonValueStr(identity(operation))),
      #("source_revision", json.JsonValueStr(revision)),
      #("effect_class", json.JsonValueStr(effect)),
      #("input_provenance", json.JsonValueArr(provenance)),
      #(
        "input_schema_identity",
        json.JsonValueArr(list.map(input_schema_ids, json.JsonValueStr)),
      ),
      #("output_schema_identity", case output_schema_ids {
        [id] -> json.JsonValueStr(id)
        _ -> json.JsonValueNull
      }),
      #(
        "failure_phases",
        json.JsonValueArr(list.map(phases, json.JsonValueStr)),
      ),
      #("auth", json.JsonValueStr(auth)),
    ]),
  )
}

fn origin(type_id: String) -> Result(adapter.Origin, WireFailure) {
  use origins <- result.try(source_evidence(type_id))
  case origins {
    [value, ..] -> Ok(value)
    [] -> Error(InvalidWire(type_id, "declaration", "source_evidence"))
  }
}

fn schema_pointer(origin: adapter.Origin) -> Result(String, WireFailure) {
  case origin.locator {
    [pointer] -> Ok(pointer)
    _ -> Error(InvalidWire(origin.source.path, "declaration", "schema_pointer"))
  }
}

fn schema_identity(
  identity: String,
  type_id: String,
) -> Result(String, WireFailure) {
  use origin <- result.try(origin(type_id))
  use pointer <- result.try(schema_pointer(origin))
  case string.split(pointer, "/") {
    ["", "defs", definition, ..rest] ->
      Ok(identity <> "#" <> string.join([definition, ..rest], "/"))
    _ -> Error(InvalidWire(identity, "declaration", "schema_pointer"))
  }
}

fn provenance(
  identity: String,
  type_id: String,
) -> Result(json.JsonValue, WireFailure) {
  use origin <- result.try(origin(type_id))
  use pointer <- result.try(schema_pointer(origin))
  Ok(
    json.JsonValueObj([
      #("identity", json.JsonValueStr(identity)),
      #("repository", json.JsonValueStr(origin.source.repository)),
      #("revision", json.JsonValueStr(origin.source.revision)),
      #("path", json.JsonValueStr(origin.source.path)),
      #("schema_pointer", json.JsonValueStr(pointer)),
    ]),
  )
}

pub fn normalize_request(request: WireRequest) -> json.JsonValue {
  json.JsonValueObj([
    #("method", json.JsonValueStr(request.method)),
    #("path", json.JsonValueStr(request.path)),
    #("query", json.JsonValueStr(request.query)),
    #("body_encoding", drisl.optional_string(request.body_encoding)),
    #("content_type", drisl.optional_string(request.content_type)),
    #(
      "body",
      json.JsonValueObj([
        #("kind", json.JsonValueStr(request.body_kind)),
        #("hex", json.JsonValueStr(drisl.hex(request.body))),
      ]),
    ),
  ])
}

pub fn normalize_error(failure: XrpcFailure) -> json.JsonValue {
  let #(kind, identity, fields) = case failure {
    DeclaredError(identity, name, message) -> #(
      "declared_error",
      identity,
      error_fields(name, message),
    )
    UnknownError(identity, name, message, status, raw, _) -> #(
      "unknown_error",
      identity,
      list.append(error_fields(name, message), raw_fields(status, raw)),
    )
    SchemaViolation(identity, field, condition, status, raw, _, _) -> #(
      "schema_violation",
      identity,
      [
        #("field", json.JsonValueStr(field)),
        #("condition", json.JsonValueStr(condition)),
        ..raw_fields(status, raw)
      ],
    )
    NonJsonFailure(identity, status, raw, _) -> #(
      "non_json_failure",
      identity,
      raw_fields(status, raw),
    )
  }
  json.JsonValueObj([
    #("kind", json.JsonValueStr(kind)),
    #("operation_identity", json.JsonValueStr(identity)),
    ..fields
  ])
}

fn error_fields(
  name: String,
  message: Option(String),
) -> List(#(String, json.JsonValue)) {
  [
    #("error", json.JsonValueStr(name)),
    #("message", drisl.optional_string(message)),
  ]
}

fn raw_fields(status: Int, raw: BitArray) -> List(#(String, json.JsonValue)) {
  [
    #("status", json.JsonValueNum(status)),
    #("raw_body", json.JsonValueStr(drisl.hex(raw))),
  ]
}
