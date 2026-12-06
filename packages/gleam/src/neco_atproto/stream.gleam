import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import neco_atproto/drisl.{
  type DataValue, type DecodeFailure, Context, Cursor, DataArray, DataFloat,
  DataInt, DataLink, DataMap, DataText, Drisl,
}
import neco_atproto/lexicon
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_validation as validation

pub type RawStreamFrame {
  RawStreamFrame(op: Int, t: Option(String), payload: BitArray)
}

pub type StreamMessage {
  Message(
    variant: String,
    value: lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchema,
    original_type: Option(String),
  )
  ErrorMessage(error: String, message: Option(String))
  Ignored(op: Int, t: Option(String))
}

pub type MessageFailure {
  Structural(DecodeFailure)
  SchemaFailure(path: String, condition: String, cause: lexicon.ValueFailure)
  InitializationFailure(cause: wire.InitializationFailure)
  DeclarationFailure(cause: wire.WireFailure)
}

fn context(phase: String) -> drisl.Context {
  Context("com.atproto.sync.subscribeRepos", phase, Drisl)
}

pub fn decode_frame(bytes: BitArray) -> Result(RawStreamFrame, DecodeFailure) {
  use parsed <- result.try(drisl.decode_prefix(
    Cursor(bytes, 0),
    context("frame_header"),
  ))
  let #(header, payload_cursor) = parsed
  use fields <- result.try(header_fields(header))
  let #(op, t) = fields
  use _ <- result.try(drisl.decode_exact(
    payload_cursor.bytes,
    payload_cursor.offset,
    context("frame_payload"),
  ))
  Ok(RawStreamFrame(op, t, payload_cursor.bytes))
}

fn header_fields(
  header: DataValue,
) -> Result(#(Int, Option(String)), DecodeFailure) {
  case header {
    DataMap(_) ->
      case drisl.field(header, "op"), drisl.field(header, "t") {
        Some(DataInt(op)), None ->
          case op {
            1 ->
              Error(drisl.semantic_failure(
                context("frame_header"),
                "missing_type",
              ))
            _ -> Ok(#(op, None))
          }
        Some(DataInt(op)), Some(DataText(t)) -> Ok(#(op, Some(t)))
        _, _ ->
          Error(drisl.semantic_failure(
            context("frame_header"),
            "invalid_frame_header",
          ))
      }
    _ ->
      Error(drisl.semantic_failure(
        context("frame_header"),
        "invalid_frame_header",
      ))
  }
}

pub fn decode_message(
  frame: RawStreamFrame,
) -> Result(StreamMessage, MessageFailure) {
  case frame.op, frame.t {
    1, Some(_) -> {
      use context <- result.try(result.map_error(
        wire.initialize(),
        InitializationFailure,
      ))
      decode_message_with_context(context, frame)
    }
    _, _ -> result.map_error(other_message(frame), Structural)
  }
}

pub fn decode_message_with_context(
  codec_context: wire.Context,
  frame: RawStreamFrame,
) -> Result(StreamMessage, MessageFailure) {
  case frame.op, frame.t {
    1, Some(variant) -> {
      use operation <- result.try(result.map_error(
        wire.operation(codec_context, "com.atproto.sync.subscribeRepos"),
        DeclarationFailure,
      ))
      use tags <- result.try(result.map_error(
        wire.message_tags(operation),
        DeclarationFailure,
      ))
      let tag = "com.atproto.sync.subscribeRepos" <> variant
      case list.contains(tags, tag) {
        False -> Ok(Ignored(frame.op, frame.t))
        True -> {
          use payload <- result.try(result.map_error(
            message_payload(frame.payload),
            Structural,
          ))
          case drisl.data_json(payload) {
            json.JsonValueObj(members) -> {
              let original_type = case list.key_find(members, "$type") {
                Ok(json.JsonValueStr(text)) -> Some(text)
                _ -> None
              }
              let tagged =
                json.JsonValueObj([
                  #("$type", json.JsonValueStr(tag)),
                  ..list.filter(members, fn(pair) { pair.0 != "$type" })
                ])
              use typed <- result.try(
                result.map_error(
                  lexicon.from_value_comatprotosyncsubscribereposdefsmainmessageschema(
                    wire.codec_context(codec_context),
                    tagged,
                  ),
                  schema_failure,
                ),
              )
              Ok(Message(variant, typed, original_type))
            }
            _ ->
              Error(
                Structural(drisl.semantic_failure(
                  context("message"),
                  "invalid_payload",
                )),
              )
          }
        }
      }
    }
    _, _ -> result.map_error(other_message(frame), Structural)
  }
}

fn schema_failure(cause: lexicon.ValueFailure) -> MessageFailure {
  let path = case cause {
    runtime.Constraint(validation.Rejected(failure)) ->
      wire.value_path(failure.value_path)
    _ -> ""
  }
  SchemaFailure(path, "schema_violation", cause)
}

fn other_message(
  frame: RawStreamFrame,
) -> Result(StreamMessage, DecodeFailure) {
  case frame.op {
    -1 -> {
      use payload <- result.try(message_payload(frame.payload))
      case payload {
        DataMap(_) ->
          case drisl.field(payload, "error"), drisl.field(payload, "message") {
            Some(DataText(error)), None -> Ok(ErrorMessage(error, None))
            Some(DataText(error)), Some(DataText(message)) ->
              Ok(ErrorMessage(error, Some(message)))
            _, _ ->
              Error(drisl.semantic_failure(context("message"), "invalid_error"))
          }
        _ ->
          Error(drisl.semantic_failure(context("message"), "invalid_payload"))
      }
    }
    _ -> Ok(Ignored(frame.op, frame.t))
  }
}

fn message_payload(bytes: BitArray) -> Result(DataValue, DecodeFailure) {
  use payload <- result.try(drisl.decode_exact(bytes, 0, context("message")))
  use _ <- result.try(validate_model(payload))
  Ok(payload)
}

fn validate_model(value: DataValue) -> Result(Nil, DecodeFailure) {
  case value {
    DataFloat(_) ->
      Error(drisl.semantic_failure(context("message"), "float_not_allowed"))
    DataInt(value)
      if value < -9_223_372_036_854_775_808 || value > 9_223_372_036_854_775_807
    -> Error(drisl.semantic_failure(context("message"), "integer_range"))
    DataLink(bytes) ->
      case bytes {
        <<1, codec, 18, 32, _:bytes-size(32)>> if codec == 113 || codec == 85 ->
          Ok(Nil)
        _ -> Error(drisl.semantic_failure(context("message"), "cid_profile"))
      }
    DataArray(values) -> validate_values(values)
    DataMap(pairs) -> validate_members(pairs)
    _ -> Ok(Nil)
  }
}

fn validate_values(values: List(DataValue)) -> Result(Nil, DecodeFailure) {
  case values {
    [] -> Ok(Nil)
    [first, ..rest] -> {
      use _ <- result.try(validate_model(first))
      validate_values(rest)
    }
  }
}

fn validate_members(
  pairs: List(#(String, DataValue)),
) -> Result(Nil, DecodeFailure) {
  case pairs {
    [] -> Ok(Nil)
    [#(_, value), ..rest] -> {
      use _ <- result.try(validate_model(value))
      validate_members(rest)
    }
  }
}

pub fn normalize_frame(value: RawStreamFrame) -> json.JsonValue {
  json.JsonValueObj([
    #("kind", json.JsonValueStr("frame")),
    #("op", json.JsonValueNum(value.op)),
    #("t", drisl.optional_string(value.t)),
    #("payload", json.JsonValueStr(drisl.hex(value.payload))),
  ])
}

fn restore_original_type(
  value: json.JsonValue,
  original_type: Option(String),
) -> json.JsonValue {
  case value {
    json.JsonValueObj(members) -> {
      let filtered = list.filter(members, fn(pair) { pair.0 != "$type" })
      case original_type {
        Some(tag) ->
          json.JsonValueObj([#("$type", json.JsonValueStr(tag)), ..filtered])
        None -> json.JsonValueObj(filtered)
      }
    }
    _ -> value
  }
}

fn trim_trailing_equals(text: String) -> String {
  case string.ends_with(text, "=") {
    True -> trim_trailing_equals(string.drop_end(text, 1))
    False -> text
  }
}

fn strip_bytes_padding(value: json.JsonValue) -> json.JsonValue {
  case value {
    json.JsonValueObj([#("$bytes", json.JsonValueStr(encoded))]) ->
      json.JsonValueObj([
        #("$bytes", json.JsonValueStr(trim_trailing_equals(encoded))),
      ])
    json.JsonValueObj(members) ->
      json.JsonValueObj(
        list.map(members, fn(pair) { #(pair.0, strip_bytes_padding(pair.1)) }),
      )
    json.JsonValueArr(items) ->
      json.JsonValueArr(list.map(items, strip_bytes_padding))
    _ -> value
  }
}

pub fn normalize_message(
  codec_context: wire.Context,
  value: StreamMessage,
) -> Result(json.JsonValue, lexicon.ValueFailure) {
  case value {
    Message(variant, typed, original_type) -> {
      use wire_value <- result.try(
        lexicon.to_value_comatprotosyncsubscribereposdefsmainmessageschema(
          wire.codec_context(codec_context),
          typed,
        ),
      )
      let restored =
        wire_value
        |> restore_original_type(original_type)
        |> strip_bytes_padding
      Ok(
        json.JsonValueObj([
          #("kind", json.JsonValueStr("message")),
          #("variant", json.JsonValueStr(variant)),
          #("value", restored),
        ]),
      )
    }
    ErrorMessage(error, message) ->
      Ok(
        json.JsonValueObj([
          #("kind", json.JsonValueStr("error")),
          #("error", json.JsonValueStr(error)),
          #("message", drisl.optional_string(message)),
        ]),
      )
    Ignored(op, t) ->
      Ok(
        json.JsonValueObj([
          #("kind", json.JsonValueStr("ignored")),
          #("op", json.JsonValueNum(op)),
          #("t", drisl.optional_string(t)),
        ]),
      )
  }
}

pub fn normalize_frame_result(
  value: Result(RawStreamFrame, DecodeFailure),
) -> json.JsonValue {
  case value {
    Ok(frame) -> normalize_frame(frame)
    Error(failure) -> drisl.failure_json(failure)
  }
}

pub fn normalize_message_failure(value: MessageFailure) -> json.JsonValue {
  case value {
    Structural(failure) -> drisl.failure_json(failure)
    SchemaFailure(path, condition, _) -> {
      let base =
        drisl.failure_json(drisl.semantic_failure(context("message"), condition))
      case base {
        json.JsonValueObj(fields) ->
          json.JsonValueObj([#("path", json.JsonValueStr(path)), ..fields])
        _ -> base
      }
    }
    InitializationFailure(_) ->
      drisl.failure_json(drisl.semantic_failure(
        context("message"),
        "generation_initialization",
      ))
    DeclarationFailure(_) ->
      drisl.failure_json(drisl.semantic_failure(
        context("message"),
        "operation_declaration",
      ))
  }
}

pub fn normalize_message_result(
  codec_context: wire.Context,
  value: Result(StreamMessage, MessageFailure),
) -> Result(json.JsonValue, lexicon.ValueFailure) {
  case value {
    Ok(message) -> normalize_message(codec_context, message)
    Error(failure) -> Ok(normalize_message_failure(failure))
  }
}
