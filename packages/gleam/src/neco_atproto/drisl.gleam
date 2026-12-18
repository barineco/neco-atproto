import gleam/bit_array
import gleam/float
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import necoherence/exact_json as json
import necoherence/semantic_base64 as base64
import necoherence/semantic_generation_values as values
import necoherence/semantic_types as types

pub type DataValue {
  DataNull
  DataBool(Bool)
  DataInt(Int)
  DataFloat(Float)
  DataText(String)
  DataBytes(BitArray)
  DataLink(BitArray)
  DataArray(List(DataValue))
  DataMap(List(#(String, DataValue)))
}

pub type Profile {
  Drisl
  DagCbor
}

pub type SourceEvidence {
  SourceEvidence(
    repository: String,
    revision: String,
    path: String,
    first_line: Int,
    last_line: Int,
  )
}

pub type DecodeFailure {
  DecodeFailure(
    operation: String,
    phase: String,
    condition: String,
    offset: Option(Int),
    source_evidence: List(SourceEvidence),
  )
}

pub type Context {
  Context(operation: String, phase: String, profile: Profile)
}

pub type Cursor {
  Cursor(bytes: BitArray, offset: Int)
}

pub fn failure(
  context: Context,
  condition: String,
  offset: Int,
) -> DecodeFailure {
  let codec = case context.profile {
    DagCbor ->
      SourceEvidence(
        "ipld/ipld",
        "ed4042af4548aa925fa2831a4cf608029a6f8673",
        "specs/codecs/dag-cbor/spec.md",
        29,
        66,
      )
    Drisl ->
      SourceEvidence(
        "dasl.ing/dasl.ing",
        "74f3673af6fcee7610a23c6741523ca5a467a958",
        "drisl.md",
        13,
        32,
      )
  }
  let evidence = case context.phase {
    "car_header"
    | "car_header_varint"
    | "car_section_varint"
    | "car_section"
    | "car_cid" -> [
      SourceEvidence(
        "ipld/ipld",
        "ed4042af4548aa925fa2831a4cf608029a6f8673",
        "specs/transport/car/carv1/index.md",
        54,
        120,
      ),
      codec,
    ]
    "limits" -> [
      SourceEvidence(
        "bluesky-social/atproto-website",
        "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        "src/app/[locale]/specs/repository/en.mdx",
        161,
        167,
      ),
    ]
    "message" -> [
      SourceEvidence(
        "bluesky-social/atproto-website",
        "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        "src/app/[locale]/specs/data-model/en.mdx",
        29,
        46,
      ),
      SourceEvidence(
        "bluesky-social/atproto-website",
        "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        "src/app/[locale]/specs/event-stream/en.mdx",
        59,
        68,
      ),
      codec,
    ]
    _ -> [
      SourceEvidence(
        "bluesky-social/atproto-website",
        "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15",
        "src/app/[locale]/specs/event-stream/en.mdx",
        48,
        68,
      ),
      codec,
    ]
  }
  DecodeFailure(
    context.operation,
    context.phase,
    condition,
    Some(offset),
    evidence,
  )
}

pub fn semantic_failure(context: Context, condition: String) -> DecodeFailure {
  let value = failure(context, condition, 0)
  DecodeFailure(..value, offset: None)
}

pub fn decode(bytes: BitArray) -> Result(DataValue, DecodeFailure) {
  decode_exact(
    bytes,
    0,
    Context("com.atproto.sync.subscribeRepos", "message", Drisl),
  )
}

pub fn decode_exact(
  bytes: BitArray,
  offset: Int,
  context: Context,
) -> Result(DataValue, DecodeFailure) {
  use decoded <- result.try(decode_prefix(Cursor(bytes, offset), context))
  let #(value, cursor) = decoded
  case cursor.bytes {
    <<>> -> Ok(value)
    _ -> Error(failure(context, "trailing_bytes", cursor.offset))
  }
}

pub fn take(
  cursor: Cursor,
  size: Int,
  context: Context,
) -> Result(#(BitArray, Cursor), DecodeFailure) {
  case size >= 0 && size <= byte_size(cursor.bytes) {
    False -> Error(failure(context, "truncated_cbor", cursor.offset))
    True ->
      case cursor.bytes {
        <<part:bytes-size(size), rest:bytes>> ->
          Ok(#(part, Cursor(rest, cursor.offset + size)))
        _ -> Error(failure(context, "truncated_cbor", cursor.offset))
      }
  }
}

fn cbor_take(
  cursor: Cursor,
  size: Int,
  context: Context,
  start: Int,
) -> Result(#(BitArray, Cursor), DecodeFailure) {
  take(cursor, size, context)
  |> result.map_error(fn(_) { failure(context, "truncated_cbor", start) })
}

fn unsigned(bytes: BitArray, value: Int) -> Int {
  case bytes {
    <<byte, rest:bytes>> -> unsigned(rest, value * 256 + byte)
    _ -> value
  }
}

fn argument(
  minor: Int,
  cursor: Cursor,
  context: Context,
  start: Int,
) -> Result(#(Int, Cursor), DecodeFailure) {
  case minor {
    n if n < 24 -> Ok(#(n, cursor))
    24 | 25 | 26 | 27 -> {
      let #(size, minimum) = case minor {
        24 -> #(1, 24)
        25 -> #(2, 256)
        26 -> #(4, 65_536)
        _ -> #(8, 4_294_967_296)
      }
      use part <- result.try(cbor_take(cursor, size, context, start))
      let #(bytes, next) = part
      let value = unsigned(bytes, 0)
      case value >= minimum {
        True -> Ok(#(value, next))
        False -> Error(failure(context, "non_minimal", start))
      }
    }
    31 -> Error(failure(context, "indefinite_length", start))
    _ -> Error(failure(context, "invalid_cbor_argument", start))
  }
}

pub fn decode_prefix(
  cursor: Cursor,
  context: Context,
) -> Result(#(DataValue, Cursor), DecodeFailure) {
  let start = cursor.offset
  case cursor.bytes {
    <<head, rest:bytes>> -> {
      let major = head / 32
      let minor = head % 32
      let next = Cursor(rest, start + 1)
      case major {
        7 -> simple(minor, next, context, start)
        _ -> {
          use parsed <- result.try(argument(minor, next, context, start))
          let #(value, next) = parsed
          case major {
            0 -> Ok(#(DataInt(value), next))
            1 -> Ok(#(DataInt(-1 - value), next))
            2 | 3 -> {
              use part <- result.try(cbor_take(next, value, context, start))
              let #(bytes, next) = part
              case major {
                2 -> Ok(#(DataBytes(bytes), next))
                _ ->
                  case bit_array.to_string(bytes) {
                    Ok(text) -> Ok(#(DataText(text), next))
                    Error(_) -> Error(failure(context, "invalid_utf8", start))
                  }
              }
            }
            4 -> array(value, next, context, [])
            5 -> map(value, next, context, None, [])
            6 if value == 42 -> {
              use parsed <- result.try(decode_prefix(next, context))
              let #(tagged, next) = parsed
              case tagged {
                DataBytes(<<0, cid:bytes>>) -> {
                  use parsed_cid <- result.try(
                    cid_prefix(
                      Cursor(cid, next.offset - byte_size(cid)),
                      context,
                    )
                    |> result.map_error(fn(value) {
                      DecodeFailure(..value, offset: Some(start))
                    }),
                  )
                  let #(_, cid_rest) = parsed_cid
                  case cid_rest.bytes {
                    <<>> -> Ok(#(DataLink(cid), next))
                    _ -> Error(failure(context, "invalid_cid", start))
                  }
                }
                _ -> Error(failure(context, "invalid_cid", start))
              }
            }
            6 -> Error(failure(context, "invalid_tag", start))
            _ -> Error(failure(context, "invalid_simple", start))
          }
        }
      }
    }
    _ -> Error(failure(context, "truncated_cbor", start))
  }
}

fn simple(
  minor: Int,
  cursor: Cursor,
  context: Context,
  start: Int,
) -> Result(#(DataValue, Cursor), DecodeFailure) {
  case minor {
    20 -> Ok(#(DataBool(False), cursor))
    21 -> Ok(#(DataBool(True), cursor))
    22 -> Ok(#(DataNull, cursor))
    28 | 29 | 30 -> Error(failure(context, "invalid_cbor_argument", start))
    25 | 26 -> Error(failure(context, "invalid_float_width", start))
    27 -> {
      use part <- result.try(cbor_take(cursor, 8, context, start))
      let #(bytes, next) = part
      let bits = unsigned(bytes, 0)
      case bits / 4_503_599_627_370_496 % 2048 == 2047 {
        True -> Error(failure(context, "non_finite_float", start))
        False ->
          case bits == 9_223_372_036_854_775_808 && context.profile == Drisl {
            True -> Error(failure(context, "negative_zero", start))
            False ->
              case bytes {
                <<value:float-size(64)>> -> Ok(#(DataFloat(value), next))
                _ -> Error(failure(context, "non_finite_float", start))
              }
          }
      }
    }
    31 -> Error(failure(context, "indefinite_length", start))
    _ -> Error(failure(context, "invalid_simple", start))
  }
}

fn array(
  count: Int,
  cursor: Cursor,
  context: Context,
  values: List(DataValue),
) -> Result(#(DataValue, Cursor), DecodeFailure) {
  case count {
    0 -> Ok(#(DataArray(list.reverse(values)), cursor))
    _ -> {
      use parsed <- result.try(decode_prefix(cursor, context))
      let #(value, next) = parsed
      array(count - 1, next, context, [value, ..values])
    }
  }
}

fn less_bytes(left: BitArray, right: BitArray) -> Bool {
  case left, right {
    <<a, ar:bytes>>, <<b, br:bytes>> ->
      case a == b {
        True -> less_bytes(ar, br)
        False -> a < b
      }
    <<>>, <<_, _:bytes>> -> True
    _, _ -> False
  }
}

fn map(
  count: Int,
  cursor: Cursor,
  context: Context,
  previous: Option(BitArray),
  values: List(#(String, DataValue)),
) -> Result(#(DataValue, Cursor), DecodeFailure) {
  case count {
    0 -> Ok(#(DataMap(list.reverse(values)), cursor))
    _ -> {
      use parsed <- result.try(decode_prefix(cursor, context))
      let #(key, next) = parsed
      case key {
        DataText(text) -> {
          let bytes = bit_array.from_string(text)
          let ordered = case previous {
            None -> True
            Some(prev) ->
              byte_size(prev) < byte_size(bytes)
              || {
                byte_size(prev) == byte_size(bytes) && less_bytes(prev, bytes)
              }
          }
          case ordered {
            False ->
              Error(failure(
                context,
                case list.any(values, fn(pair) { pair.0 == text }) {
                  True -> "duplicate_map_key"
                  False -> "map_key_order"
                },
                cursor.offset,
              ))
            True -> {
              use parsed <- result.try(decode_prefix(next, context))
              let #(value, next) = parsed
              map(count - 1, next, context, Some(bytes), [
                #(text, value),
                ..values
              ])
            }
          }
        }
        _ -> Error(failure(context, "invalid_map_key", cursor.offset))
      }
    }
  }
}

pub fn byte_size(bytes: BitArray) -> Int {
  bit_array.byte_size(bytes)
}

pub fn varint(
  cursor: Cursor,
  context: Context,
) -> Result(#(Int, Cursor), DecodeFailure) {
  varint_loop(cursor, context, cursor.offset, 0, 1)
}

fn varint_loop(
  cursor: Cursor,
  context: Context,
  start: Int,
  value: Int,
  factor: Int,
) -> Result(#(Int, Cursor), DecodeFailure) {
  case cursor.bytes {
    <<byte, rest:bytes>> -> {
      let next = Cursor(rest, cursor.offset + 1)
      let value = value + byte % 128 * factor
      case byte < 128 {
        True -> Ok(#(value, next))
        False -> varint_loop(next, context, start, value, factor * 128)
      }
    }
    _ -> Error(failure(context, "truncated_varint", start))
  }
}

pub fn cid_prefix(
  cursor: Cursor,
  context: Context,
) -> Result(#(BitArray, Cursor), DecodeFailure) {
  cid_inner(cursor, context)
  |> result.map_error(fn(value) {
    case value.condition {
      "truncated_cbor" | "truncated_varint" ->
        failure(context, "truncated_cid", cursor.offset)
      _ -> DecodeFailure(..value, offset: Some(cursor.offset))
    }
  })
}

fn cid_inner(
  cursor: Cursor,
  context: Context,
) -> Result(#(BitArray, Cursor), DecodeFailure) {
  let original = cursor
  case cursor.bytes {
    <<18, 32, _:bytes>> -> take(cursor, 34, context)
    _ -> {
      use version <- result.try(varint(cursor, context))
      let #(version, cursor) = version
      case version {
        1 -> {
          use codec <- result.try(varint(cursor, context))
          let #(_, cursor) = codec
          use hash <- result.try(varint(cursor, context))
          let #(_, cursor) = hash
          use length <- result.try(varint(cursor, context))
          let #(length, cursor) = length
          use digest <- result.try(take(cursor, length, context))
          let #(_, next) = digest
          use full <- result.try(take(
            original,
            next.offset - original.offset,
            context,
          ))
          Ok(#(full.0, next))
        }
        _ -> Error(failure(context, "invalid_cid_version", original.offset))
      }
    }
  }
}

pub fn field(value: DataValue, name: String) -> Option(DataValue) {
  case value {
    DataMap(pairs) ->
      case list.find(pairs, fn(pair) { pair.0 == name }) {
        Ok(pair) -> Some(pair.1)
        Error(_) -> None
      }
    _ -> None
  }
}

pub fn hex(bytes: BitArray) -> String {
  hex_digits(bytes, [])
}

fn hex_digits(bytes: BitArray, digits: List(String)) -> String {
  case bytes {
    <<byte, rest:bytes>> ->
      hex_digits(rest, [
        string.slice("0123456789abcdef", byte % 16, 1),
        string.slice("0123456789abcdef", byte / 16, 1),
        ..digits
      ])
    _ -> digits |> list.reverse |> string.join("")
  }
}

fn base_digits(
  bytes: BitArray,
  alphabet: String,
  width: Int,
  buffer: Int,
  bits: Int,
  output: List(String),
) -> String {
  case bits >= width {
    True -> {
      let divisor = power2(bits - width)
      base_digits(bytes, alphabet, width, buffer % divisor, bits - width, [
        string.slice(alphabet, buffer / divisor, 1),
        ..output
      ])
    }
    False ->
      case bytes {
        <<byte, rest:bytes>> ->
          base_digits(
            rest,
            alphabet,
            width,
            buffer * 256 + byte,
            bits + 8,
            output,
          )
        _ -> {
          let output = case bits {
            0 -> output
            _ -> [
              string.slice(alphabet, buffer * power2(width - bits), 1),
              ..output
            ]
          }
          output |> list.reverse |> string.join("")
        }
      }
  }
}

fn power2(exponent: Int) -> Int {
  case exponent {
    0 -> 1
    _ -> 2 * power2(exponent - 1)
  }
}

pub fn atproto_bytes_policy() -> types.BytesPolicy {
  types.BytesPolicy(
    types.ProfileRef(
      "atproto-data-model",
      "1",
      "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2",
    ),
    True,
    types.Standard,
    True,
    Some("binary"),
  )
}

pub fn bit_array_to_bytes(bytes: BitArray) -> List(Int) {
  collect_bytes(bytes, [])
}

fn collect_bytes(bytes: BitArray, acc: List(Int)) -> List(Int) {
  case bytes {
    <<byte, rest:bytes>> -> collect_bytes(rest, [byte, ..acc])
    _ -> list.reverse(acc)
  }
}

pub fn data_json(value: DataValue) -> Result(json.JsonValue, DecodeFailure) {
  case value {
    DataNull -> Ok(json.JsonValueNull)
    DataBool(value) -> Ok(json.JsonValueBool(value))
    DataInt(value) -> Ok(json.JsonValueNum(value))
    DataFloat(value) -> Ok(json.JsonValueDec(float.to_string(value)))
    DataText(value) -> Ok(json.JsonValueStr(value))
    DataBytes(bytes) -> {
      let policy = atproto_bytes_policy()
      use encoded <- result.try(
        base64.encode(
          bit_array_to_bytes(bytes),
          policy.padding_optional,
          policy.alphabet,
        )
        |> result.replace_error(semantic_failure(
          Context("com.atproto.sync.subscribeRepos", "message", Drisl),
          "invalid_bytes",
        )),
      )
      Ok(json.JsonValueObj([#("$bytes", json.JsonValueStr(encoded))]))
    }
    DataLink(bytes) ->
      Ok(
        json.JsonValueObj([
          #(
            "$link",
            json.JsonValueStr(
              "b"
              <> base_digits(
                bytes,
                "abcdefghijklmnopqrstuvwxyz234567",
                5,
                0,
                0,
                [],
              ),
            ),
          ),
        ]),
      )
    DataArray(values) -> {
      use items <- result.map(list.try_map(values, data_json))
      json.JsonValueArr(items)
    }
    DataMap(pairs) -> {
      use members <- result.map(
        list.try_map(pairs, fn(pair) {
          use member <- result.map(data_json(pair.1))
          #(pair.0, member)
        }),
      )
      json.JsonValueObj(members)
    }
  }
}

pub fn optional_string(value: Option(String)) -> json.JsonValue {
  case value {
    None -> json.JsonValueNull
    Some(text) -> json.JsonValueStr(text)
  }
}

pub fn failure_json(value: DecodeFailure) -> json.JsonValue {
  json.JsonValueObj([
    #("kind", json.JsonValueStr("failure")),
    #("operation", json.JsonValueStr(value.operation)),
    #("phase", json.JsonValueStr(value.phase)),
    #("condition", json.JsonValueStr(value.condition)),
    #("offset", case value.offset {
      None -> json.JsonValueNull
      Some(offset) -> json.JsonValueNum(offset)
    }),
  ])
}

pub fn json_string(value: json.JsonValue) -> Result(String, Nil) {
  values.encode_wire(value) |> result.map_error(fn(_) { Nil })
}
