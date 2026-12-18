import gleam/list
import gleam/option.{None, Some}
import lib
import neco_atproto/car.{type CarLimits, CarBlock, CarEnvelope, CarLimits}
import neco_atproto/drisl.{
  Context, DagCbor, DataFloat, DataInt, DataMap, DataText, DecodeFailure,
}
import neco_atproto/lexicon
import neco_atproto/stream.{
  ErrorMessage, Ignored, Message, RawStreamFrame, Structural,
}
import necoherence/exact_json as json
import necoherence/semantic_generation_values as values
import necoherence/semantic_types as types

fn limits() -> CarLimits {
  CarLimits(1024, 10, 1024)
}

fn cid() -> BitArray {
  <<1, 85, 0, 1, 65>>
}

fn header(root: BitArray) -> BitArray {
  <<
    162,
    101,
    "roots":utf8,
    129,
    216,
    42,
    70,
    0,
    root:bits,
    103,
    "version":utf8,
    1,
  >>
}

fn archive() -> BitArray {
  <<26, header(cid()):bits, 8, cid():bits, 255, 0, 128>>
}

fn frame(payload: BitArray) -> BitArray {
  <<162, 97, "t":utf8, 103, "#commit":utf8, 98, "op":utf8, 1, payload:bits>>
}

fn error(bytes: BitArray, condition: String, offset: Int) {
  let assert Error(failure) = drisl.decode(bytes)
  let assert True = failure.condition == condition
  let assert Some(found) = failure.offset
  let assert True = found == offset
}

pub fn car_preserves_roots_opaque_data_and_section_positions_test() {
  let assert Ok(CarEnvelope(
    1,
    roots,
    [CarBlock(offset, length, block_cid, data)],
  )) = lib.decode_car(archive(), limits())
  let assert True = roots == [cid()]
  let assert True = offset == 27
  let assert True = length == 9
  let assert True = block_cid == cid()
  let assert True = data == <<255, 0, 128>>
}

pub fn car_limits_accept_exact_data_size_and_reject_excess_test() {
  let assert Ok(_) = lib.decode_car(archive(), CarLimits(36, 1, 3))
  let assert Error(DecodeFailure(_, "limits", "max_bytes", None, _)) =
    lib.decode_car(archive(), CarLimits(35, 1, 3))
  let assert Error(DecodeFailure(_, "limits", "max_blocks", None, _)) =
    lib.decode_car(archive(), CarLimits(36, 0, 3))
  let assert Error(DecodeFailure(_, "limits", "max_block_bytes", None, _)) =
    lib.decode_car(archive(), CarLimits(36, 1, 2))
}

pub fn car_root_cid_is_bounded_by_tagged_bytes_test() {
  let malformed = <<
    162,
    101,
    "roots":utf8,
    129,
    216,
    42,
    70,
    0,
    1,
    85,
    0,
    2,
    65,
    103,
    "version":utf8,
    1,
  >>
  let assert Error(DecodeFailure(_, "car_header", "truncated_cid", Some(9), _)) =
    lib.decode_car(<<26, malformed:bits, 8, cid():bits, 255, 0, 128>>, limits())
}

pub fn car_header_with_no_sections_and_unrelated_root_is_structurally_valid_test() {
  let assert Ok(CarEnvelope(1, roots, [])) =
    lib.decode_car(<<26, header(cid()):bits>>, limits())
  let assert True = roots == [cid()]
}

pub fn car_duplicate_blocks_are_preserved_test() {
  let assert Ok(CarEnvelope(_, _, [first, second])) =
    lib.decode_car(<<archive():bits, 8, cid():bits, 255, 0, 128>>, limits())
  let assert True = first.cid == second.cid
  let assert True = second.offset == 36
}

pub fn car_rejects_missing_and_invalid_header_fields_test() {
  let assert Error(DecodeFailure(_, "car_header", "invalid_header", None, _)) =
    lib.decode_car(<<1, 160>>, limits())
  let assert Error(DecodeFailure(_, "car_header", "invalid_version", None, _)) =
    lib.decode_car(
      <<17, 162, 101, "roots":utf8, 128, 103, "version":utf8, 2>>,
      limits(),
    )
  let assert Error(DecodeFailure(_, "car_header", "invalid_roots", None, _)) =
    lib.decode_car(
      <<17, 162, 101, "roots":utf8, 128, 103, "version":utf8, 1>>,
      limits(),
    )
}

pub fn car_truncation_keeps_phase_and_start_offset_test() {
  let assert Error(DecodeFailure(
    _,
    "car_header_varint",
    "truncated_varint",
    Some(0),
    _,
  )) = lib.decode_car(<<128>>, limits())
  let assert Error(DecodeFailure(
    _,
    "car_header",
    "truncated_header",
    Some(1),
    _,
  )) = lib.decode_car(<<26, 162>>, limits())
  let assert Error(DecodeFailure(
    _,
    "car_section_varint",
    "truncated_varint",
    Some(27),
    _,
  )) = lib.decode_car(<<26, header(cid()):bits, 128>>, limits())
  let assert Error(DecodeFailure(
    _,
    "car_section",
    "truncated_section",
    Some(27),
    _,
  )) = lib.decode_car(<<26, header(cid()):bits, 8, 1>>, limits())
}

pub fn drisl_rejects_nonminimal_and_indefinite_encodings_test() {
  error(<<24, 1>>, "non_minimal", 0)
  error(<<88, 1, 0>>, "non_minimal", 0)
  error(<<217, 0, 42, 64>>, "non_minimal", 0)
  error(<<159, 255>>, "indefinite_length", 0)
  error(<<28>>, "invalid_cbor_argument", 0)
  error(<<252>>, "invalid_cbor_argument", 0)
}

pub fn drisl_rejects_invalid_map_keys_duplicates_and_order_test() {
  error(<<161, 1, 0>>, "invalid_map_key", 1)
  error(<<162, 97, 97, 0, 97, 97, 1>>, "duplicate_map_key", 4)
  error(<<162, 97, 98, 0, 97, 97, 1>>, "map_key_order", 4)
  error(<<162, 98, 97, 97, 0, 97, 122, 1>>, "map_key_order", 5)
}

pub fn drisl_rejects_invalid_utf8_simple_tags_and_trailing_bytes_test() {
  error(<<97, 255>>, "invalid_utf8", 0)
  error(<<247>>, "invalid_simple", 0)
  error(<<192, 0>>, "invalid_tag", 0)
  error(<<0, 0>>, "trailing_bytes", 1)
}

pub fn drisl_truncated_tokens_report_token_start_test() {
  error(<<25, 1>>, "truncated_cbor", 0)
  error(<<99, 97>>, "truncated_cbor", 0)
  error(<<129>>, "truncated_cbor", 1)
  error(<<161, 97, 97>>, "truncated_cbor", 3)
}

pub fn drisl_float64_and_dagcbor_negative_zero_have_distinct_profiles_test() {
  let assert Ok(DataFloat(1.5)) = drisl.decode(<<251, 1.5:float-size(64)>>)
  error(<<249, 0, 0>>, "invalid_float_width", 0)
  error(<<251, 127, 240, 0, 0, 0, 0, 0, 0>>, "non_finite_float", 0)
  error(<<251, 128, 0, 0, 0, 0, 0, 0, 0>>, "negative_zero", 0)
  let assert Ok(DataFloat(_)) =
    drisl.decode_exact(
      <<251, 128, 0, 0, 0, 0, 0, 0, 0>>,
      0,
      Context("com.atproto.sync.getRepo", "car_header", DagCbor),
    )
}

pub fn frame_preserves_payload_and_decodes_known_variant_test() {
  let payload = <<162, 97, "x":utf8, 1, 100, "name":utf8, 104, "NewValue":utf8>>
  let assert Ok(raw) = lib.decode_frame(frame(payload))
  let assert True = raw.payload == payload
  let assert Ok(Message("#info", typed, None)) =
    lib.decode_message(RawStreamFrame(1, Some("#info"), raw.payload))
  let assert lexicon.ComAtprotoSyncSubscribeReposDefsMainMessageSchemaComAtprotoSyncSubscribeReposInfo(
    info,
  ) = lexicon.value_comatprotosyncsubscribereposdefsmainmessageschema(typed)
  let info_payload = lexicon.preserved_product_value(info)
  let assert types.Present("NewValue") = info_payload.name
  let assert Ok(json.JsonValueNum(1)) = list.key_find(info_payload.extras, "x")
}

pub fn frame_header_fields_take_precedence_over_payload_syntax_test() {
  let assert Error(DecodeFailure(_, "frame_header", "missing_type", None, _)) =
    lib.decode_frame(<<161, 98, "op":utf8, 1, 255>>)
  let assert Error(DecodeFailure(
    _,
    "frame_header",
    "invalid_frame_header",
    None,
    _,
  )) = lib.decode_frame(<<160, 255>>)
  let assert Error(DecodeFailure(
    _,
    "frame_payload",
    "truncated_cbor",
    Some(15),
    _,
  )) = lib.decode_frame(frame(<<>>))
  let assert Error(DecodeFailure(
    _,
    "frame_payload",
    "trailing_bytes",
    Some(16),
    _,
  )) = lib.decode_frame(frame(<<160, 0>>))
}

pub fn unknown_frames_require_valid_drisl_then_ignore_model_constraints_test() {
  let assert Ok(raw) =
    lib.decode_frame(<<161, 98, "op":utf8, 2, 251, 1.5:float-size(64)>>)
  let assert Ok(Ignored(2, None)) = lib.decode_message(raw)
  let assert Ok(unknown) =
    lib.decode_frame(<<
      162,
      97,
      "t":utf8,
      102,
      "#other":utf8,
      98,
      "op":utf8,
      1,
      251,
      1.5:float-size(64),
    >>)
  let assert Ok(Ignored(1, Some("#other"))) = lib.decode_message(unknown)
  let assert Error(DecodeFailure(
    _,
    "frame_payload",
    "invalid_simple",
    Some(5),
    _,
  )) = lib.decode_frame(<<161, 98, "op":utf8, 2, 247>>)
}

pub fn message_at_model_rejects_floats_integer_overflow_and_unblessed_links_test() {
  let assert Error(Structural(DecodeFailure(
    _,
    "message",
    "float_not_allowed",
    None,
    _,
  ))) =
    lib.decode_message(
      RawStreamFrame(1, Some("#commit"), <<251, 1.5:float-size(64)>>),
    )
  let assert Error(Structural(DecodeFailure(
    _,
    "message",
    "integer_range",
    None,
    _,
  ))) =
    lib.decode_message(
      RawStreamFrame(1, Some("#commit"), <<27, 128, 0, 0, 0, 0, 0, 0, 0>>),
    )
  let assert Error(Structural(DecodeFailure(
    _,
    "message",
    "cid_profile",
    None,
    _,
  ))) =
    lib.decode_message(
      RawStreamFrame(1, Some("#commit"), <<216, 42, 70, 0, cid():bits>>),
    )
  let assert Error(Structural(DecodeFailure(
    _,
    "message",
    "invalid_payload",
    None,
    _,
  ))) = lib.decode_message(RawStreamFrame(1, Some("#commit"), <<1>>))
}

pub fn error_frames_decode_optional_message_and_reject_wrong_field_types_test() {
  let assert Ok(raw) =
    lib.decode_frame(<<
      161,
      98,
      "op":utf8,
      32,
      161,
      101,
      "error":utf8,
      100,
      "Oops":utf8,
    >>)
  let assert Ok(ErrorMessage("Oops", None)) = lib.decode_message(raw)
  let assert Ok(ErrorMessage("Oops", Some("bad"))) =
    lib.decode_message(
      RawStreamFrame(-1, None, <<
        162,
        101,
        "error":utf8,
        100,
        "Oops":utf8,
        103,
        "message":utf8,
        99,
        "bad":utf8,
      >>),
    )
  let assert Error(Structural(DecodeFailure(
    _,
    "message",
    "invalid_error",
    None,
    _,
  ))) =
    lib.decode_message(RawStreamFrame(-1, None, <<161, 101, "error":utf8, 1>>))
}

pub fn normalization_preserves_bytes_links_and_json_shape_test() {
  let assert Ok(context) = lib.initialize_context()
  let blessed = <<1, 85, 18, 32, 0:size(256)>>
  let assert Ok(message) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#info"), <<
        164,
        97,
        "b":utf8,
        66,
        255,
        0,
        97,
        "l":utf8,
        216,
        42,
        88,
        37,
        0,
        blessed:bits,
        99,
        "max":utf8,
        27,
        127,
        255,
        255,
        255,
        255,
        255,
        255,
        255,
        100,
        "name":utf8,
        104,
        "NewValue":utf8,
      >>),
    )
  let assert Message("#info", _, None) = message
  let assert Ok(normalized) = lib.normalize_message(context, message)
  let assert json.JsonValueObj(envelope) = normalized
  let assert Ok(json.JsonValueObj(fields)) = list.key_find(envelope, "value")
  let assert Ok(json.JsonValueObj([#("$bytes", json.JsonValueStr("/wA"))])) =
    list.key_find(fields, "b")
  let assert Ok(json.JsonValueObj([#("$link", json.JsonValueStr(link))])) =
    list.key_find(fields, "l")
  let assert Ok(json.JsonValueNum(9_223_372_036_854_775_807)) =
    list.key_find(fields, "max")
  let assert Ok(json.JsonValueStr("NewValue")) = list.key_find(fields, "name")
  let assert Error(Nil) = list.key_find(fields, "$type")
  let assert True =
    link == "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let assert Ok(min_message) =
    lib.decode_message_with_context(
      context,
      RawStreamFrame(1, Some("#info"), <<
        162,
        99,
        "min":utf8,
        59,
        127,
        255,
        255,
        255,
        255,
        255,
        255,
        255,
        100,
        "name":utf8,
        104,
        "NewValue":utf8,
      >>),
    )
  let assert Ok(min_normalized) = lib.normalize_message(context, min_message)
  let assert json.JsonValueObj(min_envelope) = min_normalized
  let assert Ok(json.JsonValueObj(min_fields)) =
    list.key_find(min_envelope, "value")
  let assert Ok(json.JsonValueNum(-9_223_372_036_854_775_808)) =
    list.key_find(min_fields, "min")
  let assert Ok(json.JsonValueStr("NewValue")) =
    list.key_find(min_fields, "name")
  let assert Error(Nil) = list.key_find(min_fields, "$type")
}

pub fn failure_values_retain_operation_and_source_evidence_test() {
  let assert Error(failure) = lib.decode_car(<<>>, limits())
  let assert True = failure.operation == "com.atproto.sync.getRepo"
  let assert [_, _] = failure.source_evidence
  let assert Ok(DataMap([#("a", DataText("value")), #("bb", DataInt(2))])) =
    drisl.decode(<<162, 97, "a":utf8, 101, "value":utf8, 98, "bb":utf8, 2>>)
}

pub fn json_string_preserves_exact_values_and_invalid_result_test() {
  let value =
    json.JsonValueObj([
      #("decimal", json.JsonValueDec("1.23456789")),
      #(
        "items",
        json.JsonValueArr([
          json.JsonValueNull,
          json.JsonValueBool(True),
          json.JsonValueNum(9_223_372_036_854_775_808),
        ]),
      ),
      #("text", json.JsonValueStr("é\n\"")),
    ])
  let assert Ok(encoded) = drisl.json_string(value)
  let assert Ok(decoded) = values.parse_wire(encoded)
  let assert True = decoded == value
  let assert Error(Nil) = drisl.json_string(json.JsonValueDec("invalid"))
}
