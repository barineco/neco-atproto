// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import lib
import neco_atproto/drisl
import neco_atproto/lexicon
import neco_atproto/stream.{InvalidBytesWire, Message, RawStreamFrame}
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_base64 as base64
import necoherence/semantic_generation_native as native
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

const standard_alphabet =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

fn deterministic_inputs() -> List(List(Int)) {
  let lengths =
    int.range(from: 0, to: 65, with: [], run: fn(acc, len) { [len, ..acc] })
    |> list.reverse
    |> list.append([192, 193, 256])
  list.flat_map(lengths, fn(len) {
    let zeros = list.repeat(0, len)
    let ones = list.repeat(255, len)
    let seq =
      int.range(from: 0, to: len, with: [], run: fn(acc, idx) {
        [idx % 256, ..acc]
      })
      |> list.reverse
    [zeros, ones, seq]
  })
}

fn bytes_to_bit_array(bytes: List(Int)) -> BitArray {
  list.fold(bytes, <<>>, fn(acc, byte) { <<acc:bits, byte:8>> })
}

fn reference_unpadded_encode(bytes: List(Int)) -> String {
  encode_ref_loop(bytes, [])
}

fn encode_ref_loop(bytes: List(Int), acc: List(String)) -> String {
  case bytes {
    [] -> string.concat(list.reverse(acc))
    [a, b, c, ..rest] -> {
      let d0 = string.slice(standard_alphabet, a / 4, 1)
      let d1 = string.slice(standard_alphabet, a % 4 * 16 + b / 16, 1)
      let d2 = string.slice(standard_alphabet, b % 16 * 4 + c / 64, 1)
      let d3 = string.slice(standard_alphabet, c % 64, 1)
      encode_ref_loop(rest, [d3, d2, d1, d0, ..acc])
    }
    [a, b] -> {
      let d0 = string.slice(standard_alphabet, a / 4, 1)
      let d1 = string.slice(standard_alphabet, a % 4 * 16 + b / 16, 1)
      let d2 = string.slice(standard_alphabet, b % 16 * 4, 1)
      string.concat(list.reverse([d2, d1, d0, ..acc]))
    }
    [a] -> {
      let d0 = string.slice(standard_alphabet, a / 4, 1)
      let d1 = string.slice(standard_alphabet, a % 4 * 16, 1)
      string.concat(list.reverse([d1, d0, ..acc]))
    }
  }
}

fn is_standard_alphabet_only(text: String) -> Bool {
  text
  |> string.to_graphemes
  |> list.all(fn(ch) { string.contains(standard_alphabet, ch) })
}

fn cbor_text(value: String) -> BitArray {
  let utf8 = bit_array.from_string(value)
  let size = bit_array.byte_size(utf8)
  case size < 24 {
    True -> {
      let tag = 96 + size
      <<tag, utf8:bits>>
    }
    False -> <<120, size, utf8:bits>>
  }
}

fn cbor_bytes(bytes: BitArray) -> BitArray {
  let size = bit_array.byte_size(bytes)
  case size <= 23 {
    True -> {
      let tag = 64 + size
      <<tag, bytes:bits>>
    }
    False ->
      case size <= 255 {
        True -> <<88, size, bytes:bits>>
        False -> <<89, size:16, bytes:bits>>
      }
  }
}

fn build_sync_payload(blocks: BitArray) -> BitArray {
  <<
    165,
    cbor_text("did"):bits,
    cbor_text("did:plc:ewvi7nxzyoun6zhxrhs64oiz"):bits,
    cbor_text("rev"):bits,
    cbor_text("3jzfcijpj2z2a"):bits,
    cbor_text("seq"):bits,
    1,
    cbor_text("time"):bits,
    cbor_text("2026-10-05T00:00:00.000Z"):bits,
    cbor_text("blocks"):bits,
    cbor_bytes(blocks):bits,
  >>
}

fn strip_rfc_padding(text: String) -> String {
  case string.ends_with(text, "=") {
    True -> strip_rfc_padding(string.drop_end(text, 1))
    False -> text
  }
}

pub fn deterministic_vectors_and_entries_test() {
  let policy = drisl.atproto_bytes_policy()
  let assert Ok(ctx) = lib.initialize_context()

  list.each(deterministic_inputs(), fn(input) {
    let expected = reference_unpadded_encode(input)
    let assert Ok(encoded) = native.encode_bytes_with_policy(policy, input)
    let assert True = encoded == expected
    let assert False = string.contains(encoded, "=")
    let assert True = is_standard_alphabet_only(encoded)
    let assert Ok(decoded) =
      native.decode_bytes_with_policy_checked(policy, encoded)
    let assert True = decoded == input

    let raw_bits = bytes_to_bit_array(input)
    let assert Ok(drisl_json) = drisl.data_json(drisl.DataBytes(raw_bits))
    let assert True =
      drisl_json
      == json.JsonValueObj([#("$bytes", json.JsonValueStr(expected))])

    let assert Ok(message) =
      lib.decode_message_with_context(
        ctx,
        RawStreamFrame(1, Some("#sync"), build_sync_payload(raw_bits)),
      )
    let assert Ok(json.JsonValueObj(envelope)) =
      lib.normalize_message(ctx, message)
    let assert Ok(json.JsonValueObj(fields)) = list.key_find(envelope, "value")
    let assert Ok(blocks_json) = list.key_find(fields, "blocks")
    let assert True =
      blocks_json
      == json.JsonValueObj([#("$bytes", json.JsonValueStr(expected))])
  })

  let bytes_192 = list.repeat(0xab, 192)
  let assert Ok(enc_192) = native.encode_bytes_with_policy(policy, bytes_192)
  let assert 256 = string.length(enc_192)
  let assert Ok(dec_192) =
    native.decode_bytes_with_policy_checked(policy, enc_192)
  let assert True = dec_192 == bytes_192

  let bytes_193 = list.repeat(0xab, 193)
  let assert Ok(enc_193) = native.encode_bytes_with_policy(policy, bytes_193)
  let assert 258 = string.length(enc_193)
  let padded_193 = enc_193 <> "=="
  let assert 260 = string.length(padded_193)
  let assert Ok(dec_193_unpadded) =
    native.decode_bytes_with_policy_checked(policy, enc_193)
  let assert True = dec_193_unpadded == bytes_193
  let assert Ok(dec_193_padded) =
    native.decode_bytes_with_policy_checked(policy, padded_193)
  let assert True = dec_193_padded == bytes_193

  let bytes_256 = list.repeat(0xcd, 256)
  let assert Ok(enc_256) = native.encode_bytes_with_policy(policy, bytes_256)
  let assert 342 = string.length(enc_256)
  let assert Ok(dec_256) =
    native.decode_bytes_with_policy_checked(policy, enc_256)
  let assert True = dec_256 == bytes_256
}

pub fn rfc4648_and_five_condition_rejections_test() {
  let policy = drisl.atproto_bytes_policy()

  let rfc_vectors = [
    #("", ""),
    #("f", "Zg=="),
    #("fo", "Zm8="),
    #("foo", "Zm9v"),
    #("foob", "Zm9vYg=="),
    #("fooba", "Zm9vYmE="),
    #("foobar", "Zm9vYmFy"),
  ]
  list.each(rfc_vectors, fn(pair) {
    let raw = drisl.bit_array_to_bytes(bit_array.from_string(pair.0))
    let padded = pair.1
    let unpadded = strip_rfc_padding(padded)
    let assert Ok(decoded_padded) =
      native.decode_bytes_with_policy_checked(policy, padded)
    let assert True = decoded_padded == raw
    let assert Ok(encoded) = native.encode_bytes_with_policy(policy, raw)
    let assert True = encoded == unpadded
    let assert Ok(decoded_unpadded) =
      native.decode_bytes_with_policy_checked(policy, unpadded)
    let assert True = decoded_unpadded == raw
  })

  list.each(["AQ", "AQ=="], fn(accepted) {
    let assert Ok(decoded) =
      native.decode_bytes_with_policy_checked(policy, accepted)
    let assert True = decoded == [1]
  })

  let rejections = [
    #("-_8=", base64.InvalidCharacter(0, 45), "InvalidCharacter"),
    #("AQ=", base64.PaddingCount(2, 1), "PaddingCount"),
    #("AQ===", base64.PaddingCount(2, 3), "PaddingCount"),
    #("AQ=ID", base64.PaddingPosition(2), "PaddingPosition"),
    #("A", base64.InvalidLength, "InvalidLength"),
    #("AQIDB", base64.InvalidLength, "InvalidLength"),
    #("=", base64.PaddingCount(0, 1), "PaddingCount"),
    #("==", base64.PaddingCount(0, 2), "PaddingCount"),
    #("AR", base64.NonZeroPaddingBits(1), "NonZeroPaddingBits"),
    #("AR==", base64.NonZeroPaddingBits(1), "NonZeroPaddingBits"),
  ]
  list.each(rejections, fn(item) {
    let assert Error(base64.BytesCodecFailure(condition)) =
      native.decode_bytes_with_policy_checked(policy, item.0)
    let assert True = condition == item.1

    let wrapped = json.JsonValueObj([#("$bytes", json.JsonValueStr(item.0))])
    let assert Error(InvalidBytesWire(
      norm_path,
      norm_observed,
      base64.BytesCodecFailure(norm_condition),
    )) = stream.normalize_bytes_wire(wrapped)
    let assert True = norm_path == [types.Field("$bytes")]
    let assert True = norm_observed == item.0
    let assert True = norm_condition == item.1

    let nested = json.JsonValueObj([#("items", json.JsonValueArr([wrapped]))])
    let assert Error(InvalidBytesWire(
      nested_path,
      _,
      base64.BytesCodecFailure(nested_condition),
    )) = stream.normalize_bytes_wire(nested)
    let assert True =
      nested_path
      == [types.Field("items"), types.Index(0), types.Field("$bytes")]
    let assert True = nested_condition == item.1

    let assert Error(runtime.Constraint(validation.Rejected(failure))) =
      stream.normalize_message_wire(
        "#info",
        json.JsonValueObj([
          #("name", json.JsonValueStr("FutureInfo")),
          #("extra", wrapped),
        ]),
        None,
      )
    let assert True =
      failure.value_path == [types.Field("extra"), types.Field("$bytes")]
    let assert True = failure.condition == types.FormatFailureCondition(item.2)
    let assert True =
      failure.observed == types.Present(json.JsonValueStr(item.0))
  })
}

pub fn lexicon_and_stream_normalization_boundaries_test() {
  let assert Ok(ctx) = lib.initialize_context()
  let codec_ctx = wire.codec_context(ctx)

  let assert Ok(bytes_one) = drisl.data_json(drisl.DataBytes(<<255>>))
  let assert True =
    bytes_one == json.JsonValueObj([#("$bytes", json.JsonValueStr("/w"))])
  let assert Ok(bytes_two) = drisl.data_json(drisl.DataBytes(<<255, 0>>))
  let assert True =
    bytes_two == json.JsonValueObj([#("$bytes", json.JsonValueStr("/wA"))])

  let assert Ok(normalized_padded) =
    stream.normalize_bytes_wire(
      json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ=="))]),
    )
  let assert True =
    normalized_padded
    == json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ"))])

  let assert Ok(fresh_sync) =
    lexicon.new_comatprotosyncsubscriberepossyncdefssync(
      codec_ctx,
      lexicon.ComAtprotoSyncSubscribeReposSyncDefsSyncPayload(
        types.Present(lexicon.preserved_bytes([1])),
        types.Present("did:plc:ewvi7nxzyoun6zhxrhs64oiz"),
        types.Present("3jzfcijpj2z2a"),
        types.Present(1),
        types.Present("2026-10-05T00:00:00.000Z"),
        [],
      ),
    )
  let assert Ok(json.JsonValueObj(fresh_fields)) =
    lexicon.to_value_comatprotosyncsubscriberepossyncdefssync(
      codec_ctx,
      fresh_sync,
    )
  let assert Ok(fresh_blocks) = list.key_find(fresh_fields, "blocks")
  let assert True =
    fresh_blocks == json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ"))])

  let padded_sync_wire =
    json.JsonValueObj([
      #("$type", json.JsonValueStr("com.atproto.sync.subscribeRepos#sync")),
      #("blocks", json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ=="))])),
      #("did", json.JsonValueStr("did:plc:ewvi7nxzyoun6zhxrhs64oiz")),
      #("rev", json.JsonValueStr("3jzfcijpj2z2a")),
      #("seq", json.JsonValueNum(1)),
      #("time", json.JsonValueStr("2026-10-05T00:00:00.000Z")),
    ])
  let assert Ok(decoded_padded_msg) =
    lexicon.from_value_com_atproto_sync_subscriberepos(
      codec_ctx,
      padded_sync_wire,
    )
  let assert Ok(json.JsonValueObj(preserved_fields)) =
    lexicon.to_value_comatprotosyncsubscribereposdefsmainmessageschema(
      codec_ctx,
      decoded_padded_msg,
    )
  let assert Ok(preserved_blocks) = list.key_find(preserved_fields, "blocks")
  let assert True =
    preserved_blocks
    == json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ=="))])

  let assert Ok(json.JsonValueObj(norm_envelope)) =
    stream.normalize_message(ctx, Message("#sync", decoded_padded_msg, None))
  let assert Ok(json.JsonValueObj(norm_fields)) =
    list.key_find(norm_envelope, "value")
  let assert Ok(norm_blocks) = list.key_find(norm_fields, "blocks")
  let assert True =
    norm_blocks == json.JsonValueObj([#("$bytes", json.JsonValueStr("AQ"))])

  list.each(["AR", "AR==", "-_8=", "AQ=", "AQ=ID", "A", "="], fn(invalid) {
    let bad_sync =
      json.JsonValueObj([
        #(
          "blocks",
          json.JsonValueObj([#("$bytes", json.JsonValueStr(invalid))]),
        ),
        #("did", json.JsonValueStr("did:plc:ewvi7nxzyoun6zhxrhs64oiz")),
        #("rev", json.JsonValueStr("3jzfcijpj2z2a")),
        #("seq", json.JsonValueNum(1)),
        #("time", json.JsonValueStr("2026-10-05T00:00:00.000Z")),
      ])
    let assert Error(_) =
      lexicon.from_value_com_atproto_sync_subscriberepos_sync(
        codec_ctx,
        bad_sync,
      )
  })
}
