import gleam/list
import gleam/option.{None, Some}
import gleam/result
import neco_atproto/drisl.{type DecodeFailure, type Cursor, Context, Cursor, DagCbor, DataArray, DataInt, DataLink, DataMap}
import necoherence/exact_json as json

pub type CarLimits { CarLimits(max_bytes: Int, max_blocks: Int, max_block_bytes: Int) }
pub type CarBlock { CarBlock(offset: Int, length: Int, cid: BitArray, data: BitArray) }
pub type CarEnvelope { CarEnvelope(version: Int, roots: List(BitArray), blocks: List(CarBlock)) }

fn context(phase: String) -> drisl.Context { Context("com.atproto.sync.getRepo", phase, DagCbor) }

pub fn decode_car(bytes: BitArray, limits: CarLimits) -> Result(CarEnvelope, DecodeFailure) {
  case drisl.byte_size(bytes) > limits.max_bytes {
    True -> Error(drisl.semantic_failure(context("limits"), "max_bytes"))
    False -> {
      use parsed <- result.try(drisl.varint(Cursor(bytes, 0), context("car_header_varint")))
      let #(length, cursor) = parsed
      use bounded <- result.try(drisl.take(cursor, length, context("car_header")) |> result.map_error(fn(_) { drisl.failure(context("car_header"), "truncated_header", cursor.offset) }))
      let #(header_bytes, next) = bounded
      use header <- result.try(drisl.decode_exact(header_bytes, cursor.offset, context("car_header")))
      use roots <- result.try(header_roots(header))
      use blocks <- result.try(sections(next, limits, 0, []))
      Ok(CarEnvelope(1, roots, blocks))
    }
  }
}

fn header_roots(header: drisl.DataValue) -> Result(List(BitArray), DecodeFailure) {
  case header {
    DataMap(_) -> case drisl.field(header, "version"), drisl.field(header, "roots") {
      None, _ | _, None -> Error(drisl.semantic_failure(context("car_header"), "invalid_header"))
      Some(DataInt(1)), Some(DataArray([first, ..rest])) -> roots([first, ..rest], [])
      Some(DataInt(1)), _ -> Error(drisl.semantic_failure(context("car_header"), "invalid_roots"))
      _, _ -> Error(drisl.semantic_failure(context("car_header"), "invalid_version"))
    }
    _ -> Error(drisl.semantic_failure(context("car_header"), "invalid_header"))
  }
}

fn roots(values: List(drisl.DataValue), accumulated: List(BitArray)) -> Result(List(BitArray), DecodeFailure) {
  case values {
    [] -> Ok(list.reverse(accumulated))
    [DataLink(cid), ..rest] -> roots(rest, [cid, ..accumulated])
    _ -> Error(drisl.semantic_failure(context("car_header"), "invalid_roots"))
  }
}

fn sections(cursor: Cursor, limits: CarLimits, count: Int, blocks: List(CarBlock)) -> Result(List(CarBlock), DecodeFailure) {
  case cursor.bytes {
    <<>> -> Ok(list.reverse(blocks))
    _ -> {
      let start = cursor.offset
      use parsed <- result.try(drisl.varint(cursor, context("car_section_varint")))
      let #(length, cursor) = parsed
      use bounded <- result.try(drisl.take(cursor, length, context("car_section")) |> result.map_error(fn(_) { drisl.failure(context("car_section"), "truncated_section", start) }))
      let #(section, next) = bounded
      case count >= limits.max_blocks {
        True -> Error(drisl.semantic_failure(context("limits"), "max_blocks"))
        False -> {
          use parsed_cid <- result.try(drisl.cid_prefix(Cursor(section, cursor.offset), context("car_cid")))
          let #(cid, data) = parsed_cid
          case drisl.byte_size(data.bytes) > limits.max_block_bytes {
            True -> Error(drisl.semantic_failure(context("limits"), "max_block_bytes"))
            False -> sections(next, limits, count + 1, [CarBlock(start, next.offset - start, cid, data.bytes), ..blocks])
          }
        }
      }
    }
  }
}

pub fn normalize_car(value: CarEnvelope) -> json.JsonValue {
  json.JsonValueObj([
    #("kind", json.JsonValueStr("car")), #("version", json.JsonValueNum(value.version)),
    #("roots", json.JsonValueArr(list.map(value.roots, fn(cid) { json.JsonValueStr(drisl.hex(cid)) }))),
    #("blocks", json.JsonValueArr(list.map(value.blocks, fn(block) {
      json.JsonValueObj([
        #("offset", json.JsonValueNum(block.offset)), #("length", json.JsonValueNum(block.length)),
        #("cid", json.JsonValueStr(drisl.hex(block.cid))), #("data", json.JsonValueStr(drisl.hex(block.data))),
      ])
    }))),
  ])
}

pub fn normalize_result(value: Result(CarEnvelope, DecodeFailure)) -> json.JsonValue {
  case value { Ok(car) -> normalize_car(car) Error(failure) -> drisl.failure_json(failure) }
}
