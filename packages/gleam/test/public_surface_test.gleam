// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/option.{type Option}
import gleam/string
import lib
import neco_atproto/client
import neco_atproto/goals
import neco_atproto/lexicon
import neco_atproto/refresh_exchange
import neco_atproto/stream
import neco_atproto/wire
import necoherence/exact_json as json

@external(erlang, "public_surface_ffi", "run_negative_fixture")
fn run_negative_fixture() -> #(Int, String)

pub fn public_surface_signatures_match_expected_types_test() {
  let _new: fn(String) -> Result(client.Client, client.ClientError) = client.new
  let _call: fn(
    client.Client,
    String,
    Option(json.JsonValue),
    Option(json.JsonValue),
  ) -> Result(Option(json.JsonValue), client.ClientError) = client.call
  let _login: fn(client.Client, String, String) ->
    Result(client.Session, client.ClientError) = client.login
  let _run_recipe: fn(client.Client, String, List(#(String, json.JsonValue))) ->
    Result(goals.GoalResult, client.ClientError) = client.run_recipe
  let _refresh: fn(client.Client) ->
    Result(refresh_exchange.RefreshExchange(client.Session), client.ClientError) =
    client.refresh_session_exchange
  let _delete: fn(client.Client) ->
    Result(refresh_exchange.RefreshExchange(Nil), client.ClientError) =
    client.delete_session_exchange
  let _get_profile: fn(client.Client, String) ->
    Result(
      lexicon.AppBskyActorGetProfileDefsMainOutputSchema,
      client.ClientError,
    ) = client.get_profile
  let _get_timeline: fn(client.Client, Option(Int), Option(String)) ->
    Result(
      lexicon.AppBskyFeedGetTimelineDefsMainOutputSchema,
      client.ClientError,
    ) = client.get_timeline
  let _create_post: fn(client.Client, String, Option(String)) ->
    Result(
      lexicon.ComAtprotoRepoCreateRecordDefsMainOutputSchema,
      client.ClientError,
    ) = client.create_post
  let _get_post_thread: fn(client.Client, String, Option(Int)) ->
    Result(
      lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchema,
      client.ClientError,
    ) = client.get_post_thread
  let _response_shape: fn(String, String) -> client.ClientError =
    client.ResponseShape

  let _decode_output: fn(wire.WireOperation, String, BitArray) ->
    Result(wire.Body, wire.WireFailure) = lib.decode_output
  let _response_kind: fn(wire.WireFailure) -> Option(wire.ResponseKind) =
    lib.wire_response_kind
  let _decode_message: fn(wire.Context, stream.RawStreamFrame) ->
    Result(stream.StreamMessage, stream.MessageFailure) =
    lib.decode_message_with_context
  let _seq: fn(stream.StreamMessage) -> Option(Int) = lib.stream_message_seq
  let _schema_failure: fn(String, String, String, String, lexicon.ValueFailure) ->
    stream.MessageFailure = stream.SchemaFailure

  Nil
}

pub fn removed_symbols_fail_compilation_test() {
  let #(exit_code, output) = run_negative_fixture()
  let assert True = exit_code != 0
  let assert True =
    string.contains(output, "Unknown module value")
    || string.contains(output, "Unknown variable")
}
