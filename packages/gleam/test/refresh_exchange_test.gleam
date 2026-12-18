// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import neco_atproto/client
import neco_atproto/refresh_exchange
import necoherence/exact_json as json
import necoherence/network_effect as effect
import necoherence/request_progression as progression
import network_binding

pub type ScriptedPeer

@external(erlang, "refresh_exchange_peer_ffi", "start_scripted")
fn start_scripted(rounds: Int, mode: String) -> #(ScriptedPeer, Int)

@external(erlang, "refresh_exchange_peer_ffi", "stop_scripted")
fn stop_scripted(
  peer: ScriptedPeer,
) -> List(#(String, String, String, BitArray))

@external(erlang, "refresh_exchange_peer_ffi", "closed_port")
fn closed_port() -> Int

@external(erlang, "refresh_exchange_peer_ffi", "run_visibility_fixture")
fn run_visibility_fixture(kind: String) -> #(Int, String)

fn sample_execution(
  outcome: effect.NetworkOutcome,
  handle: String,
) -> network_binding.OperationExecution {
  let attempt =
    effect.AttemptIdentity(
      progression.RequestIdentity(
        "com.atproto.server.refreshSession",
        "test@1",
        0,
      ),
      0,
    )
  let _instruction =
    effect.HttpWireInstruction(
      "POST",
      "http://127.0.0.1:1/xrpc/com.atproto.server.refreshSession",
      [],
      <<>>,
    )
  network_binding.OperationExecution(
    effect.empty_state(),
    effect.NetworkTerminal(outcome, effect.Unknown(effect.HostFailure)),
    1,
    1,
    network_binding.CausalIdentity(
      attempt,
      "00",
      effect.ExecutionHandle(handle),
    ),
  )
}

fn json_response(status: Int, body_text: String) -> effect.NetworkOutcome {
  effect.Response(
    effect.RawHttpResponse(
      status,
      [effect.RawHeaderField("content-type", <<"application/json">>)],
      bit_array.from_string(body_text),
    ),
    effect.LibraryNormalized,
  )
}

fn make_credential(token: String) -> refresh_exchange.RefreshCredential {
  let assert Some(cred) =
    refresh_exchange.credential_from_session_json(
      json.JsonValueObj([#("refreshJwt", json.JsonValueStr(token))]),
    )
  cred
}

pub fn gleam_exchange_outcomes_test() {
  let cred = make_credential("refresh-tok")
  let cfg = effect.HostConfiguration(1024, 1024, None, None)
  let attempt =
    effect.AttemptIdentity(
      progression.RequestIdentity("com.atproto.server.refreshSession", "t", 0),
      0,
    )

  let unused_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      panic as "unused executor should not be called"
    })
  let assert refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  )) = refresh_exchange.exchange_refresh_session(None, unused_exec)

  let start_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        effect.Failed(effect.NetworkHostFailure(
          attempt,
          effect.Start,
          cfg,
          effect.UnsupportedUriScheme,
        )),
        "pre-handle",
      ))
    })
  let assert refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.UnsupportedUriScheme,
  )) = refresh_exchange.exchange_refresh_session(Some(cred), start_exec)

  let after_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        effect.Failed(effect.NetworkHostFailure(
          attempt,
          effect.ResponseHeaders,
          cfg,
          effect.ResponseHeadersFailed,
        )),
        "h1",
      ))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.TransportFailed,
  )) = refresh_exchange.exchange_refresh_session(Some(cred), after_exec)

  let rejected_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        json_response(
          400,
          "{\"error\":\"ExpiredToken\",\"message\":\"expired\"}",
        ),
        "h2",
      ))
    })
  let assert refresh_exchange.Rejected(refresh_exchange.Rejection(
    400,
    Some(refresh_exchange.OAuthExpiredToken),
  )) = refresh_exchange.exchange_refresh_session(Some(cred), rejected_exec)

  let redirect_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(json_response(302, "{}"), "h3"))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.UnexpectedStatus(302),
  )) = refresh_exchange.exchange_refresh_session(Some(cred), redirect_exec)

  let invalid_2xx_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        json_response(200, "{\"did\":\"did:plc:alice\"}"),
        "h4",
      ))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.InvalidResponseSchema,
  )) = refresh_exchange.exchange_refresh_session(Some(cred), invalid_2xx_exec)

  let accepted_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        json_response(
          200,
          "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-2\",\"refreshJwt\":\"refresh-2\"}",
        ),
        "h5",
      ))
    })
  let assert refresh_exchange.Accepted(payload) =
    refresh_exchange.exchange_refresh_session(Some(cred), accepted_exec)
  let assert "did:plc:alice" = payload.did

  let del_invalid_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(json_response(200, "{\"x\":1}"), "h6"))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.DeleteSession,
    refresh_exchange.InvalidResponseSchema,
  )) = refresh_exchange.exchange_delete_session(Some(cred), del_invalid_exec)

  let del_ok_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        effect.Response(
          effect.RawHttpResponse(200, [], <<>>),
          effect.LibraryNormalized,
        ),
        "h7",
      ))
    })
  let assert refresh_exchange.Accepted(Nil) =
    refresh_exchange.exchange_delete_session(Some(cred), del_ok_exec)
}

pub fn gleam_connect_branch_test() {
  let cred = make_credential("refresh-tok")
  let cfg = effect.HostConfiguration(1_048_576, 1_048_576, None, None)
  let attempt =
    effect.AttemptIdentity(
      progression.RequestIdentity("com.atproto.server.refreshSession", "t", 0),
      0,
    )

  let port = closed_port()
  let closed_exec =
    network_binding.http_executor(
      "http://127.0.0.1:" <> int.to_string(port),
      "test@1",
      cfg,
    )
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.TransportFailed,
  )) = refresh_exchange.exchange_refresh_session(Some(cred), closed_exec)

  let invalid_target_exec =
    network_binding.http_executor("ftp://invalid", "test@1", cfg)
  let assert refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.InvalidEndpoint,
  )) =
    refresh_exchange.exchange_refresh_session(Some(cred), invalid_target_exec)

  let pre_worker_causes = [
    #(effect.UnsupportedUriScheme, refresh_exchange.UnsupportedUriScheme),
    #(
      effect.InvalidHostConfiguration,
      refresh_exchange.InvalidHostConfiguration,
    ),
    #(
      effect.DeadlineControlUnavailable,
      refresh_exchange.DeadlineControlUnavailable,
    ),
    #(effect.ExecutionStartFailed, refresh_exchange.ExecutionStartFailed),
  ]
  list.each(pre_worker_causes, fn(pair) {
    let exec =
      network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
        Ok(sample_execution(
          effect.Failed(effect.NetworkHostFailure(
            attempt,
            effect.Start,
            cfg,
            pair.0,
          )),
          "pre-handle",
        ))
      })
    let assert refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
      refresh_exchange.RefreshSession,
      cause,
    )) = refresh_exchange.exchange_refresh_session(Some(cred), exec)
    let assert True = cause == pair.1
  })

  let header_encoding_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        effect.Failed(effect.NetworkHostFailure(
          attempt,
          effect.RequestWrite,
          cfg,
          effect.RequestHeaderEncodingUnavailable,
        )),
        "started-1",
      ))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.TransportFailed,
  )) =
    refresh_exchange.exchange_refresh_session(Some(cred), header_encoding_exec)

  let failed_connect_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        effect.Failed(effect.NetworkHostFailure(
          attempt,
          effect.Start,
          cfg,
          effect.ConnectionFailed,
        )),
        "started-2",
      ))
    })
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.TransportFailed,
  )) =
    refresh_exchange.exchange_refresh_session(Some(cred), failed_connect_exec)
}

pub fn gleam_generic_delete_and_missing_credential_test() {
  let #(peer, port) = start_scripted(2, "delete_and_missing")
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let assert Ok(anon) = client.new(endpoint)
  let assert Ok(_session) = client.login(anon, "alice.test", "app-password")

  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.deleteSession",
  )) = client.call(anon, "com.atproto.server.deleteSession", None, None)
  let assert Ok(refresh_exchange.Accepted(Nil)) =
    client.delete_session_exchange(anon)

  let bearer_only =
    client.with_bearer(anon, "did:plc:alice", "alice.test", "access-tok")
  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.refreshSession",
  )) = client.call(bearer_only, "com.atproto.server.refreshSession", None, None)
  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.deleteSession",
  )) = client.call(bearer_only, "com.atproto.server.deleteSession", None, None)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  ))) = client.refresh_session_exchange(bearer_only)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.DeleteSession,
    refresh_exchange.MissingCredential,
  ))) = client.delete_session_exchange(bearer_only)

  let observed = stop_scripted(peer)
  let assert 2 = list.length(observed)
  let assert [_login_req, del_ex_req] = observed
  let assert "Bearer refresh-tok" = del_ex_req.2
}

pub fn gleam_no_transport_resend_test() {
  let cred = make_credential("refresh-tok")
  let cfg = effect.HostConfiguration(1_048_576, 1_048_576, None, None)

  let #(peer503, port503) = start_scripted(1, "retry_503")
  let exec503 =
    network_binding.http_executor(
      "http://127.0.0.1:" <> int.to_string(port503),
      "test@1",
      cfg,
    )
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.ServerErrorStatus(503),
  )) = refresh_exchange.exchange_refresh_session(Some(cred), exec503)
  let observed503 = stop_scripted(peer503)
  let assert 1 = list.length(observed503)

  let #(peer_drop, port_drop) = start_scripted(2, "drop_after_request")
  let endpoint_drop = "http://127.0.0.1:" <> int.to_string(port_drop)
  let assert Ok(anon_drop) = client.new(endpoint_drop)
  let assert Ok(_) = client.login(anon_drop, "alice.test", "app-password")
  let assert Ok(refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.TransportFailed,
  ))) = client.refresh_session_exchange(anon_drop)
  let observed_drop = stop_scripted(peer_drop)
  let assert 2 = list.length(observed_drop)
}

pub fn gleam_server_5xx_test() {
  let cred = make_credential("refresh-tok")
  let cfg = effect.HostConfiguration(1_048_576, 1_048_576, None, None)
  let #(peer, port) = start_scripted(2, "server_500_502")
  let exec =
    network_binding.http_executor(
      "http://127.0.0.1:" <> int.to_string(port),
      "test@1",
      cfg,
    )
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.ServerErrorStatus(500),
  )) = refresh_exchange.exchange_refresh_session(Some(cred), exec)
  let assert refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.ServerErrorStatus(502),
  )) = refresh_exchange.exchange_refresh_session(Some(cred), exec)
  let observed = stop_scripted(peer)
  let assert 2 = list.length(observed)
}

pub fn gleam_refresh_visibility_fail_test() {
  let #(fail_code, fail_output) = run_visibility_fixture("fail")
  let assert True = fail_code != 0
  let assert True =
    string.contains(fail_output, "Unknown module value")
    && string.contains(
      fail_output,
      "only a type, it cannot be imported as a value",
    )
}

pub fn gleam_refresh_visibility_ok_test() {
  let #(ok_code, _ok_output) = run_visibility_fixture("ok")
  let assert 0 = ok_code
}

pub fn gleam_sdk_refresh_string_unexposed_test() {
  let cred = make_credential("secret-refresh-token-value")
  let assert False =
    string.contains(
      refresh_exchange.redact_credential(cred),
      "secret-refresh-token-value",
    )
  let unused_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        json_response(500, "{\"error\":\"InternalError\"}"),
        "h500",
      ))
    })
  let err_res =
    refresh_exchange.exchange_refresh_session(Some(cred), unused_exec)
  let assert False =
    string.contains(string.inspect(err_res), "secret-refresh-token-value")

  let rotated_secret = "rotated-secret-refresh-token-value"
  let call_exec =
    network_binding.OperationExecutor("http://127.0.0.1:1", fn(_, _) {
      Ok(sample_execution(
        json_response(
          200,
          "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"access-2\",\"refreshJwt\":\""
            <> rotated_secret
            <> "\"}",
        ),
        "h-refresh-call",
      ))
    })
  let assert Ok(anon_call) = client.new("http://127.0.0.1:1")
  let authed_call =
    anon_call
    |> client.with_executor(call_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "access-1",
      Some("secret-refresh-token-value"),
    ))
  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.refreshSession",
  )) = client.call(authed_call, "com.atproto.server.refreshSession", None, None)
  let assert Ok(refresh_exchange.Accepted(refreshed_view)) =
    client.refresh_session_exchange(authed_call)
  let assert None = refreshed_view.refresh_credential
  let assert "access-2" = refreshed_view.access_jwt
  let assert False =
    string.contains(string.inspect(refreshed_view), rotated_secret)
}
