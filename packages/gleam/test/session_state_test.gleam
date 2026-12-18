// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/bit_array
import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import neco_atproto/client
import neco_atproto/goals
import neco_atproto/refresh_exchange
import neco_atproto/session_state
import necoherence/exact_json as json
import necoherence/network_effect as effect
import necoherence/request_progression as progression
import network_binding

fn sample_execution(
  operation_id: String,
  outcome: effect.NetworkOutcome,
  handle: Option(String),
) -> network_binding.OperationExecution {
  let attempt =
    effect.AttemptIdentity(
      progression.RequestIdentity(operation_id, "session-state-test@1", 0),
      0,
    )
  let exec_handle = case handle {
    Some(h) -> effect.ExecutionHandle(h)
    None -> effect.ExecutionHandle("pre-handle")
  }
  network_binding.OperationExecution(
    effect.empty_state(),
    effect.NetworkTerminal(outcome, effect.Unknown(effect.HostFailure)),
    1,
    1,
    network_binding.CausalIdentity(attempt, "00", exec_handle),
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

fn find_auth(headers: List(effect.RawHeaderField)) -> String {
  case headers {
    [] -> ""
    [head, ..rest] ->
      case string.lowercase(head.name) == "authorization" {
        True ->
          case bit_array.to_string(head.value) {
            Ok(text) -> text
            Error(_) -> ""
          }
        False -> find_auth(rest)
      }
  }
}

fn warm_recipe(recipe_id: String, done: process.Subject(Nil)) -> Nil {
  let _pid =
    process.spawn_unlinked(fn() {
      let _ = goals.admit_recipe(recipe_id)
      process.send(done, Nil)
    })
  Nil
}

pub fn transitions_test() {
  let endpoint = "https://pds.example"
  let unused_exec =
    network_binding.OperationExecutor(endpoint, fn(_, _) {
      panic as "unused executor must not be called"
    })
  let assert Ok(anon) = client.new(endpoint)
  let anon = client.with_executor(anon, unused_exec)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  ))) = client.refresh_session_exchange(anon)

  let bearer =
    client.with_bearer(anon, "did:plc:alice", "alice.test", "acc-bearer")
  let assert Ok(Some(_)) = client.session(bearer)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  ))) = client.refresh_session_exchange(bearer)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.DeleteSession,
    refresh_exchange.MissingCredential,
  ))) = client.delete_session_exchange(bearer)

  let seq_exec =
    network_binding.OperationExecutor(endpoint, fn(op, inst) {
      let auth = find_auth(inst.headers)
      case auth == "Bearer secret-ref-1" {
        True ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"secret-acc-2\",\"refreshJwt\":\"secret-ref-2\"}",
            ),
            Some("h1"),
          ))
        False ->
          Ok(sample_execution(
            op,
            json_response(400, "{\"error\":\"ExpiredToken\"}"),
            Some("h2"),
          ))
      }
    })
  let restored =
    client.with_executor(anon, seq_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "secret-acc-1",
      Some("secret-ref-1"),
    ))

  let assert Ok(refresh_exchange.Accepted(view)) =
    client.refresh_session_exchange(restored)
  let assert "secret-acc-2" = view.access_jwt
  let assert None = view.refresh_credential

  let assert Ok(refresh_exchange.Rejected(_)) =
    client.refresh_session_exchange(restored)

  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.RefreshConsumed,
  ))) = client.refresh_session_exchange(restored)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.DeleteSession,
    refresh_exchange.RefreshConsumed,
  ))) = client.delete_session_exchange(restored)

  let del_exec =
    network_binding.OperationExecutor(endpoint, fn(op, inst) {
      let assert "Bearer ref-3" = find_auth(inst.headers)
      Ok(sample_execution(
        op,
        effect.Response(
          effect.RawHttpResponse(200, [], <<>>),
          effect.LibraryNormalized,
        ),
        Some("h-del"),
      ))
    })
  let for_del =
    client.with_executor(anon, del_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-3",
      Some("ref-3"),
    ))
  let assert Ok(refresh_exchange.Accepted(Nil)) =
    client.delete_session_exchange(for_del)
  let assert Ok(None) = client.session(for_del)

  let bad_login_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      Ok(sample_execution(
        op,
        json_response(200, "{\"did\":\"did:plc:alice\"}"),
        Some("h-bad"),
      ))
    })
  let bad_client = client.with_executor(anon, bad_login_exec)
  let bad_login_res = client.login(bad_client, "alice.test", "pw")
  let assert Error(err) = bad_login_res
  let assert Some(client.KindSchema) = client.session_kind(err)
  let assert Ok(None) = client.session(bad_client)

  client.close(anon)
  client.close(bearer)
  client.close(restored)
  client.close(for_del)
  client.close(bad_client)
}

pub fn send_time_test() {
  let endpoint = "https://pds.example"
  let cfg = effect.HostConfiguration(1024, 1024, None, None)
  let attempt =
    effect.AttemptIdentity(
      progression.RequestIdentity("com.atproto.server.refreshSession", "t", 0),
      0,
    )
  let state_at_send_subj = process.new_subject()
  let holder_cell_subj = process.new_subject()

  let pre_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      let assert Ok(c) = process.receive(holder_cell_subj, 5000)
      let assert Ok(st) = client.current_holder_state(c)
      process.send(state_at_send_subj, st)
      Ok(sample_execution(
        op,
        effect.Failed(effect.NetworkHostFailure(
          attempt,
          effect.Start,
          cfg,
          effect.ExecutionStartFailed,
        )),
        None,
      ))
    })
  let assert Ok(base) = client.new(endpoint)
  let pre_client =
    client.with_executor(base, pre_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-1",
      Some("ref-1"),
    ))
  process.send(holder_cell_subj, pre_client)

  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.ExecutionStartFailed,
  ))) = client.refresh_session_exchange(pre_client)
  let assert Ok(session_state.Present(_, session_state.Consumed, _)) =
    process.receive(state_at_send_subj, 5000)
  let assert Ok(session_state.Present(3, session_state.Available(_), _)) =
    client.current_holder_state(pre_client)

  let err_exec =
    network_binding.OperationExecutor(endpoint, fn(op, inst) {
      let assert "Bearer ref-1" = find_auth(inst.headers)
      Ok(sample_execution(
        op,
        json_response(502, "{\"error\":\"BadGateway\"}"),
        Some("h-502"),
      ))
    })
  let post_client = client.with_executor(pre_client, err_exec)
  let assert Ok(refresh_exchange.Unknown(refresh_exchange.UnknownFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.ServerErrorStatus(502),
  ))) = client.refresh_session_exchange(post_client)
  let assert Ok(session_state.Present(_, session_state.Consumed, _)) =
    client.current_holder_state(post_client)
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.RefreshConsumed,
  ))) = client.refresh_session_exchange(post_client)

  client.close(base)
  client.close(pre_client)
}

pub fn fallback_test() {
  let warm_done = process.new_subject()
  warm_recipe("session.current.refresh", warm_done)
  let endpoint = "https://pds.example"
  let fail_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      panic as { "must not send HTTP for " <> op }
    })
  let assert Ok(base) = client.new(endpoint)
  let anon = client.with_executor(base, fail_exec)

  let err_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      Ok(sample_execution(
        op,
        json_response(500, "{\"error\":\"InternalError\"}"),
        Some("h-err"),
      ))
    })
  let consumed =
    client.with_executor(anon, err_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-1",
      Some("ref-1"),
    ))
  let assert Ok(refresh_exchange.Unknown(_)) =
    client.refresh_session_exchange(consumed)
  let assert Ok(Nil) = process.receive(warm_done, 5000)

  let bearer =
    client.with_bearer(anon, "did:plc:alice", "alice.test", "acc-only")
  let assert Error(client.MissingRefreshToken(_)) =
    client.run_recipe(bearer, "session.current.refresh", [])

  let assert Error(client.MissingSession(_)) =
    client.run_recipe(anon, "session.current.refresh", [])

  let assert Error(client.RefreshConsumed(_)) =
    client.run_recipe(consumed, "session.current.refresh", [])

  client.close(anon)
  client.close(bearer)
  client.close(consumed)
}

pub fn concurrent_test() {
  let endpoint = "https://pds.example"
  let entered_subj = process.new_subject()
  let done_subj = process.new_subject()

  let blocking_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      let gate_subj = process.new_subject()
      process.send(entered_subj, #(op, gate_subj))
      let assert Ok(Nil) = process.receive(gate_subj, 5000)
      Ok(sample_execution(
        op,
        json_response(
          200,
          "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-win\",\"refreshJwt\":\"ref-win\"}",
        ),
        Some("h-win"),
      ))
    })
  let assert Ok(base) = client.new(endpoint)
  let shared =
    client.with_executor(base, blocking_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-1",
      Some("ref-1"),
    ))

  let _pid =
    process.spawn_unlinked(fn() {
      let res = client.refresh_session_exchange(shared)
      process.send(done_subj, res)
    })
  let assert Ok(#("com.atproto.server.refreshSession", gate_subj)) =
    process.receive(entered_subj, 5000)

  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.RefreshConsumed,
  ))) = client.refresh_session_exchange(shared)

  process.send(gate_subj, Nil)
  let assert Ok(Ok(refresh_exchange.Accepted(win_view))) =
    process.receive(done_subj, 5000)
  let assert "acc-win" = win_view.access_jwt
  let assert Ok(Some(held_win)) = client.session(shared)
  let assert "acc-win" = held_win.access_jwt

  let entered2 = process.new_subject()
  let done2 = process.new_subject()
  let race_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      case op == "com.atproto.server.refreshSession" {
        True -> {
          let gate2 = process.new_subject()
          process.send(entered2, #(op, gate2))
          let assert Ok(Nil) = process.receive(gate2, 5000)
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-stale\",\"refreshJwt\":\"ref-stale\"}",
            ),
            Some("h-stale"),
          ))
        }
        False ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-login-wins\",\"refreshJwt\":\"ref-login-wins\"}",
            ),
            Some("h-login"),
          ))
      }
    })
  let race_client =
    client.with_executor(base, race_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-0",
      Some("ref-0"),
    ))
  let _pid2 =
    process.spawn_unlinked(fn() {
      let res = client.refresh_session_exchange(race_client)
      process.send(done2, res)
    })
  let assert Ok(#("com.atproto.server.refreshSession", gate2)) =
    process.receive(entered2, 5000)
  let assert Ok(_) = client.login(race_client, "alice.test", "pw")
  process.send(gate2, Nil)
  let assert Ok(Error(client.SessionSuperseded(
    "com.atproto.server.refreshSession",
    None,
  ))) = process.receive(done2, 5000)
  let assert Ok(Some(held_login)) = client.session(race_client)
  let assert "acc-login-wins" = held_login.access_jwt

  client.close(base)
  client.close(shared)
  client.close(race_client)
}

pub fn login_receiver_test() {
  let warm_done = process.new_subject()
  warm_recipe("profile.current.with-login", warm_done)
  let endpoint = "https://pds.example"
  let exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      case op == "com.atproto.server.createSession" {
        True ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"login-acc\",\"refreshJwt\":\"login-ref\"}",
            ),
            Some("h-login"),
          ))
        False ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"}",
            ),
            Some("h-profile"),
          ))
      }
    })
  let assert Ok(base) = client.new(endpoint)
  let c = client.with_executor(base, exec)
  let assert Ok(logged) = client.login(c, "alice.test", "secret")
  let assert None = logged.refresh_credential
  let assert Ok(Some(held)) = client.session(c)
  let assert True = held == logged

  let assert Ok(Nil) = process.receive(warm_done, 5000)
  let recipe_client = client.without_session(c)
  let assert Ok(goals.GoalSuccess(_, _)) =
    client.run_recipe(recipe_client, "profile.current.with-login", [
      #(
        "login.input",
        json.JsonValueObj([
          #("identifier", json.JsonValueStr("alice.test")),
          #("password", json.JsonValueStr("secret")),
        ]),
      ),
    ])
  let assert Ok(Some(recipe_held)) = client.session(recipe_client)
  let assert "login-acc" = recipe_held.access_jwt
  let assert None = recipe_held.refresh_credential

  client.close(c)
  client.close(recipe_client)
}

pub fn closed_failure_kinds_test() {
  let names =
    list.map(
      client.all_session_failure_kinds(),
      client.session_failure_kind_to_string,
    )
  let assert [
    "missing_session",
    "missing_refresh_token",
    "refresh_consumed",
    "session_superseded",
    "refresh_via_recipe_only",
    "session_holder_stopped",
    "status",
    "schema",
    "transport",
  ] = names

  let secret_access = "secret-access-token-xyz"
  let secret_refresh = "secret-refresh-token-xyz"
  let endpoint = "https://pds.example"
  let err_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      Ok(sample_execution(op, json_response(500, "not-json"), Some("h-500")))
    })
  let assert Ok(base) = client.new(endpoint)
  let authed =
    client.with_executor(base, err_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      secret_access,
      Some(secret_refresh),
    ))

  let assert Error(missing_err) = client.create_post(base, "blocked", None)
  let assert Some(client.KindMissingSession) = client.session_kind(missing_err)

  let assert Error(via_recipe_err) =
    client.call(base, "com.atproto.server.refreshSession", None, None)
  let assert Some(client.KindRefreshViaRecipeOnly) =
    client.session_kind(via_recipe_err)

  let assert Error(status_err) = client.get_profile(authed, "alice.test")
  let assert Some(client.KindStatus) = client.session_kind(status_err)
  let err_text = string.inspect(status_err)
  let assert False = string.contains(err_text, secret_access)
  let assert False = string.contains(err_text, secret_refresh)

  client.close(base)
  client.close(authed)
}

pub fn completed_result_test() {
  let warm_done = process.new_subject()
  warm_recipe("profile.current.with-login", warm_done)
  let endpoint = "https://pds.example"
  let exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      case op == "com.atproto.server.createSession" {
        True ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-site1\",\"refreshJwt\":\"ref-site1\"}",
            ),
            Some("h-1"),
          ))
        False ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-site2\",\"refreshJwt\":\"ref-site2\"}",
            ),
            Some("h-2"),
          ))
      }
    })
  let assert Ok(base) = client.new(endpoint)
  let c = client.with_executor(base, exec)
  let other_copy = c
  let assert Ok(_) = client.login(other_copy, "alice.test", "init")
  let assert Ok(initial) = client.current_holder_state(c)
  let assert Ok(Nil) = process.receive(warm_done, 5000)

  let res =
    goals.execute_recipe_with_state(
      "profile.current.with-login",
      [
        #(
          "login.input",
          json.JsonValueObj([
            #("identifier", json.JsonValueStr("alice.test")),
            #("password", json.JsonValueStr("secret")),
          ]),
        ),
      ],
      initial,
      fn(work, site_call) {
        case site_call.site_id {
          "login" -> client.dispatch_recipe_site(c, work, site_call)
          _ -> {
            let assert Ok(_) =
              client.login(other_copy, "alice.test", "override")
            client.dispatch_recipe_site(
              c,
              work,
              goals.SiteCall(
                site_call.recipe_id,
                site_call.site_id,
                "com.atproto.server.refreshSession",
                "refresh-session",
                None,
                None,
              ),
            )
          }
        }
      },
    )
  let assert Error(#(
    client.SessionSuperseded("com.atproto.server.refreshSession", None),
    Some(goals.GoalSuccess(_, outputs)),
  )) = res
  let assert Ok(_) = list.key_find(outputs, "login")
  let inspected = string.inspect(outputs)
  let assert False = string.contains(inspected, "ref-site1")
  let assert False = string.contains(inspected, "acc-site1")

  client.close(c)
}

pub fn generic_call_test() {
  let endpoint = "https://pds.example"
  let fail_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      panic as { "generic call must not send " <> op }
    })
  let assert Ok(base) = client.new(endpoint)
  let c =
    client.with_executor(base, fail_exec)
    |> client.restore_session(client.SavedSession(
      "did:plc:alice",
      "alice.test",
      "acc-1",
      Some("ref-1"),
    ))
  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.refreshSession",
  )) = client.call(c, "com.atproto.server.refreshSession", None, None)
  let assert Error(client.RefreshViaRecipeOnly(
    "com.atproto.server.deleteSession",
  )) = client.call(c, "com.atproto.server.deleteSession", None, None)

  client.close(base)
  client.close(c)
}

pub fn work_revision_test() {
  let endpoint = "https://pds.example"
  let exec =
    network_binding.OperationExecutor(endpoint, fn(op, inst) {
      case op {
        "com.atproto.server.createSession" ->
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-work-1\",\"refreshJwt\":\"ref-work-1\"}",
            ),
            Some("h-w1"),
          ))
        "com.atproto.server.refreshSession" -> {
          let assert "Bearer ref-work-1" = find_auth(inst.headers)
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-work-2\",\"refreshJwt\":\"ref-work-2\"}",
            ),
            Some("h-w2"),
          ))
        }
        _ -> {
          let assert "Bearer acc-work-1" = find_auth(inst.headers)
          Ok(sample_execution(
            op,
            json_response(
              200,
              "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\"}",
            ),
            Some("h-w3"),
          ))
        }
      }
    })
  let assert Ok(base) = client.new(endpoint)
  let c = client.with_executor(base, exec)
  let assert Ok(w0) = client.current_holder_state(c)

  let assert Ok(#(w1, _)) =
    client.dispatch_recipe_site(
      c,
      w0,
      goals.SiteCall(
        "custom",
        "site1",
        "com.atproto.server.createSession",
        "install-session",
        None,
        Some(
          json.JsonValueObj([
            #("identifier", json.JsonValueStr("alice.test")),
            #("password", json.JsonValueStr("pw")),
          ]),
        ),
      ),
    )
  let assert Ok(#(w2, _)) =
    client.dispatch_recipe_site(
      c,
      w1,
      goals.SiteCall(
        "custom",
        "site2",
        "com.atproto.server.refreshSession",
        "refresh-session",
        None,
        None,
      ),
    )
  let assert 3 = session_state.state_revision(w2)
  let assert Ok(Some(held)) = client.session(c)
  let assert "acc-work-2" = held.access_jwt

  client.close(c)
}

pub fn holder_stopped_test() {
  let endpoint = "https://pds.example"
  let assert Ok(c) = client.new(endpoint)
  client.close(c)

  let assert Error(client.SessionHolderStopped) = client.session(c)
  let assert Error(client.SessionHolderStopped) =
    client.refresh_session_exchange(c)
  let assert Error(client.SessionHolderStopped) =
    client.delete_session_exchange(c)
  let assert Error(client.SessionHolderStopped) =
    client.login(c, "alice.test", "pw")
  let assert Error(client.SessionHolderStopped) =
    client.run_recipe(c, "profile.current.with-login", [])
  let assert Some(client.KindSessionHolderStopped) =
    client.session_kind(client.SessionHolderStopped)
}

pub fn successors_test() {
  let endpoint = "https://pds.example"
  let exec =
    network_binding.OperationExecutor(endpoint, fn(op, inst) {
      let assert "Bearer ref-restored" = find_auth(inst.headers)
      Ok(sample_execution(
        op,
        json_response(
          200,
          "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-next\",\"refreshJwt\":\"ref-next\"}",
        ),
        Some("h-succ"),
      ))
    })
  let assert Ok(base) = client.new(endpoint)
  let base = client.with_executor(base, exec)

  let bearer =
    client.with_bearer(base, "did:plc:alice", "alice.test", "acc-only")
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  ))) = client.refresh_session_exchange(bearer)

  let restored_no_ref =
    client.restore_session(
      base,
      client.SavedSession("did:plc:alice", "alice.test", "acc-only", None),
    )
  let assert Ok(refresh_exchange.NotSent(refresh_exchange.NotSentFailure(
    refresh_exchange.RefreshSession,
    refresh_exchange.MissingCredential,
  ))) = client.refresh_session_exchange(restored_no_ref)

  let restored =
    client.restore_session(
      base,
      client.SavedSession(
        "did:plc:alice",
        "alice.test",
        "acc-restored",
        Some("ref-restored"),
      ),
    )
  let assert Ok(Some(view)) = client.session(restored)
  let assert "acc-restored" = view.access_jwt
  let assert None = view.refresh_credential

  let assert Ok(refresh_exchange.Accepted(after)) =
    client.refresh_session_exchange(restored)
  let assert "acc-next" = after.access_jwt
  let assert None = after.refresh_credential

  let cleared = client.without_session(restored)
  let assert Ok(None) = client.session(cleared)
  let assert Ok(Some(_)) = client.session(restored)

  client.close(base)
  client.close(bearer)
  client.close(restored_no_ref)
  client.close(restored)
  client.close(cleared)
}

pub fn copies_share_holder_test() {
  let endpoint = "https://pds.example"
  let exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      Ok(sample_execution(
        op,
        json_response(
          200,
          "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"accessJwt\":\"shared-acc\",\"refreshJwt\":\"shared-ref\"}",
        ),
        Some("h-share"),
      ))
    })
  let assert Ok(base) = client.new(endpoint)
  let copy1 = client.with_executor(base, exec)
  let copy2 = copy1

  let assert Ok(None) = client.session(copy2)
  let assert Ok(logged) = client.login(copy1, "alice.test", "pw")
  let assert Ok(Some(seen_by_copy2)) = client.session(copy2)
  let assert Ok(Some(seen_by_base)) = client.session(base)
  let assert True = seen_by_copy2 == logged
  let assert True = seen_by_base == logged

  client.close(copy1)
}

pub fn run_recipe_schema_failure_test() {
  let warm_done = process.new_subject()
  warm_recipe("profile.current.with-login", warm_done)
  let endpoint = "https://pds.example"
  let bad_login_exec =
    network_binding.OperationExecutor(endpoint, fn(op, _) {
      Ok(sample_execution(
        op,
        json_response(200, "{\"did\":\"did:plc:alice\"}"),
        Some("h-bad"),
      ))
    })
  let assert Ok(base) = client.new(endpoint)
  let bad_client = client.with_executor(base, bad_login_exec)
  let assert Ok(Nil) = process.receive(warm_done, 5000)
  let bad_recipe_res =
    client.run_recipe(bad_client, "profile.current.with-login", [
      #(
        "login.input",
        json.JsonValueObj([
          #("identifier", json.JsonValueStr("alice.test")),
          #("password", json.JsonValueStr("pw")),
        ]),
      ),
    ])
  let assert Error(recipe_err) = bad_recipe_res
  let assert Some(client.KindSchema) = client.session_kind(recipe_err)
  let assert Ok(None) = client.session(bad_client)
  client.close(base)
}
