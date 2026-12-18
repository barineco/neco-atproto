// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/erlang/process
import gleam/option.{type Option, Some}
import neco_atproto/refresh_exchange

pub const default_timeout_ms = 30_000

pub type RefreshState {
  Unavailable
  Available(refresh_exchange.RefreshCredential)
  Consumed
}

pub type AccessView {
  AccessView(did: String, handle: String, access_jwt: String)
}

pub type HolderState {
  Absent(revision: Int)
  Present(revision: Int, refresh: RefreshState, access: AccessView)
}

pub type NextState {
  NextAbsent
  NextPresent(refresh: RefreshState, access: AccessView)
}

pub type HolderStopped {
  HolderStopped
}

pub type ConsumeOutcome {
  ConsumeMissingSession
  ConsumeMissingRefreshToken
  ConsumeAlreadyConsumed
  ConsumeSuperseded
  ConsumeGranted(
    consumed_revision: Int,
    credential: refresh_exchange.RefreshCredential,
    access: AccessView,
  )
}

type Message {
  Get(reply: process.Subject(HolderState))
  CompareAndSet(
    expected_revision: Int,
    next: NextState,
    reply: process.Subject(Result(HolderState, Nil)),
  )
  ConsumeForRefresh(
    expected_revision: Option(Int),
    reply: process.Subject(ConsumeOutcome),
  )
  Stop(reply: process.Subject(Nil))
}

pub opaque type SessionHolder {
  SessionHolder(subject: process.Subject(Message), timeout_ms: Int)
}

pub fn start(initial: HolderState) -> SessionHolder {
  start_with_timeout(initial, default_timeout_ms)
}

pub fn start_with_timeout(
  initial: HolderState,
  timeout_ms: Int,
) -> SessionHolder {
  let ready = process.new_subject()
  let _pid =
    process.spawn_unlinked(fn() {
      let subject = process.new_subject()
      process.send(ready, subject)
      loop(subject, initial)
    })
  case process.receive(ready, default_timeout_ms) {
    Ok(subject) -> SessionHolder(subject, timeout_ms)
    Error(Nil) -> SessionHolder(process.new_subject(), timeout_ms)
  }
}

pub fn with_timeout(holder: SessionHolder, timeout_ms: Int) -> SessionHolder {
  SessionHolder(holder.subject, timeout_ms)
}

pub fn state_revision(state: HolderState) -> Int {
  case state {
    Absent(revision) -> revision
    Present(revision, _, _) -> revision
  }
}

pub fn get(holder: SessionHolder) -> Result(HolderState, HolderStopped) {
  call_holder(holder, Get)
}

pub fn compare_and_set(
  holder: SessionHolder,
  expected_revision: Int,
  next: NextState,
) -> Result(Result(HolderState, Nil), HolderStopped) {
  call_holder(holder, fn(reply) {
    CompareAndSet(expected_revision, next, reply)
  })
}

pub fn consume_for_refresh(
  holder: SessionHolder,
  expected_revision: Option(Int),
) -> Result(ConsumeOutcome, HolderStopped) {
  call_holder(holder, fn(reply) { ConsumeForRefresh(expected_revision, reply) })
}

pub fn stop(holder: SessionHolder) -> Nil {
  let _ = call_holder(holder, Stop)
  Nil
}

fn call_holder(
  holder: SessionHolder,
  make_request: fn(process.Subject(reply)) -> Message,
) -> Result(reply, HolderStopped) {
  case process.subject_owner(holder.subject) {
    Error(_) -> Error(HolderStopped)
    Ok(callee) -> {
      let reply_subject = process.new_subject()
      let mon = process.monitor(callee)
      process.send(holder.subject, make_request(reply_subject))
      let outcome =
        process.new_selector()
        |> process.select_map(reply_subject, Ok)
        |> process.select_specific_monitor(mon, fn(_) { Error(HolderStopped) })
        |> process.selector_receive(within: holder.timeout_ms)
      process.demonitor_process(mon)
      case outcome {
        Ok(result) -> result
        Error(Nil) -> Error(HolderStopped)
      }
    }
  }
}

fn loop(subject: process.Subject(Message), state: HolderState) -> Nil {
  case process.receive_forever(subject) {
    Get(reply) -> {
      process.send(reply, state)
      loop(subject, state)
    }
    CompareAndSet(expected_revision, next, reply) -> {
      let current_rev = state_revision(state)
      case current_rev == expected_revision {
        False -> {
          process.send(reply, Error(Nil))
          loop(subject, state)
        }
        True -> {
          let new_state = case next {
            NextAbsent -> Absent(expected_revision + 1)
            NextPresent(refresh, access) ->
              Present(expected_revision + 1, refresh, access)
          }
          process.send(reply, Ok(new_state))
          loop(subject, new_state)
        }
      }
    }
    ConsumeForRefresh(expected_revision, reply) -> {
      case state, expected_revision {
        Absent(rev), Some(exp) if rev != exp -> {
          process.send(reply, ConsumeSuperseded)
          loop(subject, state)
        }
        Absent(_), _ -> {
          process.send(reply, ConsumeMissingSession)
          loop(subject, state)
        }
        Present(rev, _, _), Some(exp) if rev != exp -> {
          process.send(reply, ConsumeSuperseded)
          loop(subject, state)
        }
        Present(_, Unavailable, _), _ -> {
          process.send(reply, ConsumeMissingRefreshToken)
          loop(subject, state)
        }
        Present(_, Consumed, _), _ -> {
          process.send(reply, ConsumeAlreadyConsumed)
          loop(subject, state)
        }
        Present(rev, Available(cred), access), _ -> {
          let next_rev = rev + 1
          let next_state = Present(next_rev, Consumed, access)
          process.send(reply, ConsumeGranted(next_rev, cred, access))
          loop(subject, next_state)
        }
      }
    }
    Stop(reply) -> {
      process.send(reply, Nil)
      Nil
    }
  }
}
