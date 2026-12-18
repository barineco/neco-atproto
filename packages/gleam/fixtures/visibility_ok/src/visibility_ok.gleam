// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

import gleam/option.{None, Some}
import neco_atproto/client
import neco_atproto/refresh_exchange
import necoherence/exact_json as json

pub fn use_public_refresh_surface(c: client.Client) {
  let cred =
    refresh_exchange.credential_from_session_json(
      json.JsonValueObj([
        #("refreshJwt", json.JsonValueStr("refresh-tok")),
      ]),
    )
  let _ = case cred {
    Some(value) -> refresh_exchange.redact_credential(value)
    None -> "none"
  }
  let restored =
    client.restore_session(
      c,
      client.SavedSession(
        "did:plc:alice",
        "alice.test",
        "access-tok",
        Some("refresh-tok"),
      ),
    )
  let _ = client.refresh_session_exchange(restored)
  client.delete_session_exchange(c)
}
