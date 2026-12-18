// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use neco_atproto_core::{Datetime, Did, Handle};
use neco_atproto_server_core::context::ServerFailure;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::account::KnownAccountStatus;
use crate::account_lifecycle::{derive_status, AccountDeclaration};
use crate::storage_ports::TABLE_SESSIONS;
use crate::write_transaction::TransactionView;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StoredAccountView {
    pub(crate) did: String,
    pub(crate) handle: String,
    pub(crate) indexed_at: String,
    pub(crate) state_declaration: AccountDeclaration,
}

impl StoredAccountView {
    pub(crate) fn active(&self) -> bool {
        derive_status(&self.state_declaration).0
    }

    pub(crate) fn status(&self) -> Option<KnownAccountStatus> {
        derive_status(&self.state_declaration).1
    }

    pub(crate) fn wire_status(&self) -> &'static str {
        match self.status() {
            Some(status) => status.as_wire(),
            None => "active",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionRecord {
    pub(crate) paired_token_hash: String,
}

pub(crate) fn decode_stored_account_view(bytes: &[u8]) -> Result<StoredAccountView, ServerFailure> {
    let view: StoredAccountView = serde_json::from_slice(bytes).map_err(|err| {
        ServerFailure::new("decode_stored_account_view", "account JSON decoding failed")
            .with_source(err)
    })?;
    let did = Did::new(&view.did).map_err(|err| {
        ServerFailure::new("decode_stored_account_view", "account DID is invalid").with_source(err)
    })?;
    Handle::new(&view.handle).map_err(|err| {
        ServerFailure::new("decode_stored_account_view", "account handle is invalid")
            .with_source(err)
    })?;
    Datetime::new(&view.indexed_at).map_err(|err| {
        ServerFailure::new("decode_stored_account_view", "account indexedAt is invalid")
            .with_source(err)
    })?;
    if view.state_declaration.did != did {
        return Err(ServerFailure::new(
            "decode_stored_account_view",
            "account stateDeclaration DID differs from account DID",
        ));
    }
    view.state_declaration.validate().map_err(|err| {
        ServerFailure::new(
            "decode_stored_account_view",
            "account stateDeclaration is invalid",
        )
        .with_source(err)
    })?;
    Ok(view)
}

pub(crate) fn deduplicated_session_count(
    view: &TransactionView<'_>,
    did: &str,
) -> Result<u64, ServerFailure> {
    let hashes = view.list_session_hashes_for_did(did).map_err(|err| {
        ServerFailure::new(
            "deduplicated_session_count",
            "session inventory loading failed",
        )
        .with_source(err)
    })?;
    let mut pairs = BTreeSet::new();
    for hash in hashes {
        let Some(bytes) = view.get_kv(TABLE_SESSIONS, &hash).map_err(|err| {
            ServerFailure::new(
                "deduplicated_session_count",
                "session inventory loading failed",
            )
            .with_source(err)
        })?
        else {
            continue;
        };
        let record: SessionRecord = serde_json::from_slice(&bytes).map_err(|err| {
            ServerFailure::new(
                "deduplicated_session_count",
                "session record decoding failed",
            )
            .with_subject(hash.clone())
            .with_source(err)
        })?;
        if record.paired_token_hash.is_empty() {
            return Err(ServerFailure::new(
                "deduplicated_session_count",
                "session pairedTokenHash is empty",
            )
            .with_subject(hash));
        }
        let other = record.paired_token_hash;
        let pair = if other < hash {
            (other, hash)
        } else {
            (hash, other)
        };
        pairs.insert(pair);
    }
    Ok(pairs.len() as u64)
}

pub(crate) fn build_account_info_json(
    view: &StoredAccountView,
    rev: Option<&str>,
    session_count: u64,
) -> Value {
    json!({
        "did": view.did,
        "handle": view.handle,
        "indexedAt": view.indexed_at,
        "status": view.wire_status(),
        "active": view.active(),
        "rev": rev,
        "sessionCount": session_count,
    })
}
