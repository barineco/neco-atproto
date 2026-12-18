// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_server_core::context::ServerFailure;
use serde_json::{json, Value};

use crate::account::KnownAccountStatus;
use crate::storage_ports::BlobMeta;

use super::invite::InviteLedger;
use super::projection::decode_stored_account_view;

#[derive(Default)]
pub(crate) struct AccountBuckets {
    pub(crate) active: u64,
    pub(crate) suspended: u64,
    pub(crate) takendown: u64,
    pub(crate) deactivated: u64,
    pub(crate) deleted: u64,
}

impl AccountBuckets {
    pub(crate) fn total(&self) -> u64 {
        self.active + self.suspended + self.takendown + self.deactivated + self.deleted
    }

    pub(crate) fn record(
        &mut self,
        active: bool,
        status: Option<KnownAccountStatus>,
        did: &str,
    ) -> Result<(), ServerFailure> {
        match (active, status) {
            (true, None) => {
                self.active += 1;
                Ok(())
            }
            (false, Some(KnownAccountStatus::Suspended)) => {
                self.suspended += 1;
                Ok(())
            }
            (false, Some(KnownAccountStatus::Takendown)) => {
                self.takendown += 1;
                Ok(())
            }
            (false, Some(KnownAccountStatus::Deactivated)) => {
                self.deactivated += 1;
                Ok(())
            }
            (false, Some(KnownAccountStatus::Deleted)) => {
                self.deleted += 1;
                Ok(())
            }
            _ => Err(ServerFailure::new(
                "build_server_stats",
                "account status is outside the five server stats buckets",
            )
            .with_subject(did.to_owned())),
        }
    }
}

pub(crate) fn build_server_stats(
    core: &crate::core::PdsCore,
    accounts: &[(String, Vec<u8>)],
    blob_entries: &[(String, Vec<u8>)],
    last_seq: u64,
    table_count: usize,
    total_value_bytes: u64,
    invite_entries: &[(String, Vec<u8>)],
) -> Result<Value, ServerFailure> {
    let mut buckets = AccountBuckets::default();
    for (did, bytes) in accounts {
        let view = decode_stored_account_view(bytes)?;
        buckets.record(view.active(), view.status(), did)?;
    }
    let account_total = buckets.total();
    let mut blob_total_bytes = 0u64;
    for (_, bytes) in blob_entries {
        let meta: BlobMeta = serde_json::from_slice(bytes).map_err(|err| {
            ServerFailure::new("build_server_stats", "blob metadata decoding failed")
                .with_source(err)
        })?;
        blob_total_bytes = blob_total_bytes.saturating_add(meta.size);
    }
    let (firehose_enabled, subscriber_count, history_len) = match &core.event_bus {
        Some(bus) => (
            true,
            bus.subscriber_count() as u64,
            bus.history_len() as u64,
        ),
        None => (false, 0, 0),
    };
    let invite_stats = InviteLedger::stats_from_entries(invite_entries)?;
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "accounts": {
            "total": account_total,
            "active": buckets.active,
            "suspended": buckets.suspended,
            "takendown": buckets.takendown,
            "deactivated": buckets.deactivated,
            "deleted": buckets.deleted,
        },
        "repos": {
            "total": account_total,
        },
        "blobs": {
            "count": blob_entries.len() as u64,
            "totalBytes": blob_total_bytes,
        },
        "firehose": {
            "enabled": firehose_enabled,
            "lastSeq": last_seq,
            "subscriberCount": subscriber_count,
            "historyLen": history_len,
        },
        "storage": {
            "tableCount": table_count as u64,
            "totalValueBytes": total_value_bytes,
        },
        "invites": {
            "required": core.admin_config.invite_code_required,
            "total": invite_stats.total,
            "active": invite_stats.active,
        },
    }))
}
