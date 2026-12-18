// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use crate::persistent_state::DurableEvent;
use crate::storage_ports::{StorageError, StorageErrorKind};

pub(crate) fn encode_event(event: &DurableEvent) -> Result<Vec<u8>, StorageError> {
    serde_json::to_vec(event).map_err(|err| {
        StorageError::new(
            "encode event",
            event.cursor().to_string(),
            StorageErrorKind::Decode,
            err.to_string(),
        )
        .with_source(err)
    })
}

pub(crate) fn decode_event(bytes: &[u8]) -> Result<DurableEvent, StorageError> {
    serde_json::from_slice(bytes).map_err(|err| {
        StorageError::new(
            "decode event",
            "event",
            StorageErrorKind::Decode,
            err.to_string(),
        )
        .with_source(err)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::Did;
    use neco_atproto_sync::{
        encode_account_event, verify_account_event, PdsEventAuthScope, PdsEventCoverage,
        PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance,
        PdsSourceGeneration,
    };
    use std::error::Error;

    fn sample_event(seq: u64) -> DurableEvent {
        let did = Did::new("did:plc:alice").expect("did");
        let payload =
            encode_account_event(seq, &did, "2026-10-15T10:00:00Z", true, None).expect("payload");
        let payload_cid =
            crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload).expect("cid");
        let gen_id = "gen-1".to_owned();
        let namespace = PdsEventNamespace::new(
            "did:web:pds.example".to_owned(),
            "https://pds.example".to_owned(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .expect("namespace");
        let provenance = PdsEventProvenance::new(
            gen_id.clone(),
            seq,
            payload_cid,
            "#account".to_owned(),
            "1".to_owned(),
        )
        .expect("provenance");
        let identity = PdsEventIdentity::new(namespace.clone(), provenance);
        let generation =
            PdsSourceGeneration::new("source-1".to_owned(), gen_id.clone(), "obs-1".to_owned(), 1)
                .expect("generation");
        let cursor = PdsEventCursor::new(namespace, gen_id.clone(), seq).expect("cursor");
        let auth_scope = PdsEventAuthScope::PublicSync {
            capability_identity: "cap-1".to_owned(),
            declaration_revision: 1,
        };
        let coverage = PdsEventCoverage::new(
            "source-1".to_owned(),
            gen_id,
            vec![did.as_str().to_owned()],
            vec!["#account".to_owned()],
            auth_scope.clone(),
            100,
            seq,
        )
        .expect("coverage");
        let (receipt, witness) =
            verify_account_event(&identity, did.as_str(), 1, &payload).expect("verify");
        DurableEvent::new_account(
            identity,
            generation,
            cursor,
            "2026-10-15T10:00:00Z".to_owned(),
            "1".to_owned(),
            payload,
            receipt,
            witness,
            coverage,
            auth_scope,
            "cap-1".to_owned(),
        )
        .expect("durable event")
    }

    #[test]
    fn encode_and_decode_event_roundtrip() {
        let event = sample_event(1);
        let bytes = encode_event(&event).expect("encode");
        let decoded = decode_event(&bytes).expect("decode");
        assert_eq!(decoded, event);
    }

    #[test]
    fn decode_event_failure_preserves_serde_source() {
        let err = decode_event(b"not-json").expect_err("invalid event json must fail");
        assert_eq!(err.kind, StorageErrorKind::Decode);
        assert!(err
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }
}
