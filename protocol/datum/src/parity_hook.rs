use crate::error::DatumError;
use crate::parity::{ParityConfig, ParityGroup, ParityStore};
use crate::parity_codec::encode_group;
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook};
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::DagCborMstDecoder;

pub struct ParityCommitHook<S: ParityStore> {
    store: S,
    config: ParityConfig,
}

impl<S: ParityStore> ParityCommitHook<S> {
    pub fn new(store: S, config: ParityConfig) -> Self {
        Self { store, config }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn rebuild(
        &mut self,
        repo: &str,
        block_store: &dyn BlockStore,
        root_cid: &Cid,
    ) -> Result<(), DatumError> {
        neco_atproto_repo::mst_verify::verify_mst_integrity(
            block_store,
            &DagCborMstDecoder,
            root_cid,
        )
        .map_err(|cause| {
            DatumError::Mst(neco_atproto_repo::mst::MstError::Verification(Box::new(
                cause,
            )))
        })?;
        let mut block_cids = Vec::new();
        collect_all_block_cids(block_store, &DagCborMstDecoder, root_cid, &mut block_cids)?;
        block_cids.sort_by(|left, right| left.as_str().cmp(right.as_str()));

        block_cids.dedup();
        let groups = build_groups(block_store, &self.config, &block_cids)?;
        self.store.replace_all(repo, groups)
    }
}

impl<S: ParityStore> CommitHook for ParityCommitHook<S> {
    fn identity(&self) -> &str {
        "repository-parity"
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        block_store: &dyn BlockStore,
    ) -> Result<(), neco_atproto_repo::commit_manager::HookFailure> {
        self.rebuild(repo, block_store, event.commit.data())
            .map_err(|cause| {
                neco_atproto_repo::commit_manager::HookFailure::new(
                    "parity projection",
                    repo,
                    &event.commit_cid,
                    None,
                    cause,
                )
            })
    }
}

fn collect_all_block_cids(
    block_store: &dyn BlockStore,
    decoder: &dyn MstNodeDecoder,
    root_cid: &Cid,
    block_cids: &mut Vec<Cid>,
) -> Result<(), DatumError> {
    block_cids.push(root_cid.clone());

    let bytes = block_store
        .read_block(root_cid)
        .map_err(DatumError::block_store_cause)?
        .ok_or_else(|| {
            DatumError::Mst(neco_atproto_repo::mst::MstError::MissingBlock(
                root_cid.clone(),
            ))
        })?;
    let node = decoder.decode_node(&bytes).map_err(DatumError::Mst)?;

    if let Some(left) = node.left() {
        collect_all_block_cids(block_store, decoder, left, block_cids)?;
    }

    for entry in node.entries() {
        block_cids.push(entry.value().clone());
        if let Some(tree) = entry.tree() {
            collect_all_block_cids(block_store, decoder, tree, block_cids)?;
        }
    }

    Ok(())
}

fn build_groups(
    block_store: &dyn BlockStore,
    config: &ParityConfig,
    block_cids: &[Cid],
) -> Result<Vec<ParityGroup>, DatumError> {
    let mut groups = Vec::new();

    for (group_index, chunk) in block_cids.chunks(config.group_size()).enumerate() {
        let mut payloads = Vec::with_capacity(chunk.len());
        for cid in chunk {
            let bytes = block_store
                .read_block(cid)
                .map_err(DatumError::block_store_cause)?
                .ok_or_else(|| {
                    DatumError::BlockStore(format!(
                        "missing block while building parity: {}",
                        cid.as_str()
                    ))
                })?;
            payloads.push(bytes);
        }

        let Ok(group_id) = u32::try_from(group_index) else {
            return Err(DatumError::InvalidArgument(
                "too many parity groups for u32 group ids".to_owned(),
            ));
        };
        groups.push(encode_group(
            group_id,
            &chunk.iter().cloned().zip(payloads).collect::<Vec<_>>(),
            config.parity_shards(),
        )?);
    }

    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::build_groups;
    use crate::error::DatumError;
    use crate::parity::ParityConfig;
    use neco_atproto_repo::blockstore::MemoryBlockStore;
    use neco_atproto_repo::cid_bridge::{binary_cid_to_core, compute_cid};
    use neco_cid::Codec;
    use std::error::Error;

    #[test]
    fn parity_hook_groups_failure_names_condition() {
        let missing_cid =
            binary_cid_to_core(&compute_cid(Codec::Raw, b"missing-parity-block").unwrap()).unwrap();
        let store = MemoryBlockStore::new();
        let error = build_groups(
            &store,
            &ParityConfig::default(),
            std::slice::from_ref(&missing_cid),
        )
        .unwrap_err();
        assert!(error.source().is_none());
        let expected = format!(
            "missing block while building parity: {}",
            missing_cid.as_str()
        );
        assert!(matches!(
            error,
            DatumError::BlockStore(ref condition) if condition == &expected
        ));
    }
}
