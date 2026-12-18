use crate::error::DatumError;
use crate::parity::ParityStore;
use crate::parity_codec::cid_matches;
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError};
use std::cell::RefCell;

pub struct RecoveringBlockStore<P: ParityStore> {
    inner: RefCell<Box<dyn BlockStore>>,
    parity: P,
    repo: String,
}

impl<P: ParityStore> RecoveringBlockStore<P> {
    pub fn new(inner: Box<dyn BlockStore>, parity: P, repo: String) -> Result<Self, DatumError> {
        if repo.is_empty() {
            return Err(DatumError::InvalidArgument(
                "recovering block store repo must not be empty".to_owned(),
            ));
        }

        Ok(Self {
            inner: RefCell::new(inner),
            parity,
            repo,
        })
    }

    pub fn read_repaired(&self, cid: &Cid) -> Result<Option<RepairOutcome>, DatumError> {
        let current = self.inner.borrow().read_block(cid);
        match current {
            Ok(Some(bytes)) if cid_matches(cid, &bytes)? => {
                return Ok(Some(RepairOutcome {
                    cid: cid.clone(),
                    bytes,
                    repaired: false,
                }))
            }
            Ok(_) | Err(BlockStoreError::Content { .. }) => {}
            Err(cause) => return Err(DatumError::block_store_cause(cause)),
        }
        let Some(bytes) = self.recover_block(cid)? else {
            return Ok(None);
        };
        neco_atproto_repo::cid_bridge::verify_block(cid, &bytes).map_err(DatumError::CidBridge)?;
        self.inner
            .borrow_mut()
            .write_block(cid.clone(), bytes.clone())
            .map_err(DatumError::block_store_cause)?;
        Ok(Some(RepairOutcome {
            cid: cid.clone(),
            bytes,
            repaired: true,
        }))
    }

    fn recover_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, DatumError> {
        let Some(group) = self.parity.get_group_for_block(&self.repo, cid)? else {
            return Ok(None);
        };

        let mut blocks = std::collections::HashMap::new();
        for member in group.block_cids() {
            let observed = self.inner.borrow().read_block(member);
            match observed {
                Ok(Some(bytes)) => {
                    blocks.insert(member.clone(), bytes);
                }
                Ok(None) => {}
                Err(BlockStoreError::Content { .. }) => {}
                Err(cause) => return Err(DatumError::block_store_cause(cause)),
            }
        }
        let resolved = crate::parity_codec::recover_group(&group, &blocks)?;
        let Some((_, recovered)) = resolved.into_iter().find(|(member, _)| member == cid) else {
            return Ok(None);
        };
        Ok(Some(recovered))
    }
}

impl<P: ParityStore> BlockStore for RecoveringBlockStore<P> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.read_repaired(cid)
            .map(|outcome| outcome.map(|outcome| outcome.bytes))
            .map_err(|cause| BlockStoreError::Recovery {
                cid: cid.clone(),
                cause: std::sync::Arc::new(cause),
            })
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.inner.borrow_mut().write_block(cid, data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairOutcome {
    cid: Cid,
    bytes: Vec<u8>,
    repaired: bool,
}
impl RepairOutcome {
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn repaired(&self) -> bool {
        self.repaired
    }
}
