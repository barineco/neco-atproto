use crate::error::DatumError;
use neco_atproto_core::Cid;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityConfig {
    group_size: usize,
    parity_shards: usize,
}

impl Default for ParityConfig {
    fn default() -> Self {
        Self {
            group_size: 16,
            parity_shards: 4,
        }
    }
}

impl ParityConfig {
    pub fn new(group_size: usize, parity_shards: usize) -> Result<Self, DatumError> {
        if group_size == 0 {
            return Err(DatumError::InvalidArgument(
                "parity group_size must be greater than zero".to_owned(),
            ));
        }

        if parity_shards == 0 {
            return Err(DatumError::InvalidArgument(
                "parity parity_shards must be greater than zero".to_owned(),
            ));
        }

        if group_size
            .checked_add(parity_shards)
            .is_none_or(|count| count > 255)
        {
            return Err(DatumError::InvalidArgument(
                "parity codeword length must be at most 255".to_owned(),
            ));
        }

        Ok(Self {
            group_size,
            parity_shards,
        })
    }

    pub fn group_size(&self) -> usize {
        self.group_size
    }

    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityGroup {
    group_id: u32,
    block_cids: Vec<Cid>,
    parity_shards: Vec<Vec<u8>>,
    max_symbol_len: usize,
}

impl ParityGroup {
    pub fn new(
        group_id: u32,
        block_cids: Vec<Cid>,
        parity_shards: Vec<Vec<u8>>,
        max_symbol_len: usize,
    ) -> Result<Self, DatumError> {
        if block_cids.is_empty() {
            return Err(DatumError::InvalidArgument(
                "parity group must contain at least one block cid".to_owned(),
            ));
        }

        if parity_shards.is_empty() {
            return Err(DatumError::InvalidArgument(
                "parity group must contain at least one parity shard".to_owned(),
            ));
        }

        if max_symbol_len < 2 {
            return Err(DatumError::InvalidArgument(
                "parity max_symbol_len must include the two-byte length prefix".to_owned(),
            ));
        }
        if max_symbol_len > u16::MAX as usize + 2
            || block_cids
                .len()
                .checked_add(parity_shards.len())
                .is_none_or(|count| count > 255)
        {
            return Err(DatumError::InvalidArgument(
                "parity payload/codeword budget exceeded".to_owned(),
            ));
        }
        let mut identities = std::collections::HashSet::new();
        if block_cids.iter().any(|cid| !identities.insert(cid)) {
            return Err(DatumError::InvalidArgument(
                "duplicate CID within parity group".to_owned(),
            ));
        }

        if parity_shards
            .iter()
            .any(|shard| shard.len() != max_symbol_len)
        {
            return Err(DatumError::InvalidArgument(
                "parity shards must all match max_symbol_len".to_owned(),
            ));
        }

        Ok(Self {
            group_id,
            block_cids,
            parity_shards,
            max_symbol_len,
        })
    }

    pub fn group_id(&self) -> u32 {
        self.group_id
    }

    pub fn block_cids(&self) -> &[Cid] {
        &self.block_cids
    }

    pub fn parity_shards(&self) -> &[Vec<u8>] {
        &self.parity_shards
    }

    pub fn max_symbol_len(&self) -> usize {
        self.max_symbol_len
    }
}

pub trait ParityStore: Send + Sync {
    fn store_groups(&mut self, repo: &str, groups: Vec<ParityGroup>) -> Result<(), DatumError>;
    fn get_group_for_block(&self, repo: &str, cid: &Cid)
        -> Result<Option<ParityGroup>, DatumError>;
    fn replace_all(&mut self, repo: &str, groups: Vec<ParityGroup>) -> Result<(), DatumError>;
    fn clear(&mut self, repo: &str) -> Result<(), DatumError>;
}

#[derive(Debug, Clone, Default)]
pub struct MemoryParityStore {
    repos: HashMap<String, RepoParityState>,
}

#[derive(Debug, Clone, Default)]
struct RepoParityState {
    groups: Vec<ParityGroup>,
    group_by_cid: HashMap<Cid, usize>,
}

impl MemoryParityStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn replace_repo_groups(&mut self, repo: &str, groups: Vec<ParityGroup>) {
        let mut group_by_cid = HashMap::new();
        for (index, group) in groups.iter().enumerate() {
            for cid in group.block_cids() {
                group_by_cid.insert(cid.clone(), index);
            }
        }

        self.repos.insert(
            repo.to_owned(),
            RepoParityState {
                groups,
                group_by_cid,
            },
        );
    }
}

impl ParityStore for MemoryParityStore {
    fn store_groups(&mut self, repo: &str, mut groups: Vec<ParityGroup>) -> Result<(), DatumError> {
        let entry = self.repos.entry(repo.to_owned()).or_default();
        let offset = entry.groups.len();

        for (index, group) in groups.iter().enumerate() {
            for cid in group.block_cids() {
                entry.group_by_cid.insert(cid.clone(), offset + index);
            }
        }

        entry.groups.append(&mut groups);
        Ok(())
    }

    fn get_group_for_block(
        &self,
        repo: &str,
        cid: &Cid,
    ) -> Result<Option<ParityGroup>, DatumError> {
        let Some(state) = self.repos.get(repo) else {
            return Ok(None);
        };

        let Some(index) = state.group_by_cid.get(cid).copied() else {
            return Ok(None);
        };

        Ok(state.groups.get(index).cloned())
    }

    fn replace_all(&mut self, repo: &str, groups: Vec<ParityGroup>) -> Result<(), DatumError> {
        self.replace_repo_groups(repo, groups);
        Ok(())
    }

    fn clear(&mut self, repo: &str) -> Result<(), DatumError> {
        self.repos.remove(repo);
        Ok(())
    }
}
