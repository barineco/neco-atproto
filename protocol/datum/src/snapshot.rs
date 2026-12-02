use crate::query::IndexEntry;
use neco_atproto_core::{Cid, Did, Tid};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SchemaIdentity {
    collection: String,
    index: String,
    version: String,
}
impl SchemaIdentity {
    pub fn new(collection: &str, index: &str, version: &str) -> Self {
        Self {
            collection: collection.to_owned(),
            index: index.to_owned(),
            version: version.to_owned(),
        }
    }
    pub fn collection(&self) -> &str {
        &self.collection
    }
    pub fn index(&self) -> &str {
        &self.index
    }
    pub fn version(&self) -> &str {
        &self.version
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedRevision {
    did: Did,
    commit: Cid,
    revision: Tid,
    data: Cid,
    schemas: Vec<SchemaIdentity>,
}
impl IndexedRevision {
    pub(crate) fn new(
        did: Did,
        commit: Cid,
        revision: Tid,
        data: Cid,
        schemas: Vec<SchemaIdentity>,
    ) -> Self {
        Self {
            did,
            commit,
            revision,
            data,
            schemas,
        }
    }
    pub fn did(&self) -> &Did {
        &self.did
    }
    pub fn commit(&self) -> &Cid {
        &self.commit
    }
    pub fn revision(&self) -> &Tid {
        &self.revision
    }
    pub fn data(&self) -> &Cid {
        &self.data
    }
    pub fn schemas(&self) -> &[SchemaIdentity] {
        &self.schemas
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    Current,
    Stale { requested: Cid },
}
pub struct IndexedQueryResult {
    pub entries: Vec<IndexEntry>,
    pub source: IndexedRevision,
    pub schema: SchemaIdentity,
    pub freshness: Freshness,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotCondition {
    MissingSource,
    SchemaMismatch,
    BaseMismatch {
        indexed: Cid,
        supplied: Option<Cid>,
    },
    OutOfOrder {
        indexed: Tid,
        supplied: Tid,
    },
    ConflictingReplay {
        indexed: Cid,
        supplied: Cid,
    },
    DiffMismatch,
    DidMismatch,
    ConcurrentMutation {
        expected: Option<usize>,
        actual: usize,
    },
}
