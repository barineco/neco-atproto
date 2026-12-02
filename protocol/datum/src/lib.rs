#![allow(clippy::result_large_err, clippy::large_enum_variant)]

//! AT Protocol レコードの secondary index エンジン。

pub mod car_parity;
pub mod error;
pub mod hook;
pub mod mst_store;
pub mod parity;
pub(crate) mod parity_codec;
pub mod parity_hook;
pub mod query;
pub mod record_store;
pub mod recovery;
pub mod schema;
pub mod snapshot;
pub mod store;

pub use car_parity::{encode_car_parity, recover_car, CarParity};
pub use error::DatumError;
pub use hook::DatumCommitHook;
pub use mst_store::MstIndexStore;
pub use parity::{MemoryParityStore, ParityConfig, ParityGroup, ParityStore};
pub use parity_hook::ParityCommitHook;
pub use query::{IndexEntry, IndexQuery};
pub use record_store::RecordStore;
pub use recovery::{RecoveringBlockStore, RepairOutcome};
pub use schema::IndexSchema;
pub use snapshot::{
    Freshness, IndexedQueryResult, IndexedRevision, SchemaIdentity, SnapshotCondition,
};
pub use store::{IndexStore, SharedIndexStore};
