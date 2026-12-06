//! Block storage abstractions for repo traversal and mutation.

use neco_atproto_core::Cid;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone)]
pub enum BlockStoreError {
    Io(String),
    Content {
        operation: &'static str,
        cid: Cid,
        cause: crate::cid_bridge::CidBridgeError,
    },
    Recovery {
        cid: Cid,
        cause: std::sync::Arc<dyn std::error::Error + Send + Sync>,
    },
    FileIo {
        operation: &'static str,
        path: PathBuf,
        cause: std::sync::Arc<std::io::Error>,
    },
}

impl fmt::Display for BlockStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "I/O error: {message}"),
            Self::Content {
                operation,
                cid,
                cause,
            } => write!(f, "{operation} {}: {cause}", cid.as_str()),
            Self::Recovery { cid, cause } => write!(f, "recover/repair {}: {cause}", cid.as_str()),
            Self::FileIo {
                operation,
                path,
                cause,
            } => write!(f, "{operation} {}: {cause}", path.display()),
        }
    }
}

impl std::error::Error for BlockStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Content { cause, .. } => Some(cause),
            Self::Recovery { cause, .. } => Some(cause.as_ref()),
            Self::FileIo { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}
impl PartialEq for BlockStoreError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Io(left), Self::Io(right)) => left == right,
            (
                Self::Content {
                    operation: left_op,
                    cid: left_cid,
                    cause: left_cause,
                },
                Self::Content {
                    operation: right_op,
                    cid: right_cid,
                    cause: right_cause,
                },
            ) => left_op == right_op && left_cid == right_cid && left_cause == right_cause,
            (
                Self::Recovery {
                    cid: left_cid,
                    cause: left_cause,
                },
                Self::Recovery {
                    cid: right_cid,
                    cause: right_cause,
                },
            ) => left_cid == right_cid && std::sync::Arc::ptr_eq(left_cause, right_cause),
            (
                Self::FileIo {
                    operation: left_op,
                    path: left_path,
                    cause: left,
                },
                Self::FileIo {
                    operation: right_op,
                    path: right_path,
                    cause: right,
                },
            ) => {
                left_op == right_op
                    && left_path == right_path
                    && left.kind() == right.kind()
                    && left.raw_os_error() == right.raw_os_error()
            }
            _ => false,
        }
    }
}
impl Eq for BlockStoreError {}

pub trait BlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError>;
    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError>;
}

/// A write-isolated view that reads staged blocks before the base store.
/// Callers publish the staged set after checking every repository invariant.
pub struct CandidateBlockStore<'a, S: BlockStore> {
    base: &'a S,
    staged: HashMap<Cid, Vec<u8>>,
}

impl<'a, S: BlockStore> CandidateBlockStore<'a, S> {
    pub fn new(base: &'a S) -> Self {
        Self {
            base,
            staged: HashMap::new(),
        }
    }

    pub fn into_staged(self) -> Vec<(Cid, Vec<u8>)> {
        let mut blocks = self.staged.into_iter().collect::<Vec<_>>();
        blocks.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));
        blocks
    }

    pub fn staged_blocks(&self) -> impl Iterator<Item = (&Cid, &[u8])> {
        self.staged
            .iter()
            .map(|(cid, bytes)| (cid, bytes.as_slice()))
    }
}

impl<S: BlockStore> BlockStore for CandidateBlockStore<'_, S> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        let bytes = match self.staged.get(cid) {
            Some(bytes) => Some(bytes.clone()),
            None => self.base.read_block(cid)?,
        };
        if let Some(bytes) = bytes.as_deref() {
            verify_content("candidate read", cid, bytes)?;
        }
        Ok(bytes)
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        verify_content("candidate write", &cid, &data)?;
        self.staged.insert(cid, data);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FileBlockStore {
    dir: PathBuf,
}

impl FileBlockStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, BlockStoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)
            .map_err(|cause| io_error("create block directory", &dir, cause))?;
        Ok(Self { dir })
    }

    pub fn block_path(&self, cid: &Cid) -> PathBuf {
        let key = cid.as_str();
        let prefix = &key[..key.len().min(2)];
        self.dir.join(prefix).join(key)
    }

    fn temp_path(&self, cid: &Cid) -> PathBuf {
        static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

        let key = cid.as_str();
        let prefix = &key[..key.len().min(2)];
        self.dir.join(prefix).join(format!(
            ".{}.tmp.{}.{}",
            key,
            process::id(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }
}

impl BlockStore for FileBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        let path = self.block_path(cid);

        match fs::read(&path) {
            Ok(bytes) => {
                verify_content("file read", cid, &bytes)?;
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(cause) => Err(io_error("read block file", &path, cause)),
        }
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        verify_content("file write", &cid, &data)?;
        let path = self.block_path(&cid);

        match self.read_block(&cid) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) | Err(BlockStoreError::Content { .. }) => {}
            Err(cause) => return Err(cause),
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|cause| io_error("create block shard directory", parent, cause))?;
        }
        let temp_path = self.temp_path(&cid);
        let write_result = (|| -> Result<(), std::io::Error> {
            use std::io::Write;
            let mut file = fs::File::create(&temp_path)?;
            file.write_all(&data)?;
            file.sync_all()
        })();
        if let Err(cause) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(io_error("write staged block file", &temp_path, cause));
        }

        match fs::rename(&temp_path, &path) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = fs::remove_file(&temp_path);
                Err(io_error("publish block file", &path, error))
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MemoryBlockStore {
    blocks: HashMap<Cid, Vec<u8>>,
}

impl MemoryBlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, cid: Cid, bytes: Vec<u8>) -> Option<Vec<u8>> {
        self.blocks.insert(cid, bytes)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Cid, &[u8])> {
        self.blocks.iter().map(|(k, v)| (k, v.as_slice()))
    }
}

impl BlockStore for MemoryBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        let bytes = self.blocks.get(cid).cloned();
        if let Some(bytes) = bytes.as_deref() {
            verify_content("memory read", cid, bytes)?;
        }
        Ok(bytes)
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        verify_content("memory write", &cid, &data)?;
        self.blocks.insert(cid, data);
        Ok(())
    }
}

fn io_error(
    operation: &'static str,
    path: &std::path::Path,
    cause: std::io::Error,
) -> BlockStoreError {
    BlockStoreError::FileIo {
        operation,
        path: path.to_owned(),
        cause: std::sync::Arc::new(cause),
    }
}

fn verify_content(operation: &'static str, cid: &Cid, bytes: &[u8]) -> Result<(), BlockStoreError> {
    crate::cid_bridge::verify_block(cid, bytes).map_err(|cause| BlockStoreError::Content {
        operation,
        cid: cid.clone(),
        cause,
    })
}
