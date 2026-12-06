use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::storage_ports::{BlobStore, StorageError, StorageErrorKind};

#[derive(Debug, Clone)]
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|err| {
            StorageError::new(
                "create blob root directory",
                root.display().to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        Ok(Self { root })
    }

    pub fn blob_path(&self, cid: &str) -> PathBuf {
        let prefix = &cid[..cid.len().min(2)];
        self.root.join(prefix).join(cid)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn temp_path(&self, cid: &str) -> PathBuf {
        static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let prefix = &cid[..cid.len().min(2)];
        self.root.join(prefix).join(format!(
            ".{cid}.tmp.{}.{}",
            process::id(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn verify_cid(operation: &'static str, cid: &str, data: &[u8]) -> Result<(), StorageError> {
        let computed =
            crate::content_hash::cid_multibase(neco_cid::Codec::Raw, data).map_err(|err| {
                StorageError::new(
                    operation,
                    cid,
                    StorageErrorKind::CidMismatch,
                    err.to_string(),
                )
                .with_source(err)
            })?;
        if computed != cid {
            return Err(StorageError::new(
                operation,
                cid,
                StorageErrorKind::CidMismatch,
                format!("computed CID {computed} differs from expected {cid}"),
            ));
        }
        Ok(())
    }
}

impl BlobStore for FsBlobStore {
    fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), StorageError> {
        Self::verify_cid("put blob", cid, data)?;
        let path = self.blob_path(cid);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                StorageError::new(
                    "create blob shard directory",
                    parent.display().to_string(),
                    StorageErrorKind::Io,
                    err.to_string(),
                )
                .with_source(err)
            })?;
        }
        let temp_path = self.temp_path(cid);
        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = fs::File::create(&temp_path)?;
            file.write_all(data)?;
            file.sync_all()
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(StorageError::new(
                "write staged blob file",
                cid,
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err));
        }
        if let Err(err) = fs::rename(&temp_path, &path) {
            let _ = fs::remove_file(&temp_path);
            return Err(StorageError::new(
                "publish blob file",
                cid,
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err));
        }
        Ok(())
    }

    fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.blob_path(cid);
        match fs::read(&path) {
            Ok(bytes) => {
                Self::verify_cid("get blob", cid, &bytes)?;
                Ok(Some(bytes))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => {
                Err(
                    StorageError::new("read blob file", cid, StorageErrorKind::Io, err.to_string())
                        .with_source(err),
                )
            }
        }
    }

    fn has_blob(&self, cid: &str) -> Result<bool, StorageError> {
        Ok(self.blob_path(cid).is_file())
    }

    fn delete_blob(&self, cid: &str) -> Result<(), StorageError> {
        let path = self.blob_path(cid);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StorageError::new(
                "delete blob file",
                cid,
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fs_blob_store_roundtrips_shards_and_detects_corruption() {
        let dir = tempdir().unwrap();
        let store = FsBlobStore::open(dir.path().join("blobs")).unwrap();
        let data = b"hello blob payload".to_vec();
        let cid = crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &data).unwrap();

        store.put_blob(&cid, &data).unwrap();
        assert!(store.has_blob(&cid).unwrap());
        assert!(store
            .blob_path(&cid)
            .starts_with(dir.path().join("blobs").join(&cid[..2])));
        assert_eq!(store.get_blob(&cid).unwrap(), Some(data));

        fs::write(store.blob_path(&cid), b"corrupted").unwrap();
        let err = store.get_blob(&cid).unwrap_err();
        assert_eq!(err.operation, "get blob");
        assert_eq!(err.subject, cid);
        assert_eq!(err.kind, StorageErrorKind::CidMismatch);
    }
}
