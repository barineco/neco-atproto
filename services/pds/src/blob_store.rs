use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::storage_ports::{BlobRead, BlobWrite, StorageError, StorageErrorKind};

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
        let prefix: String = cid.chars().take(2).collect();
        self.root.join(prefix).join(cid)
    }

    #[allow(dead_code)]
    pub fn root(&self) -> &Path {
        &self.root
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

impl BlobRead for FsBlobStore {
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
}

impl BlobWrite for FsBlobStore {
    fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), StorageError> {
        Self::verify_cid("put blob", cid, data)?;
        let path = self.blob_path(cid);
        neco_atproto_repo::durable::write_durably(&path, data).map_err(|err| {
            StorageError::new(
                err.step.operation(),
                cid,
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })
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
