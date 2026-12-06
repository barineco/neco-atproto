use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

use crate::storage_ports::{EventLogStore, StorageError, StorageErrorKind};

#[derive(Debug, Clone, Copy)]
struct EventSlot {
    offset: u64,
    len: u32,
}

#[derive(Debug, Default)]
struct EventIndexInner {
    by_seq: BTreeMap<u64, EventSlot>,
    file_len: u64,
}

#[derive(Debug)]
pub struct FileEventLogStore {
    root: PathBuf,
    log_path: PathBuf,
    index: RwLock<EventIndexInner>,
    reads: AtomicU64,
}

impl FileEventLogStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|err| {
            StorageError::new(
                "create events directory",
                root.display().to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let log_path = root.join("events.log");
        let mut inner = EventIndexInner::default();
        if log_path.exists() {
            let mut file = File::open(&log_path).map_err(|err| {
                StorageError::new(
                    "open event log",
                    log_path.display().to_string(),
                    StorageErrorKind::Io,
                    err.to_string(),
                )
                .with_source(err)
            })?;
            let total_len = file
                .metadata()
                .map_err(|err| {
                    StorageError::new(
                        "stat event log",
                        log_path.display().to_string(),
                        StorageErrorKind::Io,
                        err.to_string(),
                    )
                    .with_source(err)
                })?
                .len();
            let mut offset = 0u64;
            while offset < total_len {
                if total_len - offset < 16 {
                    break;
                }
                let mut header = [0u8; 16];
                file.read_exact(&mut header).map_err(|err| {
                    StorageError::new(
                        "read event header",
                        offset.to_string(),
                        StorageErrorKind::Io,
                        err.to_string(),
                    )
                    .with_source(err)
                })?;
                let seq = u64::from_le_bytes([
                    header[0], header[1], header[2], header[3], header[4], header[5], header[6],
                    header[7],
                ]);
                let id_len =
                    u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
                let payload_len =
                    u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
                let record_total = 16u64 + id_len as u64 + payload_len as u64;
                if offset + record_total > total_len {
                    break;
                }
                let payload_offset = offset + 16 + id_len as u64;
                file.seek(SeekFrom::Start(payload_offset + payload_len as u64))
                    .map_err(|err| {
                        StorageError::new(
                            "seek event log",
                            seq.to_string(),
                            StorageErrorKind::Io,
                            err.to_string(),
                        )
                        .with_source(err)
                    })?;
                inner.by_seq.insert(
                    seq,
                    EventSlot {
                        offset: payload_offset,
                        len: payload_len,
                    },
                );
                offset += record_total;
            }
            inner.file_len = offset;
        }
        Ok(Self {
            root,
            log_path,
            index: RwLock::new(inner),
            reads: AtomicU64::new(0),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn read_slot(&self, seq: u64, slot: EventSlot) -> Result<Vec<u8>, StorageError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let mut file = File::open(&self.log_path).map_err(|err| {
            StorageError::new(
                "open event log",
                seq.to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        file.seek(SeekFrom::Start(slot.offset)).map_err(|err| {
            StorageError::new(
                "seek event slot",
                seq.to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let mut buf = vec![0u8; slot.len as usize];
        file.read_exact(&mut buf).map_err(|err| {
            StorageError::new(
                "read event payload",
                seq.to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        Ok(buf)
    }
}

impl EventLogStore for FileEventLogStore {
    fn append_event(
        &self,
        seq: u64,
        event_identity: &str,
        event_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut guard = self.index.write().map_err(|_| {
            StorageError::new(
                "append event",
                seq.to_string(),
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        let id_bytes = event_identity.as_bytes();
        let id_len = u32::try_from(id_bytes.len()).map_err(|err| {
            StorageError::new(
                "append event",
                event_identity,
                StorageErrorKind::Decode,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let payload_len = u32::try_from(event_bytes.len()).map_err(|err| {
            StorageError::new(
                "append event",
                seq.to_string(),
                StorageErrorKind::Decode,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&self.log_path)
            .map_err(|err| {
                StorageError::new(
                    "open event log for append",
                    seq.to_string(),
                    StorageErrorKind::Io,
                    err.to_string(),
                )
                .with_source(err)
            })?;
        let base_offset = guard.file_len;
        file.seek(SeekFrom::Start(base_offset)).map_err(|err| {
            StorageError::new(
                "seek event log for append",
                seq.to_string(),
                StorageErrorKind::Io,
                err.to_string(),
            )
            .with_source(err)
        })?;
        let mut header = [0u8; 16];
        header[0..8].copy_from_slice(&seq.to_le_bytes());
        header[8..12].copy_from_slice(&id_len.to_le_bytes());
        header[12..16].copy_from_slice(&payload_len.to_le_bytes());
        file.write_all(&header)
            .and_then(|()| file.write_all(id_bytes))
            .and_then(|()| file.write_all(event_bytes))
            .and_then(|()| file.sync_all())
            .map_err(|err| {
                StorageError::new(
                    "write event log entry",
                    seq.to_string(),
                    StorageErrorKind::Io,
                    err.to_string(),
                )
                .with_source(err)
            })?;
        let payload_offset = base_offset + 16 + id_bytes.len() as u64;
        guard.by_seq.insert(
            seq,
            EventSlot {
                offset: payload_offset,
                len: payload_len,
            },
        );
        guard.file_len = payload_offset + event_bytes.len() as u64;
        Ok(())
    }

    fn get_event_by_seq(&self, seq: u64) -> Result<Option<Vec<u8>>, StorageError> {
        let slot = {
            let guard = self.index.read().map_err(|_| {
                StorageError::new(
                    "get event",
                    seq.to_string(),
                    StorageErrorKind::Conflict,
                    "event log lock poisoned",
                )
            })?;
            guard.by_seq.get(&seq).copied()
        };
        match slot {
            Some(slot) => Ok(Some(self.read_slot(seq, slot)?)),
            None => Ok(None),
        }
    }

    fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StorageError> {
        let targets: Vec<(u64, EventSlot)> = {
            let guard = self.index.read().map_err(|_| {
                StorageError::new(
                    "list events",
                    after_seq.to_string(),
                    StorageErrorKind::Conflict,
                    "event log lock poisoned",
                )
            })?;
            guard
                .by_seq
                .range((after_seq.saturating_add(1))..)
                .take(limit)
                .map(|(&seq, &slot)| (seq, slot))
                .collect()
        };
        let mut out = Vec::with_capacity(targets.len());
        for (seq, slot) in targets {
            out.push(self.read_slot(seq, slot)?);
        }
        Ok(out)
    }

    fn all_events(&self) -> Result<Vec<Vec<u8>>, StorageError> {
        let targets: Vec<(u64, EventSlot)> = {
            let guard = self.index.read().map_err(|_| {
                StorageError::new(
                    "all events",
                    "*",
                    StorageErrorKind::Conflict,
                    "event log lock poisoned",
                )
            })?;
            guard
                .by_seq
                .iter()
                .map(|(&seq, &slot)| (seq, slot))
                .collect()
        };
        let mut out = Vec::with_capacity(targets.len());
        for (seq, slot) in targets {
            out.push(self.read_slot(seq, slot)?);
        }
        Ok(out)
    }

    fn last_seq(&self) -> Result<u64, StorageError> {
        let guard = self.index.read().map_err(|_| {
            StorageError::new(
                "last seq",
                "*",
                StorageErrorKind::Conflict,
                "event log lock poisoned",
            )
        })?;
        Ok(guard.by_seq.keys().next_back().copied().unwrap_or(0))
    }

    fn event_read_count(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn file_event_log_roundtrips_and_supports_o1_seq_lookup() {
        let dir = tempdir().unwrap();
        let log = FileEventLogStore::open(dir.path().join("events")).unwrap();
        for seq in 1..=20u64 {
            let id = format!("evt-{seq:03}");
            let payload = format!("car-payload-{seq}").into_bytes();
            log.append_event(seq, &id, &payload).unwrap();
        }
        drop(log);

        let reopened = FileEventLogStore::open(dir.path().join("events")).unwrap();
        assert_eq!(reopened.last_seq().unwrap(), 20);
        let before = reopened.event_read_count();
        assert_eq!(
            reopened.get_event_by_seq(13).unwrap(),
            Some(b"car-payload-13".to_vec())
        );
        assert_eq!(reopened.event_read_count() - before, 1);
        assert_eq!(reopened.list_events_since(18, 10).unwrap().len(), 2);
    }
}
