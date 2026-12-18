// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

//! Durable file replacement helpers.

use std::borrow::Cow;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableStep {
    CreateParent,
    ReadExisting,
    WriteTemp,
    SyncTemp,
    Rename,
    SyncParent,
}

impl DurableStep {
    pub const fn operation(self) -> &'static str {
        match self {
            Self::CreateParent => "create parent directory",
            Self::ReadExisting => "read existing file",
            Self::WriteTemp => "write staged temp file",
            Self::SyncTemp => "sync staged temp file",
            Self::Rename => "rename staged temp file",
            Self::SyncParent => "sync parent directory",
        }
    }
}

#[derive(Debug)]
pub struct DurableWriteFailure {
    pub step: DurableStep,
    pub path: PathBuf,
    pub source: io::Error,
}

impl fmt::Display for DurableWriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.step.operation(),
            self.path.display(),
            self.source
        )
    }
}

impl std::error::Error for DurableWriteFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn next_temp_path(path: &Path, parent: Option<&Path>) -> PathBuf {
    static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or(Cow::Borrowed("file"));
    let temp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    match parent {
        Some(parent) => parent.join(temp_name),
        None => PathBuf::from(temp_name),
    }
}

pub fn write_durably(path: &Path, bytes: &[u8]) -> Result<(), DurableWriteFailure> {
    match fs::read(path) {
        Ok(existing) if existing == bytes => return Ok(()),
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(DurableWriteFailure {
                step: DurableStep::ReadExisting,
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent).map_err(|source| DurableWriteFailure {
            step: DurableStep::CreateParent,
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let temp_path = next_temp_path(path, parent);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)
        .map_err(|source| DurableWriteFailure {
            step: DurableStep::WriteTemp,
            path: temp_path.clone(),
            source,
        })?;

    if let Err(source) = file.write_all(bytes) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(DurableWriteFailure {
            step: DurableStep::WriteTemp,
            path: temp_path,
            source,
        });
    }

    if let Err(source) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(DurableWriteFailure {
            step: DurableStep::SyncTemp,
            path: temp_path,
            source,
        });
    }
    drop(file);

    if let Err(source) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(DurableWriteFailure {
            step: DurableStep::Rename,
            path: path.to_path_buf(),
            source,
        });
    }

    let sync_dir = parent.unwrap_or_else(|| Path::new("."));
    let dir_file = File::open(sync_dir).map_err(|source| DurableWriteFailure {
        step: DurableStep::SyncParent,
        path: sync_dir.to_path_buf(),
        source,
    })?;
    dir_file.sync_all().map_err(|source| DurableWriteFailure {
        step: DurableStep::SyncParent,
        path: sync_dir.to_path_buf(),
        source,
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "atproto-durable-{label}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn write_durably_creates_parents_writes_and_cleans_temp_files() {
        let root = unique_temp_dir("create");
        let target = root.join("nested").join("payload.bin");
        write_durably(&target, b"hello-durable").expect("write durably");
        assert_eq!(fs::read(&target).expect("read back"), b"hello-durable");
        let entries: Vec<_> = fs::read_dir(target.parent().expect("parent"))
            .expect("read_dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["payload.bin".to_owned()]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_durably_skips_rewrite_when_existing_matches_and_replaces_when_different() {
        let root = unique_temp_dir("replace");
        let target = root.join("item.bin");
        write_durably(&target, b"original").expect("initial write");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).expect("readonly");
            write_durably(&target, b"original").expect("matching content must skip rewrite");
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("writable");
        }

        write_durably(&target, b"updated").expect("replace differing content");
        assert_eq!(fs::read(&target).expect("read updated"), b"updated");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_durably_failure_preserves_step_path_and_io_source() {
        let root = unique_temp_dir("failure");
        fs::create_dir_all(&root).expect("root");
        let file_as_dir = root.join("not-a-dir");
        fs::write(&file_as_dir, b"x").expect("file");
        let target = file_as_dir.join("child.bin");

        let err = write_durably(&target, b"data").expect_err("must fail");
        assert!(matches!(
            err.step,
            DurableStep::ReadExisting | DurableStep::CreateParent
        ));
        assert!(err
            .source()
            .and_then(|s| s.downcast_ref::<io::Error>())
            .is_some());
        let _ = fs::remove_dir_all(&root);
    }
}
