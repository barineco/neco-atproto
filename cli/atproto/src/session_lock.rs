// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::oauth::{
    slot::RefreshLockGuard,
    store::{OAuthStoreFailure, OAuthStoreOperation},
};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(feature = "session-barrier")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(30);
pub const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

const REFRESH_LOCK_NAME: &str = ".refresh.lock";
const SLOT_LOCK_NAME: &str = ".slot.lock";

#[derive(Debug)]
pub struct SlotLockGuard {
    file: File,
}

impl Drop for SlotLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub fn acquire_slot_lock(
    directory: &Path,
    wait: Duration,
) -> Result<SlotLockGuard, OAuthStoreFailure> {
    let path = directory.join(SLOT_LOCK_NAME);
    let file = acquire_file_lock(&path, OAuthStoreOperation::LockSlot, wait)?;
    Ok(SlotLockGuard { file })
}

pub fn acquire_refresh_lock(
    directory: &Path,
    wait: Duration,
) -> Result<RefreshLockGuard, OAuthStoreFailure> {
    let path = directory.join(REFRESH_LOCK_NAME);
    let file = acquire_file_lock(&path, OAuthStoreOperation::LockRefresh, wait)?;
    Ok(RefreshLockGuard::new(move || {
        let _ = file.unlock();
        drop(file);
    }))
}

#[cfg(feature = "session-barrier")]
pub fn acquire_refresh_lock_tracked(
    directory: &Path,
    wait: Duration,
    held: Arc<AtomicBool>,
) -> Result<RefreshLockGuard, OAuthStoreFailure> {
    let path = directory.join(REFRESH_LOCK_NAME);
    let file = acquire_file_lock(&path, OAuthStoreOperation::LockRefresh, wait)?;
    held.store(true, Ordering::SeqCst);
    Ok(RefreshLockGuard::new(move || {
        held.store(false, Ordering::SeqCst);
        let _ = file.unlock();
        drop(file);
    }))
}

fn acquire_file_lock(
    path: &Path,
    operation: OAuthStoreOperation,
    wait: Duration,
) -> Result<File, OAuthStoreFailure> {
    let fail = |error: io::Error| OAuthStoreFailure::io(operation, error);
    let parent = path.parent().ok_or_else(OAuthStoreFailure::invalid_bytes)?;
    fs::create_dir_all(parent).map_err(fail)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path).map_err(fail)?;
    #[cfg(unix)]
    {
        let mode = file.metadata().map_err(fail)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(fail)?;
        }
    }
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) => {
                let now = Instant::now();
                let Some(remaining) = deadline.checked_duration_since(now) else {
                    return Err(OAuthStoreFailure::lock_timed_out(path.to_path_buf(), wait));
                };
                if remaining.is_zero() {
                    return Err(OAuthStoreFailure::lock_timed_out(path.to_path_buf(), wait));
                }
                thread::sleep(LOCK_POLL_INTERVAL.min(remaining));
            }
            Err(fs::TryLockError::Error(error)) => return Err(fail(error)),
        }
    }
}

pub fn lock_path(directory: &Path, refresh: bool) -> PathBuf {
    directory.join(if refresh {
        REFRESH_LOCK_NAME
    } else {
        SLOT_LOCK_NAME
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_wait_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let limit = Duration::from_millis(60);

        let refresh_guard = acquire_refresh_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
        let err = acquire_refresh_lock(dir.path(), limit).unwrap_err();
        match err {
            OAuthStoreFailure::LockTimedOut {
                path,
                limit: observed,
            } => {
                assert_eq!(path, dir.path().join(REFRESH_LOCK_NAME));
                assert_eq!(observed, limit);
            }
            other => panic!("expected LockTimedOut, got {other:?}"),
        }
        drop(refresh_guard);
        assert!(acquire_refresh_lock(dir.path(), limit).is_ok());

        let slot_guard = acquire_slot_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
        let err = acquire_slot_lock(dir.path(), limit).unwrap_err();
        match err {
            OAuthStoreFailure::LockTimedOut {
                path,
                limit: observed,
            } => {
                assert_eq!(path, dir.path().join(SLOT_LOCK_NAME));
                assert_eq!(observed, limit);
            }
            other => panic!("expected LockTimedOut, got {other:?}"),
        }
        drop(slot_guard);
        assert!(acquire_slot_lock(dir.path(), limit).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn sidecar_locks_have_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let refresh_path = dir.path().join(REFRESH_LOCK_NAME);
        let slot_path = dir.path().join(SLOT_LOCK_NAME);

        {
            let _r = acquire_refresh_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
            let _s = acquire_slot_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
            assert_eq!(
                fs::metadata(&refresh_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&slot_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        fs::set_permissions(&refresh_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&slot_path, fs::Permissions::from_mode(0o644)).unwrap();
        let _r = acquire_refresh_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
        let _s = acquire_slot_lock(dir.path(), DEFAULT_LOCK_WAIT).unwrap();
        assert_eq!(
            fs::metadata(&refresh_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&slot_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
