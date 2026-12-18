// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::{
    env, fs,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

const ENV_BARRIER_DIR: &str = "NECO_ATPROTO_BARRIER_DIR";
const ENV_BARRIER_POINT: &str = "NECO_ATPROTO_BARRIER_POINT";
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const WAIT_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarrierPoint {
    SessionConsumeBeforeSend,
    SessionResultBeforeWrite,
    LoginBeforeWrite,
    GoalSiteAfterResponse,
    NonceBeforeWrite,
}

impl BarrierPoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionConsumeBeforeSend => "session.consume.before-send",
            Self::SessionResultBeforeWrite => "session.result.before-write",
            Self::LoginBeforeWrite => "login.before-write",
            Self::GoalSiteAfterResponse => "goal.site.after-response",
            Self::NonceBeforeWrite => "nonce.before-write",
        }
    }
}

pub fn hit(point: BarrierPoint) {
    let Some(dir_os) = env::var_os(ENV_BARRIER_DIR) else {
        return;
    };
    if dir_os.is_empty() {
        return;
    }
    let Ok(configured_point) = env::var(ENV_BARRIER_POINT) else {
        return;
    };
    if configured_point != point.as_str() {
        return;
    }

    let dir = PathBuf::from(dir_os);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }
    let name = point.as_str();
    let reached = dir.join(format!("{name}.reached"));
    let release = dir.join(format!("{name}.release"));
    let _ = fs::write(&reached, b"reached\n");

    let deadline = Instant::now() + WAIT_LIMIT;
    while !release.exists() {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        thread::sleep(POLL_INTERVAL.min(remaining));
    }
}
