use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};

use crate::receive_policy::Policy;

#[derive(Serialize)]
struct Status {
    token: String,
    end_ms: Option<u64>,
    trusted: bool,
    prompted: bool,
    pid: u32,
}

/// A shell-owned receive session ends when the exact process handle becomes signalled.
pub(crate) struct Owner(HANDLE);
impl Owner {
    pub(crate) fn open(pid: u32) -> Result<Self> {
        Ok(Self(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid)? }))
    }

    pub(crate) fn running(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }
}
impl Drop for Owner {
    fn drop(&mut self) { let _ = unsafe { CloseHandle(self.0) }; }
}

pub(crate) struct StatusFile {
    path: PathBuf,
    stop: PathBuf,
}

impl StatusFile {
    pub(crate) fn publish(dir: &Path, policy: Policy, end: Option<Instant>) -> Result<Self> {
        let mut bytes = [0u8; 16];
        SystemRandom::new().fill(&mut bytes).map_err(|_| anyhow::anyhow!("Could not generate AirDrop session ID"))?;
        let token = format!("{:032x}", u128::from_ne_bytes(bytes));
        let end_ms = match end {
            Some(end) => Some((SystemTime::now().duration_since(UNIX_EPOCH)?
                + end.saturating_duration_since(Instant::now())).as_millis().try_into()?),
            None => None,
        };
        fs::create_dir_all(dir)?;
        let status = Self { path: dir.join("receive-state.json"), stop: dir.join(format!("stop-{token}")) };
        let entry = Status { token, end_ms, trusted: policy == Policy::Trusted,
            prompted: policy == Policy::Ask, pid: std::process::id() };
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&serde_json::to_vec(&entry)?)?;
        temp.persist(&status.path).context("Could not publish AirDrop receive status")?;
        Ok(status)
    }

    pub(crate) fn stop_requested(&self) -> bool {
        self.stop.is_file()
    }
}

impl Drop for StatusFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(&self.stop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn stop_request_only_targets_the_current_timed_session() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let state_path = temp.path().join("receive-state.json");
        let status = StatusFile::publish(temp.path(), Policy::Everyone, Some(Instant::now() + Duration::from_secs(5)))?;
        assert!(state_path.is_file());
        assert!(!status.stop_requested());
        fs::File::create(&status.stop)?;
        assert!(status.stop_requested());
        drop(status);
        assert!(!state_path.exists());
        assert_eq!(fs::read_dir(temp.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn untimed_sessions_publish_their_own_policy_and_can_be_stopped() -> Result<()> {
        for (policy, trusted, prompted) in [(Policy::Trusted, true, false), (Policy::Ask, false, true)] {
            let temp = tempfile::tempdir()?;
            let status = StatusFile::publish(temp.path(), policy, None)?;
            let published: serde_json::Value = serde_json::from_slice(&fs::read(&status.path)?)?;
            assert_eq!(published["trusted"], trusted);
            assert_eq!(published["prompted"], prompted);
            assert_eq!(published["end_ms"], serde_json::Value::Null);
            fs::File::create(&status.stop)?;
            assert!(status.stop_requested());
        }
        Ok(())
    }
}
