use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(crate) const EVERYONE_WINDOW: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Policy {
    Ask,
    Trusted,
    Everyone,
}

impl Policy {
    pub(crate) fn window(self, now: Instant) -> Window {
        match self {
            Self::Everyone => Window::new(now, EVERYONE_WINDOW),
            Self::Ask | Self::Trusted => Window::until_stopped(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Window {
    end: Option<Instant>,
    stopped: AtomicBool,
}

impl Window {
    pub(crate) fn new(start: Instant, duration: Duration) -> Self {
        Self { end: Some(start + duration), stopped: AtomicBool::new(false) }
    }

    pub(crate) fn until_stopped() -> Self {
        Self { end: None, stopped: AtomicBool::new(false) }
    }

    pub(crate) fn end(&self) -> Option<Instant> { self.end }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    pub(crate) fn stopped(&self) -> bool { self.stopped.load(Ordering::Acquire) }

    pub(crate) fn active(&self, now: Instant, unlocked: bool) -> bool {
        if !unlocked || self.end.is_some_and(|end| now >= end) { self.stop(); }
        !self.stopped()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Decision { Accept, Ask, Deny }

pub(crate) fn decide(policy: Policy, open: bool, verified_trusted: bool) -> Decision {
    match (policy, open, verified_trusted) {
        (_, false, _) => Decision::Deny,
        (Policy::Everyone, true, _) | (Policy::Trusted, true, true) => Decision::Accept,
        _ => Decision::Ask,
    }
}

pub(crate) fn windows_unlocked() -> bool {
    use windows::Win32::System::RemoteDesktop::{WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW, WTSSessionInfoEx, WTSActive, WTSQuerySessionInformationW};
    use windows::core::PWSTR;

    let mut buf = PWSTR::null();
    let mut bytes = 0;
    unsafe {
        if WTSQuerySessionInformationW(None, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buf, &mut bytes).is_err() || buf.is_null() {
            return false;
        }
        let result = if bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let data = &*buf.0.cast::<WTSINFOEXW>();
            // Windows 11 uses 1 for an unlocked session.
            data.Level == 1 && data.Data.WTSInfoExLevel1.SessionState == WTSActive
                && data.Data.WTSInfoExLevel1.SessionFlags == 1
        } else {
            false
        };
        WTSFreeMemory(buf.0.cast());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_expires_at_a_fixed_deadline() {
        let start = Instant::now();
        let timer = Policy::Everyone.window(start);
        let end = timer.end().unwrap();
        assert_eq!(decide(Policy::Everyone, timer.active(end - Duration::from_millis(1), true), false), Decision::Accept);
        assert_eq!(decide(Policy::Everyone, timer.active(end, true), false), Decision::Deny);
    }

    #[test]
    fn untimed_window_keeps_running_after_the_everyone_deadline_until_lock_or_stop() {
        let now = Instant::now();
        let later = now + EVERYONE_WINDOW + Duration::from_secs(1);
        for policy in [Policy::Ask, Policy::Trusted] {
            let timer = policy.window(now);
            assert_eq!(timer.end(), None);
            assert!(timer.active(later, true));
            assert!(!timer.active(later, false));
            assert!(!timer.active(later, true));
        }
        let timer = Window::until_stopped();
        timer.stop();
        assert!(!timer.active(later, true));
    }

    #[test]
    fn lock_or_explicit_stop_cannot_reopen_an_existing_window() {
        let start = Instant::now();
        let timer = Window::new(start, EVERYONE_WINDOW);
        assert!(!timer.active(start, false));
        assert!(!timer.active(start, true));
        let timer = Window::new(start, EVERYONE_WINDOW);
        timer.stop();
        assert!(!timer.active(start, true));
    }

    #[test]
    fn trusted_mode_prompts_without_a_verified_current_identity() {
        assert_eq!(decide(Policy::Trusted, true, false), Decision::Ask);
        assert_eq!(decide(Policy::Trusted, true, true), Decision::Accept);
        assert_eq!(decide(Policy::Ask, true, true), Decision::Ask);
        assert_eq!(decide(Policy::Trusted, false, true), Decision::Deny);
    }
}
