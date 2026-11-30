use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const KEY_MAX_AGE: Duration = Duration::from_secs(450);
pub const REKEY_AT_AGE: Duration = Duration::from_secs(300);
pub const PREV_KEY_GRACE: Duration = Duration::from_secs(60);

pub const REKEY_RETRY_DELAY: Duration = Duration::from_secs(1);

const TX_SWITCH_FALLBACK: Duration = Duration::from_secs(5);

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAge {
    Fresh,
    RekeyDue,
    Expired,
}

pub struct KeyState {
    inner: RwLock<Inner>,
    epoch_mirror: AtomicU64,
    tx_epoch: AtomicU64,
    rekey_wanted: AtomicBool,
    kex_in_flight: AtomicBool,
    kex_retry_at: Mutex<Option<Instant>>,
    rx_count: AtomicU64,
}

struct Inner {
    key: Key,
    epoch: u64,
    installed: Instant,
    prev: Option<(Key, Instant)>,
    tx_switch_at: Instant,
}

impl Inner {
    fn expires(&self) -> Instant {
        self.installed + KEY_MAX_AGE
    }
}

impl KeyState {
    pub fn new(initial_key: [u8; 32]) -> Self {
        Self::new_at(initial_key, Instant::now())
    }

    pub fn new_at(mut initial_key: [u8; 32], now: Instant) -> Self {
        let state = Self {
            inner: RwLock::new(Inner {
                key: Zeroizing::new(initial_key),
                epoch: 0,
                installed: now,
                prev: None,
                tx_switch_at: now,
            }),
            epoch_mirror: AtomicU64::new(0),
            tx_epoch: AtomicU64::new(0),
            rekey_wanted: AtomicBool::new(false),
            kex_in_flight: AtomicBool::new(false),
            kex_retry_at: Mutex::new(None),
            rx_count: AtomicU64::new(0),
        };
        initial_key.zeroize();
        state
    }

    pub fn epoch(&self) -> u64 {
        self.epoch_mirror.load(Ordering::Acquire)
    }

    pub fn current(&self) -> Key {
        self.inner.read().unwrap().key.clone()
    }

    pub fn usable_keys(&self) -> (Option<(Key, Instant)>, Option<(Key, Instant)>) {
        self.usable_keys_at(Instant::now())
    }

    pub fn usable_keys_at(&self, now: Instant) -> (Option<(Key, Instant)>, Option<(Key, Instant)>) {
        let g = self.inner.read().unwrap();
        let cur = (now < g.expires()).then(|| (g.key.clone(), g.expires()));
        let prev = g.prev.as_ref().filter(|(_, until)| now < *until).map(|(k, t)| (k.clone(), *t));
        (cur, prev)
    }

    pub fn age_status(&self) -> KeyAge {
        self.age_status_at(Instant::now())
    }

    pub fn age_status_at(&self, now: Instant) -> KeyAge {
        let g = self.inner.read().unwrap();
        let age = now.saturating_duration_since(g.installed);
        if age >= KEY_MAX_AGE {
            KeyAge::Expired
        } else if age >= REKEY_AT_AGE {
            KeyAge::RekeyDue
        } else {
            KeyAge::Fresh
        }
    }

    pub fn tx_epoch(&self) -> u64 {
        let e = self.epoch_mirror.load(Ordering::Acquire);
        if self.tx_epoch.load(Ordering::Acquire) >= e {
            return e;
        }
        let guard = self.inner.read().unwrap();
        let e = guard.epoch;
        if self.tx_epoch.load(Ordering::Acquire) >= e {
            return e;
        }
        if guard.prev.is_some() && Instant::now() < guard.tx_switch_at {
            e - 1
        } else {
            e
        }
    }

    pub fn key_for_epoch_at(&self, epoch: u64, now: Instant) -> Option<(Key, Instant)> {
        let guard = self.inner.read().unwrap();
        if epoch == guard.epoch {
            (now < guard.expires()).then(|| (guard.key.clone(), guard.expires()))
        } else if epoch.wrapping_add(1) == guard.epoch {
            guard.prev.as_ref().filter(|(_, until)| now < *until).map(|(k, t)| (k.clone(), *t))
        } else {
            None
        }
    }

    pub fn confirm_tx(&self, epoch: u64) {
        self.tx_epoch.fetch_max(epoch, Ordering::AcqRel);
    }

    pub fn rotate(&self, new_key: [u8; 32], immediate_tx: bool) {
        self.rotate_at(new_key, immediate_tx, Instant::now())
    }

    pub fn rotate_at(&self, mut new_key: [u8; 32], immediate_tx: bool, now: Instant) {
        let mut guard = self.inner.write().unwrap();
        let old_expires = guard.expires();
        let old = std::mem::replace(&mut guard.key, Zeroizing::new(new_key));
        new_key.zeroize();
        let until = (now + PREV_KEY_GRACE).min(old_expires);
        guard.prev = (now < until).then_some((old, until));
        guard.installed = now;
        guard.epoch = guard.epoch.wrapping_add(1);
        self.epoch_mirror.store(guard.epoch, Ordering::Release);
        self.rx_count.store(0, Ordering::Release);
        self.rekey_wanted.store(false, Ordering::Release);
        guard.tx_switch_at = now + TX_SWITCH_FALLBACK;
        if immediate_tx {
            self.tx_epoch.store(guard.epoch, Ordering::Release);
        }
    }

    pub fn expire_prev(&self) {
        let mut guard = self.inner.write().unwrap();
        if matches!(guard.prev, Some((_, until)) if Instant::now() >= until) {
            guard.prev = None;
        }
    }

    pub fn note_rx_current(&self) -> u64 {
        self.rx_count.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn request_rekey(&self) {
        self.rekey_wanted.store(true, Ordering::Release);
    }

    pub fn take_rekey_request(&self) -> bool {
        self.rekey_wanted.swap(false, Ordering::AcqRel)
    }

    pub fn try_begin_rekey(&self) -> bool {
        self.try_begin_rekey_at(Instant::now())
    }

    pub fn try_begin_rekey_at(&self, now: Instant) -> bool {
        if !self.rekey_wanted.load(Ordering::Acquire) {
            return false;
        }
        if matches!(*self.kex_retry_at.lock().unwrap(), Some(t) if now < t) {
            return false;
        }
        if self.kex_in_flight.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        self.rekey_wanted.store(false, Ordering::Release);
        true
    }

    pub fn end_rekey(&self, ok: bool) {
        self.end_rekey_at(ok, Instant::now())
    }

    pub fn end_rekey_at(&self, ok: bool, now: Instant) {
        *self.kex_retry_at.lock().unwrap() = if ok { None } else { Some(now + REKEY_RETRY_DELAY) };
        if !ok {
            self.rekey_wanted.store(true, Ordering::Release);
        }
        self.kex_in_flight.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn key_expires_at_exactly_450_seconds() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        assert!(k.key_for_epoch_at(0, t0 + S(450) - Duration::from_millis(1), ).is_some());
        assert!(k.key_for_epoch_at(0, t0 + S(450)).is_none(), "no use at or after 450 s");
        let (cur, prev) = k.usable_keys_at(t0 + S(450));
        assert!(cur.is_none() && prev.is_none(), "nothing usable for opening after expiry");
        assert_eq!(k.age_status_at(t0 + S(449)), KeyAge::RekeyDue);
        assert_eq!(k.age_status_at(t0 + S(450)), KeyAge::Expired);
    }

    #[test]
    fn rekey_is_requested_well_before_expiry() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        assert_eq!(k.age_status_at(t0 + S(299)), KeyAge::Fresh);
        assert_eq!(k.age_status_at(t0 + S(300)), KeyAge::RekeyDue);
    }

    #[test]
    fn failed_rekey_leads_to_expiry_not_indefinite_use() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        assert_eq!(k.age_status_at(t0 + S(3600)), KeyAge::Expired);
        assert!(k.key_for_epoch_at(0, t0 + S(3600)).is_none());
    }

    #[test]
    fn previous_key_grace_is_sixty_seconds_when_the_old_key_is_young() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.rotate_at([2; 32], true, t0 + S(100));
        assert!(k.key_for_epoch_at(0, t0 + S(159)).is_some());
        assert!(k.key_for_epoch_at(0, t0 + S(160)).is_none());
        let (_, until) = k.key_for_epoch_at(1, t0 + S(100)).unwrap();
        assert_eq!(until, t0 + S(100) + S(450), "new key gets a full lifetime from its installation");
    }

    #[test]
    fn previous_key_grace_cannot_override_expiration() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.rotate_at([2; 32], true, t0 + S(420));
        assert!(k.key_for_epoch_at(0, t0 + S(449)).is_some());
        assert!(k.key_for_epoch_at(0, t0 + S(450)).is_none());
        let (_, prev) = k.usable_keys_at(t0 + S(450));
        assert!(prev.is_none());
        let k = KeyState::new_at([1; 32], t0);
        k.rotate_at([2; 32], true, t0 + S(500));
        assert!(k.key_for_epoch_at(0, t0 + S(500)).is_none());
    }

    #[test]
    fn retired_epochs_are_rejected() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.rotate_at([2; 32], true, t0 + S(10));
        k.rotate_at([3; 32], true, t0 + S(20));
        assert!(k.key_for_epoch_at(0, t0 + S(21)).is_none(), "epoch 0 is two rotations old");
        assert!(k.key_for_epoch_at(1, t0 + S(21)).is_some());
        assert!(k.key_for_epoch_at(2, t0 + S(21)).is_some());
        assert!(k.key_for_epoch_at(3, t0 + S(21)).is_none(), "future epochs do not exist");
    }

    #[test]
    fn a_request_during_a_handshake_is_kept_not_dropped() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        assert!(!k.try_begin_rekey_at(t0), "no request, no handshake");
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0));
        k.request_rekey();
        assert!(!k.try_begin_rekey_at(t0), "only one handshake in flight");
        k.end_rekey_at(true, t0 + S(2));
        assert!(k.try_begin_rekey_at(t0 + S(2)), "the request raised during the handshake starts as soon as it ends");
    }

    #[test]
    fn rekey_can_start_seconds_after_the_previous_one() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0));
        k.rotate_at([2; 32], true, t0 + Duration::from_millis(50));
        k.end_rekey_at(true, t0 + Duration::from_millis(50));
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0 + S(18)));
        k.rotate_at([3; 32], true, t0 + S(18));
        k.end_rekey_at(true, t0 + S(18));
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0 + S(18) + Duration::from_millis(1)), "no fixed squelch between handshakes");
    }

    #[test]
    fn a_failed_rekey_is_retried_after_the_retry_delay() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0));
        k.end_rekey_at(false, t0 + S(1));
        assert!(!k.try_begin_rekey_at(t0 + S(1) + REKEY_RETRY_DELAY - Duration::from_millis(1)));
        assert!(k.try_begin_rekey_at(t0 + S(1) + REKEY_RETRY_DELAY), "the failed request was re-armed");
        k.rotate_at([2; 32], true, t0 + S(3));
        k.end_rekey_at(true, t0 + S(3));
        assert!(!k.try_begin_rekey_at(t0 + S(3)), "success leaves nothing pending");
    }

    #[test]
    fn rotation_satisfies_requests_raised_before_it() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        k.request_rekey();
        assert!(k.try_begin_rekey_at(t0));
        k.request_rekey();
        k.rotate_at([2; 32], true, t0 + S(1));
        k.end_rekey_at(true, t0 + S(1));
        assert!(!k.try_begin_rekey_at(t0 + S(1)), "a duplicate trigger for the old key does not cause a second rekey");
    }

    #[test]
    fn receive_counter_resets_only_on_rotation() {
        let t0 = Instant::now();
        let k = KeyState::new_at([1; 32], t0);
        assert_eq!(k.note_rx_current(), 1);
        assert_eq!(k.note_rx_current(), 2);
        k.rotate_at([2; 32], true, t0 + S(1));
        assert_eq!(k.note_rx_current(), 1);
    }
}
