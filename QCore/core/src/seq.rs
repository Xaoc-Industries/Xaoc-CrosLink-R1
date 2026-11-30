use serde_json::Value;


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinReport {
    pub pinned: bool,
    
    pub fingerprint: Option<String>,
    
    pub next_seq: u64,
}

impl PinReport {
    
    pub fn from_daemon(daemon: &Value) -> Option<PinReport> {
        let c = daemon.get("controller")?;
        let pinned = c.get("pinned")?.as_bool()?;
        let fingerprint = c["pubkey_sha256"].as_str().map(str::to_owned);
        let next_seq = if !pinned {
            0
        } else {
            daemon["next_seq"]
                .as_u64()
                .or_else(|| c["next_seq"].as_u64())
                .or_else(|| c["last_seq"].as_u64().map(|l| l.saturating_add(1)))?
        };
        Some(PinReport { pinned, fingerprint, next_seq })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    
    Unknown,
    
    Unpinned,
    
    Mine,
    
    Foreign,
}

impl Pin {
    pub fn classify(r: &PinReport, my_fingerprint: &str) -> Pin {
        match (r.pinned, r.fingerprint.as_deref()) {
            (false, _) => Pin::Unpinned,
            (true, Some(f)) if f.eq_ignore_ascii_case(my_fingerprint) => Pin::Mine,
            (true, _) => Pin::Foreign,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Pin::Unknown => "unknown",
            Pin::Unpinned => "unpinned",
            Pin::Mine => "mine",
            Pin::Foreign => "foreign",
        }
    }
}

#[derive(Debug, Default)]
pub struct SeqTracker {
    next: Option<u64>,
    inflight: u32,
}

impl SeqTracker {
    pub fn new() -> Self {
        Self::default()
    }

    
    pub fn next(&self) -> Option<u64> {
        self.next
    }

    pub fn inflight(&self) -> u32 {
        self.inflight
    }

    
    
    pub fn observe_status(&mut self, r: &PinReport) {
        if self.inflight == 0 {
            self.next = Some(r.next_seq);
        }
    }

    
    pub fn observe_ack(&mut self, next_seq: Option<u64>) {
        self.inflight = self.inflight.saturating_sub(1);
        if let Some(n) = next_seq {
            self.next = Some(n);
        }
    }

    
    pub fn reserve(&mut self) -> Option<u64> {
        let n = self.next?;
        self.next = Some(n.saturating_add(1));
        self.inflight += 1;
        Some(n)
    }

    
    
    pub fn abandon(&mut self) {
        self.inflight = self.inflight.saturating_sub(1);
    }

    
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rep(pinned: bool, next: u64) -> PinReport {
        PinReport { pinned, fingerprint: pinned.then(|| "aa".into()), next_seq: next }
    }

    #[test]
    fn parses_modern_and_legacy_daemon_reports() {
        let modern = json!({ "next_seq": 5, "controller": { "pinned": true, "pubkey_sha256": "AB", "last_seq": 4, "next_seq": 5 } });
        assert_eq!(PinReport::from_daemon(&modern), Some(PinReport { pinned: true, fingerprint: Some("AB".into()), next_seq: 5 }));
        let legacy = json!({ "controller": { "pinned": true, "pubkey_sha256": "ab", "last_seq": 9 } });
        assert_eq!(PinReport::from_daemon(&legacy).unwrap().next_seq, 10);
        let unpinned_legacy = json!({ "controller": { "pinned": false, "pubkey_sha256": null, "last_seq": null } });
        let r = PinReport::from_daemon(&unpinned_legacy).unwrap();
        assert!(!r.pinned && r.next_seq == 0);
        assert!(PinReport::from_daemon(&json!({})).is_none());
        
        assert!(PinReport::from_daemon(&json!({ "controller": { "pinned": true } })).is_none());
    }

    #[test]
    fn classifies_pin_ownership() {
        assert_eq!(Pin::classify(&rep(false, 0), "aa"), Pin::Unpinned);
        assert_eq!(Pin::classify(&rep(true, 3), "AA"), Pin::Mine);
        assert_eq!(Pin::classify(&rep(true, 3), "bb"), Pin::Foreign);
        let no_fp = PinReport { pinned: true, fingerprint: None, next_seq: 3 };
        assert_eq!(Pin::classify(&no_fp, "aa"), Pin::Foreign);
    }

    #[test]
    fn nothing_is_sent_until_the_daemon_has_reported() {
        let mut t = SeqTracker::new();
        assert_eq!(t.reserve(), None);
        t.observe_status(&rep(false, 0));
        assert_eq!(t.reserve(), Some(0));
    }

    #[test]
    fn sequence_runs_ahead_only_while_in_flight() {
        let mut t = SeqTracker::new();
        t.observe_status(&rep(true, 7));
        assert_eq!(t.reserve(), Some(7));
        assert_eq!(t.next(), Some(8));
        
        t.observe_status(&rep(true, 7));
        assert_eq!(t.next(), Some(8));
        t.observe_ack(Some(8));
        assert_eq!((t.next(), t.inflight()), (Some(8), 0));
        
        t.observe_status(&rep(true, 12));
        assert_eq!(t.reserve(), Some(12));
    }

    #[test]
    fn stale_seq_is_repaired_by_the_ack() {
        let mut t = SeqTracker::new();
        t.observe_status(&rep(true, 3));
        assert_eq!(t.reserve(), Some(3));
        
        t.observe_ack(Some(10));
        assert_eq!(t.reserve(), Some(10));
    }

    #[test]
    fn unpinned_daemon_resets_to_zero_and_lost_acks_heal() {
        let mut t = SeqTracker::new();
        t.observe_status(&rep(true, 5));
        assert_eq!(t.reserve(), Some(5));
        t.abandon(); 
        assert_eq!(t.next(), Some(6));
        
        t.observe_status(&rep(false, 0));
        assert_eq!(t.reserve(), Some(0));
        t.reset();
        assert_eq!(t.next(), None);
    }

    #[test]
    fn saturates_instead_of_wrapping() {
        let mut t = SeqTracker::new();
        t.observe_status(&rep(true, u64::MAX));
        assert_eq!(t.reserve(), Some(u64::MAX));
        assert_eq!(t.next(), Some(u64::MAX));
    }
}
