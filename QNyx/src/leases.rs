use std::collections::HashMap;

pub struct LeaseStore {
    next: u8,
    mappings: HashMap<String, u8>,
}

impl LeaseStore {
    pub fn load(_path: &str) -> Self {
        LeaseStore {
            next: 1,
            mappings: HashMap::new(),
        }
    }

    pub fn get_or_assign(&mut self, ip: &str) -> Option<u8> {
        if let Some(&id) = self.mappings.get(ip) {
            return Some(id);
        }

        if self.mappings.len() >= 254 {
            self.mappings.retain(|path, _| std::path::Path::new(path).exists());
            if self.mappings.len() >= 254 {
                return None;
            }
        }

        let mut candidate = self.next;
        loop {
            if !self.mappings.values().any(|&v| v == candidate) {
                self.mappings.insert(ip.to_string(), candidate);
                
                self.next = if candidate >= 254 { 1 } else { candidate + 1 };
                return Some(candidate);
            }
            candidate = if candidate >= 254 { 1 } else { candidate + 1 };

            if candidate == self.next {
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoked_identities_release_their_lease_when_the_pool_is_full() {
        let dir = std::env::temp_dir().join(format!("qnyx-leases-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = LeaseStore::load("");
        let paths: Vec<String> = (0..254).map(|i| dir.join(format!("k{i}")).display().to_string()).collect();
        for p in &paths {
            std::fs::write(p, b"k").unwrap();
            assert!(s.get_or_assign(p).is_some());
        }
        let newcomer = dir.join("new").display().to_string();
        std::fs::write(&newcomer, b"k").unwrap();
        assert_eq!(s.get_or_assign(&newcomer), None, "pool is full while all keys are still approved");
        std::fs::remove_file(&paths[10]).unwrap();
        let id = s.get_or_assign(&newcomer).expect("lease of the revoked key is reclaimed");
        assert!((1..=254).contains(&id));
        assert_eq!(s.get_or_assign(&paths[11]), Some(12), "live leases are untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
