

use crate::error::{CoreError, Result};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy)]
pub struct FsStat {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl FsStat {

    pub fn for_path(path: &Path) -> Result<Self> {
        let mut probe = Some(path);
        while let Some(p) = probe {
            match Self::statvfs(p) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    let is_missing = matches!(&e, CoreError::Io { source, .. }
                        if source.kind() == std::io::ErrorKind::NotFound);
                    if !is_missing {
                        return Err(e);
                    }
                    probe = p.parent();
                }
            }
        }
        Err(CoreError::Config(format!(
            "no existing ancestor for {}",
            path.display()
        )))
    }

    fn statvfs(path: &Path) -> Result<Self> {
        let c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|e| CoreError::Config(format!("bad path {path:?}: {e}")))?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut st) != 0 {
                return Err(CoreError::io(
                    path.display().to_string(),
                    std::io::Error::last_os_error(),
                ));
            }
            let frsize = if st.f_frsize != 0 {
                st.f_frsize
            } else {
                st.f_bsize
            } as u64;
            Ok(FsStat {
                total_bytes: st.f_blocks as u64 * frsize,
                free_bytes: st.f_bavail as u64 * frsize,
            })
        }
    }

    pub fn floor_bytes(&self, percent: u8) -> u64 {
        self.total_bytes * u64::from(percent) / 100
    }

    pub fn usable_bytes(&self, percent: u8) -> u64 {
        self.free_bytes.saturating_sub(self.floor_bytes(percent))
    }
}

pub fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    total
}

pub struct Budget {
    cap_bytes: u64,
    used_baseline: AtomicU64,
    reserved: AtomicU64,
}

impl Budget {
    
    pub fn new(cap_bytes: u64, existing_bytes: u64) -> Self {
        Self {
            cap_bytes,
            used_baseline: AtomicU64::new(existing_bytes),
            reserved: AtomicU64::new(0),
        }
    }

    pub fn cap_bytes(&self) -> u64 {
        self.cap_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_baseline.load(Ordering::Relaxed)
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.cap_bytes.saturating_sub(self.used_bytes())
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.reserved.load(Ordering::Relaxed)
    }

    pub fn can_write(&self, additional: u64) -> Result<()> {
        let committed = self.used_bytes();
        let held = self.reserved.load(Ordering::Relaxed);
        if committed + held + additional > self.cap_bytes {
            return Err(CoreError::BudgetExceeded(format!(
                "need {} B but only {} B of {} B data budget remains ({} B committed, {} B reserved)",
                additional,
                self.cap_bytes.saturating_sub(committed + held),
                self.cap_bytes,
                committed,
                held
            )));
        }
        Ok(())
    }

    pub fn reserve(&self, bytes: u64) -> Result<Reservation<'_>> {
        let mut held = self.reserved.load(Ordering::Relaxed);
        loop {
            let committed = self.used_bytes();
            if committed + held + bytes > self.cap_bytes {
                return Err(CoreError::BudgetExceeded(format!(
                    "need {} B but only {} B of {} B data budget remains ({} B committed, {} B reserved)",
                    bytes,
                    self.cap_bytes.saturating_sub(committed + held),
                    self.cap_bytes,
                    committed,
                    held
                )));
            }
            match self.reserved.compare_exchange(
                held,
                held + bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Reservation { budget: self, bytes }),
                Err(actual) => held = actual,
            }
        }
    }

    pub fn commit(&self, bytes: u64) {
        self.used_baseline.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn resync(&self, path: &Path) {
        self.used_baseline.store(dir_size(path), Ordering::Relaxed);
    }
}

pub struct Reservation<'a> {
    budget: &'a Budget,
    bytes: u64,
}

impl Reservation<'_> {
    
    pub fn commit(self, actual: u64) {
        let actual = actual.min(self.bytes);
        self.budget.commit(actual);
        self.budget
            .reserved
            .fetch_sub(self.bytes, Ordering::Relaxed);
        std::mem::forget(self);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.budget
            .reserved
            .fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn statvfs_reports_this_volume() {
        let st = FsStat::for_path(Path::new("/")).expect("statvfs /");
        assert!(st.total_bytes > 1_000_000_000, "29 GB volume expected");
        let floor = st.floor_bytes(20);
        assert!(floor > 0);

        assert_eq!(st.usable_bytes(20), st.free_bytes.saturating_sub(floor));
    }

    #[test]
    fn cap_refuses_over_budget_writes() {
        let b = Budget::new(1000, 900);
        assert!(b.can_write(50).is_ok());
        assert!(b.can_write(200).is_err());
        assert_eq!(b.remaining_bytes(), 100);
    }

    #[test]
    fn reservation_releases_on_drop() {
        let b = Budget::new(1000, 0);
        {
            let _r = b.reserve(400).unwrap();
            assert!(b.reserve(700).is_err());
        }
        assert!(b.reserve(700).is_ok());
    }

    #[test]
    fn concurrent_reserves_never_overshoot_the_cap() {
        use std::sync::Barrier;
        let b = Budget::new(10_000, 0);
        let barrier = std::sync::Arc::new(Barrier::new(8));
        std::thread::scope(|s| {
            for _ in 0..8 {
                let b = &b;
                let barrier = barrier.clone();
                s.spawn(move || {
                    let mut held = Vec::new();
                    for _ in 0..500 {
                        if let Ok(r) = b.reserve(100) {
                            held.push(r);
                        }
                    }
                    barrier.wait();
                    assert!(
                        b.reserved_bytes() <= 10_000,
                        "concurrently held reserves are {} B against a 10_000 B cap",
                        b.reserved_bytes()
                    );
                    held
                });
            }
        });
    }

    #[test]
    fn dir_size_walks_nested() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert!(dir_size(&dir) > 0);
        assert_eq!(dir_size(Path::new("/nonexistent/lantern")), 0);
    }
}
