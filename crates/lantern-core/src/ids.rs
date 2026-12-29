

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn tick() -> u64 {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn format_id(prefix: &str, millis: u64, pid: u32, tick: u64) -> String {

    format!("{prefix}_{millis:016x}_{pid:08x}_{tick:016x}")
}

pub fn new(prefix: &str) -> String {
    format_id(prefix, millis(), std::process::id(), tick())
}

pub fn new_flow() -> String {
    new("flw")
}

pub fn new_task() -> String {
    new("tsk")
}

pub fn new_session() -> String {
    new("ses")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {

        #[test]
        fn id_encoding_is_injective(
            m1 in any::<u64>(), p1 in any::<u32>(), t1 in any::<u64>(),
            m2 in any::<u64>(), p2 in any::<u32>(), t2 in any::<u64>(),
        ) {
            prop_assume!((m1, p1, t1) != (m2, p2, t2));
            prop_assert_ne!(format_id("flw", m1, p1, t1), format_id("flw", m2, p2, t2));
        }

        #[test]
        fn id_order_matches_tuple_order(
            m1 in any::<u64>(), p1 in any::<u32>(), t1 in any::<u64>(),
            m2 in any::<u64>(), p2 in any::<u32>(), t2 in any::<u64>(),
        ) {
            prop_assert_eq!(
                format_id("flw", m1, p1, t1).cmp(&format_id("flw", m2, p2, t2)),
                (m1, p1, t1).cmp(&(m2, p2, t2))
            );
        }
    }

    #[test]
    fn unique_and_prefixed() {
        let a = new_flow();
        let b = new_flow();
        assert_ne!(a, b);
        assert!(a.starts_with("flw_"));
        assert!(new_task().starts_with("tsk_"));
    }

    #[test]
    fn different_processes_at_the_same_instant_cannot_collide() {

        let a = format_id("flw", 123_456_789, 1_111, 0);
        let b = format_id("flw", 123_456_789, 2_222, 0);
        assert_ne!(a, b, "two processes must never collide on their first id");
    }

    #[test]
    fn same_process_still_disambiguates_by_counter() {
        let a = format_id("flw", 123_456_789, 1_111, 0);
        let b = format_id("flw", 123_456_789, 1_111, 1);
        assert_ne!(a, b);
    }

    #[test]
    fn ids_sort_lexically_by_time_within_one_process() {

        let a = new_flow();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = new_flow();
        assert!(a < b, "{a} should sort before {b}");
    }
}
