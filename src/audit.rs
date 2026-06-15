use std::collections::VecDeque;
use std::sync::Mutex;

use once_cell::sync::Lazy;
use serde::Serialize;

use crate::util::now_unix;

/// Maximum entries kept in the ring buffer. The oldest entry is evicted once
/// this limit is reached so memory usage stays constant under sustained admin
/// activity.
const MAX_ENTRIES: usize = 1000;

/// A single admin action recorded in the audit log.
#[derive(Clone, Serialize)]
pub struct AuditEntry {
    /// Unix timestamp (seconds) of when the action was recorded.
    pub timestamp_unix: i64,
    /// Source IP of the admin request (IPv4 or IPv6, brackets stripped).
    pub remote_ip: String,
    /// HTTP method: `"POST"` or `"DELETE"`.
    pub method: String,
    /// Admin API path (without the `/ddos-proxy` prefix), e.g. `"/admin/block"`.
    pub path: String,
    /// Human-readable summary of the action taken, e.g. `"blocked 1.2.3.4|example.com"`.
    pub detail: String,
    /// HTTP status code returned to the caller.
    pub status: u16,
}

static LOG: Lazy<Mutex<VecDeque<AuditEntry>>> =
    Lazy::new(|| Mutex::new(VecDeque::with_capacity(MAX_ENTRIES + 1)));

/// Record an admin write action. Thread-safe; called from the admin handler
/// after each state-changing operation.
///
/// Only write (POST / DELETE) actions are recorded; read-only GETs are skipped
/// so the log stays useful as a change trail, not a request log.
pub fn record(
    remote_ip: &str,
    method: &str,
    path: &str,
    status: u16,
    detail: impl Into<String>,
) {
    let entry = AuditEntry {
        timestamp_unix: now_unix(),
        remote_ip: remote_ip.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        detail: detail.into(),
        status,
    };
    let mut log = LOG.lock().unwrap();
    if log.len() == MAX_ENTRIES {
        log.pop_front();
    }
    log.push_back(entry);
}

/// Return the most recent `limit` entries, newest first, serialized to a JSON
/// array. Returns `"[]"` if the log is empty or serialization fails.
pub fn get_recent(limit: usize) -> String {
    let log = LOG.lock().unwrap();
    let entries: Vec<&AuditEntry> = log.iter().rev().take(limit).collect();
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string())
}

/// Return the current number of entries in the audit log.
pub fn entry_count() -> usize {
    LOG.lock().unwrap().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() {
        LOG.lock().unwrap().clear();
    }

    #[test]
    fn record_and_retrieve() {
        fresh();
        record("1.2.3.4", "POST", "/admin/block", 200, "blocked 1.2.3.4|example.com");
        assert_eq!(entry_count(), 1);
        let json = get_recent(10);
        assert!(json.contains("blocked 1.2.3.4|example.com"));
        assert!(json.contains("\"status\":200"));
    }

    #[test]
    fn newest_first_ordering() {
        fresh();
        record("1.1.1.1", "POST", "/admin/mitigation", 200, "mitigation on");
        record("2.2.2.2", "DELETE", "/admin/mitigation", 200, "mitigation off");
        let json = get_recent(10);
        // The second entry (mitigation off) should appear before the first.
        let off_pos = json.find("mitigation off").unwrap();
        let on_pos = json.find("mitigation on").unwrap();
        assert!(off_pos < on_pos, "newest entry should appear first");
    }

    #[test]
    fn limit_caps_result_count() {
        fresh();
        for i in 0..20u16 {
            record("1.2.3.4", "POST", "/admin/block", 200, format!("action {i}"));
        }
        let json = get_recent(5);
        // 5-entry limit → the JSON array should contain exactly 5 objects.
        let count = json.matches("\"status\"").count();
        assert_eq!(count, 5);
    }

    #[test]
    fn ring_buffer_evicts_oldest() {
        fresh();
        for i in 0..MAX_ENTRIES + 5 {
            record("1.2.3.4", "POST", "/admin/block", 200, format!("action {i}"));
        }
        assert_eq!(entry_count(), MAX_ENTRIES);
        // The oldest entries should have been evicted; the newest should be present.
        let json = get_recent(MAX_ENTRIES);
        assert!(json.contains(&format!("action {}", MAX_ENTRIES + 4)));
        // The very first entry should no longer be present.
        assert!(!json.contains("\"action 0\""));
    }

    #[test]
    fn empty_log_returns_empty_array() {
        fresh();
        assert_eq!(get_recent(10), "[]");
        assert_eq!(entry_count(), 0);
    }

    #[test]
    fn all_fields_serialized() {
        fresh();
        record("::1", "DELETE", "/admin/denylist", 400, "bad request");
        let json = get_recent(1);
        assert!(json.contains("\"remote_ip\":\"::1\""));
        assert!(json.contains("\"method\":\"DELETE\""));
        assert!(json.contains("\"path\":\"/admin/denylist\""));
        assert!(json.contains("\"detail\":\"bad request\""));
        assert!(json.contains("\"status\":400"));
        assert!(json.contains("\"timestamp_unix\""));
    }
}
