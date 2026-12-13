use serde::{Deserialize, Serialize};

/// Canonical normalized OS syscall / endpoint event record shared between
/// live `ptrace` tracing (`engine`) and offline multi-format analysis (`analyze`).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TraceRecord {
    pub t_ms: f64,
    pub tid: i32,
    pub process: String,
    pub event: String,
    pub subsystem: String,
    pub path: String,
    pub cold: bool,
    pub state: String,
    pub cloud_state: Option<String>,
    pub injected_ms: f64,
    /// Real wall-clock syscall duration in microseconds (measured entry-to-exit in
    /// `linux_trace` or derived from `strace`/Procmon durations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_us: Option<f64>,
    pub queue_wait_ms: f64,
    pub injected_errno: Option<i32>,
    pub matched_rules: Vec<String>,
}

impl TraceRecord {
    /// Returns `injected_ms` when positive (emulated delay or strace/Procmon duration),
    /// falling back to real wall-clock `duration_us / 1000.0` (e.g., `epem --profile observe`).
    pub fn effective_ms(&self) -> f64 {
        if self.injected_ms > 0.0 {
            self.injected_ms
        } else if let Some(us) = self.duration_us {
            if us.is_finite() && us > 0.0 {
                us / 1000.0
            } else {
                0.0
            }
        } else {
            0.0
        }
    }
}

/// Default path-based subsystem classifier shared by both live tracing and offline parsers.
pub fn classify_subsystem(event: &str, path: &str) -> String {
    if event == "Network.Connect" {
        return "network/connect".to_string();
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".db")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
    {
        return "db/sqlite".to_string();
    }
    if lower.ends_with(".pem")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.contains("ca-certificates")
        || lower.contains("ca-bundle")
    {
        return "tls/certs".to_string();
    }
    if path.contains("/.git") || path.ends_with("/git") || lower.ends_with(".gitconfig") {
        return "vcs/git".to_string();
    }
    if lower.ends_with(".toml")
        || lower.ends_with(".json")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".ini")
    {
        return "config/files".to_string();
    }
    if path.contains("lsb_release") || path.contains("getconf") || path.contains("/os-release") {
        return "os-info/path-probe".to_string();
    }
    if path.starts_with("/usr/lib") || path.starts_with("/etc/ld.so") || path.starts_with("/lib") {
        return "system/loader-libs".to_string();
    }
    if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
        return "system/proc-dev".to_string();
    }
    if path.starts_with("/etc") || path.starts_with("/usr/share") {
        return "system/etc-locale".to_string();
    }
    "other/workspace".to_string()
}
