pub mod metrics;
pub mod parsers;
pub mod sarif;

pub use metrics::{
    analyze_records, diff_against_baseline, load_baseline_report, parse_baseline_report_json,
};
pub use parsers::{
    detect_trace_format, load_trace, load_trace_jsonl, load_trace_procmon, load_trace_strace,
    parse_jsonl_reader, parse_procmon_reader, parse_strace_reader, write_trace_jsonl,
};
pub use sarif::{normalize_sarif_uri, to_sarif};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ANALYSIS_SCHEMA_VERSION: &str = "1.0";
pub const ANALYSIS_TOOL_NAME: &str = "epem-analyze";

fn default_schema_version() -> String {
    ANALYSIS_SCHEMA_VERSION.to_string()
}

fn default_tool_name() -> String {
    ANALYSIS_TOOL_NAME.to_string()
}

fn default_tool_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceFormat {
    Auto,
    Epem,
    Strace,
    Procmon,
}

impl TraceFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "epem" | "jsonl" => Ok(Self::Epem),
            "strace" => Ok(Self::Strace),
            "procmon" | "csv" => Ok(Self::Procmon),
            other => Err(format!(
                "unknown trace format '{other}' (expected: auto, epem, strace, procmon)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Epem => "epem",
            Self::Strace => "strace",
            Self::Procmon => "procmon",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AnalyzeOptions {
    pub double_scan_window_ms: f64,
    pub include_system_paths: bool,
    pub top_n: usize,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            double_scan_window_ms: 500.0,
            include_system_paths: false,
            top_n: 8,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DoubleScanFinding {
    pub path: String,
    pub subsystem: String,
    pub tid: i32,
    pub first_t_ms: f64,
    pub second_t_ms: f64,
    pub gap_ms: f64,
    /// Recoverable cost of the redundant `stat` event (aligned with `deduplicated_recoverable_ms`).
    #[serde(default)]
    pub stat_ms: f64,
    /// Empirical or emulated cost of the redundant `stat` event (already includes `queue_wait_ms`
    /// per `Engine::schedule_on_queue` in `engine.rs:408`, so `queue_wait_ms` is not added again).
    pub emulated_injected_ms: f64,
    pub emulated_queue_wait_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DuplicateOpenFinding {
    pub path: String,
    pub subsystem: String,
    pub kind: String,
    pub open_count: usize,
    pub redundant_count: usize,
    pub emulated_wasted_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DuplicateSpawnFinding {
    pub executable: String,
    pub spawn_count: usize,
    pub redundant_count: usize,
    pub path_probe_retries: usize,
    pub emulated_wasted_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CounterfactualBucket {
    pub bucket: String,
    pub calls: usize,
    pub direct_injected_ms: f64,
    pub queue_wait_ms: f64,
    /// Cumulative thread-time upper bound across threads (not wall-clock time).
    /// Note: `direct_injected_ms` already includes `queue_wait_ms` (`engine.rs:408`).
    pub total_recoverable_ms: f64,
    pub share_of_injected_pct: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnalysisSummary {
    pub total_events: usize,
    pub double_scan_count: usize,
    pub duplicate_open_groups: usize,
    pub redundant_opens: usize,
    pub duplicate_spawn_groups: usize,
    pub redundant_spawns: usize,
    pub total_emulated_injected_ms: f64,
    pub total_emulated_queue_wait_ms: f64,
    pub deduplicated_recoverable_ms: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub baseline_double_scans: usize,
    pub current_double_scans: usize,
    pub double_scan_delta: i64,
    pub baseline_redundant_opens: usize,
    pub current_redundant_opens: usize,
    pub redundant_open_delta: i64,
    pub baseline_duplicate_spawns: usize,
    pub current_duplicate_spawns: usize,
    pub duplicate_spawn_delta: i64,
    pub newly_regressed_double_scan_paths: Vec<String>,
    pub newly_regressed_open_paths: Vec<String>,
    pub newly_regressed_executables: Vec<String>,
    pub has_regression: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnalysisReport {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default = "default_tool_name")]
    pub tool: String,
    #[serde(default = "default_tool_version")]
    pub version: String,
    pub summary: AnalysisSummary,
    pub top_double_scans: Vec<DoubleScanFinding>,
    pub top_duplicate_opens: Vec<DuplicateOpenFinding>,
    pub top_duplicate_spawns: Vec<DuplicateSpawnFinding>,
    pub counterfactual_subsystems: Vec<CounterfactualBucket>,
    /// Full untruncated per-path double-scan counts for exact baseline diffing beyond `top_n`.
    #[serde(default)]
    pub all_double_scan_counts: BTreeMap<String, usize>,
    /// Full untruncated per-path redundant open counts for exact baseline diffing beyond `top_n`.
    #[serde(default)]
    pub all_duplicate_open_counts: BTreeMap<String, usize>,
    /// Full untruncated per-executable redundant spawn counts for exact baseline diffing beyond `top_n`.
    #[serde(default)]
    pub all_duplicate_spawn_counts: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub baseline_diff: Option<BaselineDiff>,
}

pub fn format_human_summary(report: &AnalysisReport, wall_ms: Option<f64>) -> String {
    let s = &report.summary;
    let mut out = String::new();
    match wall_ms {
        Some(w) => out.push_str(&format!(
            "epem summary: wall={:.1}ms | emulated_injected={:.1}ms (queue_wait={:.1}ms) | events={}\n",
            w, s.total_emulated_injected_ms, s.total_emulated_queue_wait_ms, s.total_events
        )),
        None => out.push_str(&format!(
            "epem analyze: events={} | observed/emulated_ms={:.2}ms (queue_wait={:.2}ms)\n",
            s.total_events, s.total_emulated_injected_ms, s.total_emulated_queue_wait_ms
        )),
    }
    out.push_str(&format!(
        "  anomalies: {} double-scans | {} redundant opens ({} files) | {} redundant spawns ({} executables)\n",
        s.double_scan_count,
        s.redundant_opens,
        s.duplicate_open_groups,
        s.redundant_spawns,
        s.duplicate_spawn_groups
    ));
    out.push_str(&format!(
        "  deduplicated recoverable (thread-time upper bound): {:.2}ms\n",
        s.deduplicated_recoverable_ms
    ));
    if let Some(top_sub) = report.counterfactual_subsystems.first() {
        out.push_str(&format!(
            "  top subsystem (thread-time upper bound): {} ({:.2}ms, {:.1}% of total, {} calls)\n",
            top_sub.bucket,
            top_sub.direct_injected_ms,
            top_sub.share_of_injected_pct,
            top_sub.calls
        ));
    }
    if let Some(top_open) = report.top_duplicate_opens.first() {
        out.push_str(&format!(
            "  top duplicate open: {} ({}x {}, {:.2}ms wasted)\n",
            top_open.path, top_open.open_count, top_open.kind, top_open.emulated_wasted_ms
        ));
    }
    if let Some(top_spawn) = report.top_duplicate_spawns.first() {
        out.push_str(&format!(
            "  top duplicate spawn: {} ({}x spawns, {} PATH retries, {:.2}ms wasted)\n",
            top_spawn.executable,
            top_spawn.spawn_count,
            top_spawn.path_probe_retries,
            top_spawn.emulated_wasted_ms
        ));
    }
    if let Some(ref diff) = report.baseline_diff {
        let status = if diff.has_regression {
            "REGRESSION"
        } else {
            "PASS"
        };
        out.push_str(&format!(
            "  baseline diff [{}]: double_scans={:+} | redundant_opens={:+} | duplicate_spawns={:+}\n",
            status, diff.double_scan_delta, diff.redundant_open_delta, diff.duplicate_spawn_delta
        ));
        if !diff.newly_regressed_double_scan_paths.is_empty() {
            out.push_str(&format!(
                "  newly regressed double-scan paths: {}\n",
                diff.newly_regressed_double_scan_paths.join(", ")
            ));
        }
        if !diff.newly_regressed_open_paths.is_empty() {
            out.push_str(&format!(
                "  newly regressed open paths: {}\n",
                diff.newly_regressed_open_paths.join(", ")
            ));
        }
        if !diff.newly_regressed_executables.is_empty() {
            out.push_str(&format!(
                "  newly regressed executables: {}\n",
                diff.newly_regressed_executables.join(", ")
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::metrics::{norm_zero, round2};
    use super::*;
    use crate::trace::TraceRecord;
    use std::io::Cursor;
    use std::path::Path;

    fn mk_rec(
        t_ms: f64,
        tid: i32,
        event: &str,
        subsys: &str,
        path: &str,
        injected_ms: f64,
    ) -> TraceRecord {
        TraceRecord {
            t_ms,
            tid,
            process: "app".to_string(),
            event: event.to_string(),
            subsystem: subsys.to_string(),
            path: path.to_string(),
            cold: true,
            state: "normal".to_string(),
            cloud_state: None,
            injected_ms,
            queue_wait_ms: 0.0,
            injected_errno: None,
            matched_rules: vec![],
        }
    }

    fn mk_enoent_rec(
        t_ms: f64,
        tid: i32,
        event: &str,
        subsys: &str,
        path: &str,
        injected_ms: f64,
    ) -> TraceRecord {
        let mut r = mk_rec(t_ms, tid, event, subsys, path, injected_ms);
        r.injected_errno = Some(libc::ENOENT);
        r
    }

    #[test]
    fn detects_double_scans_duplicates_and_deduplicates_recovery() {
        let records = vec![
            mk_rec(
                1.0,
                10,
                "File.Stat",
                "config/toml-json",
                "/app/config.toml",
                2.0,
            ),
            mk_rec(
                2.0,
                10,
                "File.Open",
                "config/toml-json",
                "/app/config.toml",
                5.0,
            ),
            mk_rec(
                10.0,
                10,
                "File.Stat",
                "config/toml-json",
                "/app/config.toml",
                2.0,
            ),
            mk_rec(
                11.0,
                10,
                "File.Open",
                "config/toml-json",
                "/app/config.toml",
                4.0,
            ),
            mk_rec(
                12.0,
                10,
                "File.Open",
                "system/loader-libs",
                "/etc/ld.so.cache",
                0.5,
            ),
            mk_rec(
                13.0,
                10,
                "File.Open",
                "system/loader-libs",
                "/etc/ld.so.cache",
                0.5,
            ),
            mk_enoent_rec(
                20.0,
                20,
                "Process.Create",
                "os-info/path-probe",
                "/usr/local/bin/lsb_release",
                1.0,
            ),
            mk_enoent_rec(
                20.5,
                20,
                "Process.Create",
                "os-info/path-probe",
                "/usr/bin/lsb_release",
                1.0,
            ),
            mk_rec(
                21.0,
                20,
                "Process.Create",
                "os-info/path-probe",
                "/bin/lsb_release",
                1.0,
            ),
            mk_enoent_rec(
                30.0,
                21,
                "Process.Create",
                "os-info/path-probe",
                "/usr/local/bin/lsb_release",
                1.0,
            ),
            mk_rec(
                30.5,
                21,
                "Process.Create",
                "os-info/path-probe",
                "/usr/bin/lsb_release",
                1.0,
            ),
        ];

        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(report.schema_version, "1.0");
        assert_eq!(report.tool, "epem-analyze");
        assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(report.summary.double_scan_count, 2);
        assert_eq!(report.top_double_scans[0].stat_ms, 2.0);
        assert_eq!(report.top_double_scans[0].emulated_injected_ms, 2.0);
        assert_eq!(report.summary.duplicate_open_groups, 1);
        assert_eq!(report.summary.redundant_opens, 1);
        assert_eq!(report.summary.duplicate_spawn_groups, 1);
        assert_eq!(report.summary.redundant_spawns, 1);
        assert_eq!(report.top_duplicate_spawns[0].path_probe_retries, 3);
        assert!((report.summary.deduplicated_recoverable_ms - 10.0).abs() < 1e-6);
    }

    #[test]
    fn parses_strace_with_unfinished_resumed_and_execvp_path_walk_collapse() {
        let trace = r#"
9100  15:49:08.001000 stat("/app/config.toml", {st_mode=S_IFREG|0644, st_size=128, ...}) = 0 <0.000200>
9100  15:49:08.001500 openat(AT_FDCWD, "/app/config.toml", O_RDONLY|O_CLOEXEC) = 3 <0.000500>
9100  15:49:08.002000 newfstatat(AT_FDCWD, "/app/state.sqlite", <unfinished ...>
9101  15:49:08.002100 execve("/usr/local/bin/git", ["git", "status"], 0x7fff /* 10 vars */) = -1 ENOENT (No such file or directory) <0.000100>
9100  15:49:08.002200 <... newfstatat resumed>{st_mode=S_IFREG|0644}, 0) = 0 <0.000150>
9100  15:49:08.002500 open("/app/config.toml", O_RDONLY) = 4 <0.000400>
9101  15:49:08.002600 execve("/usr/bin/git", ["git", "status"], 0x7fff /* 10 vars */) = 0 <0.000800>
9102  15:49:08.010000 execve("/usr/local/bin/git", ["git", "rev-parse"], 0x7fff /* 10 vars */) = -1 ENOENT (No such file or directory) <0.000100>
9102  15:49:08.010200 execve("/usr/bin/git", ["git", "rev-parse"], 0x7fff /* 10 vars */) = 0 <0.000900>
9102  15:49:08.011000 futex(0x7bd71c5ffb70, FUTEX_WAIT_PRIVATE, 2, NULL) = 0 <0.050000>
9102  15:49:08.012000 statx(AT_FDCWD, "/app/state.sqlite", AT_STATX_SYNC_AS_STAT, STATX_ALL, {...}) = 0 <0.000100>
9102  15:49:08.012500 lstat("/app/.git", 0x7fff) = -1 ENOENT (No such file or directory) <0.000050>
"#;
        let records = parse_strace_reader(Cursor::new(trace)).expect("strace parse should succeed");
        assert_eq!(records.len(), 10);
        assert_eq!(records[2].injected_errno, Some(libc::ENOENT));
        assert_eq!(records[9].injected_errno, Some(libc::ENOENT));

        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(report.summary.double_scan_count, 1);
        assert_eq!(report.top_double_scans[0].path, "/app/config.toml");
        assert_eq!(report.summary.duplicate_open_groups, 1);
        assert_eq!(report.summary.redundant_opens, 1);
        assert_eq!(report.summary.duplicate_spawn_groups, 1);
        assert_eq!(report.summary.redundant_spawns, 1);
        assert_eq!(report.top_duplicate_spawns[0].executable, "git");
        assert_eq!(report.top_duplicate_spawns[0].spawn_count, 2);
        assert_eq!(report.top_duplicate_spawns[0].path_probe_retries, 2);
        assert!((report.top_duplicate_spawns[0].emulated_wasted_ms - 1.0).abs() < 1e-2);
    }

    #[test]
    fn parses_strace_bracket_pid_octal_hex_utf8_and_rejects_mismatched_resumed() {
        let trace = r#"
[pid  5512] 15:49:08.001000 stat("/app/caf\303\251.toml", {st_mode=S_IFREG|0644}) = 0 <0.000200>
[pid  5512] 15:49:08.001200 openat(AT_FDCWD, "/app/caf\xc3\xa9.toml", O_RDONLY) = 3 <0.000400>
[pid  5512] 15:49:08.002000 openat(AT_FDCWD, "/app/stale.toml", O_RDONLY <unfinished ...>
[pid  5512] 15:49:08.002500 <... stat resumed>{st_mode=S_IFREG}) = 0 <0.000100>
"#;
        let records = parse_strace_reader(Cursor::new(trace)).expect("parse strace");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].tid, 5512);
        assert_eq!(records[0].path, "/app/café.toml");
        assert_eq!(records[1].path, "/app/café.toml");
        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(report.summary.double_scan_count, 1);
    }

    #[test]
    fn parses_procmon_csv_with_multiline_quotes_and_same_parent_success_spawns() {
        let csv = concat!(
            "\u{feff}\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\",\"Duration\"\r\n",
            "\"3:49:07.1000000 PM\",\"app.exe\",\"4200\",\"QueryBasicInformationFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"CreationTime: 1/1/2026,\r\nAttributes: A\",\"0.0003000\"\r\n",
            "\"3:49:07.1010000 PM\",\"app.exe\",\"4200\",\"CreateFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"Desired Access: Generic Read, ShareMode: Read, Write\",\"0.0012000\"\r\n",
            "\"3:49:07.1020000 PM\",\"app.exe\",\"4200\",\"ReadFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"Offset: 0,\nLength: 512\",\"0.0001000\"\r\n",
            "\"3:49:07.1100000 PM\",\"app.exe\",\"4200\",\"CreateFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"Desired Access: Generic Read, Options: \"\"Sync\"\"\",\"0.0009000\"\r\n",
            "\"3:49:07.1200000 PM\",\"app.exe\",\"4200\",\"Process Create\",\"C:\\Program Files\\Git\\cmd\\git.exe\",\"SUCCESS\",\"PID: 4201, Command line: git status\",\"0.0050000\"\r\n",
            "\"3:49:07.1300000 PM\",\"app.exe\",\"4200\",\"Process Create\",\"C:\\Program Files\\Git\\cmd\\git.exe\",\"SUCCESS\",\"PID: 4206, Command line: git rev-parse\",\"0.0040000\"\r\n"
        );
        assert_eq!(
            detect_trace_format(Path::new("capture.csv"), csv.lines().next().unwrap()),
            TraceFormat::Procmon
        );
        let records =
            parse_procmon_reader(Cursor::new(csv)).expect("procmon CSV parse should succeed");
        assert_eq!(records.len(), 6);
        assert_eq!(records[0].event, "File.Stat");
        assert_eq!(records[1].event, "File.Open");
        assert_eq!(records[2].event, "File.Read");
        assert_eq!(records[4].event, "Process.Create");
        assert_eq!(records[5].event, "Process.Create");

        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(report.summary.double_scan_count, 1);
        assert_eq!(
            report.top_double_scans[0].path,
            "C:\\Users\\dev\\config.toml"
        );
        assert_eq!(report.summary.duplicate_open_groups, 1);
        assert_eq!(report.summary.redundant_opens, 1);
        assert_eq!(report.summary.duplicate_spawn_groups, 1);
        assert_eq!(report.summary.redundant_spawns, 1);
        assert_eq!(report.top_duplicate_spawns[0].executable, "git.exe");
        assert_eq!(report.top_duplicate_spawns[0].spawn_count, 2);
        assert_eq!(report.top_duplicate_spawns[0].path_probe_retries, 0);
        assert!((report.summary.deduplicated_recoverable_ms - 5.2).abs() < 1e-2);
    }

    #[test]
    fn non_utf8_bytes_never_crash_strace_or_procmon_parsers() {
        let mut raw_strace = Vec::new();
        raw_strace.extend_from_slice(b"100 15:49:08.001000 openat(AT_FDCWD, \"/tmp/bad_");
        raw_strace.extend_from_slice(&[0xff, 0xfe, 0x80]);
        raw_strace.extend_from_slice(b".toml\", O_RDONLY) = 3 <0.000100>\n");
        let s_recs = parse_strace_reader(Cursor::new(raw_strace)).expect("non-utf8 strace ok");
        assert_eq!(s_recs.len(), 1);
        assert!(s_recs[0].path.contains('\u{fffd}'));

        let mut raw_csv = Vec::new();
        raw_csv.extend_from_slice(
            b"\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\",\"Duration\"\r\n",
        );
        raw_csv
            .extend_from_slice(b"\"15:49:08.001\",\"app.exe\",\"10\",\"CreateFile\",\"C:\\tmp\\");
        raw_csv.extend_from_slice(&[0xff, 0xfe]);
        raw_csv.extend_from_slice(b".toml\",\"SUCCESS\",\"ok\",\"0.0002\"\r\n");
        let p_recs = parse_procmon_reader(Cursor::new(raw_csv)).expect("non-utf8 procmon ok");
        assert_eq!(p_recs.len(), 1);
        assert!(p_recs[0].path.contains('\u{fffd}'));
    }

    #[test]
    fn normalizes_negative_zero_everywhere() {
        assert!(!round2(-0.0).is_sign_negative());
        assert!(!round2(-0.0001).is_sign_negative());
        assert!(!norm_zero(-0.0).is_sign_negative());
    }

    #[test]
    fn emit_jsonl_normalizes_strace_round_trip() {
        let trace = r#"
9100  15:49:08.001000 stat("/app/config.toml", {st_mode=S_IFREG|0644}) = 0 <0.000250>
9100  15:49:08.001500 openat(AT_FDCWD, "/app/config.toml", O_RDONLY) = 3 <0.000500>
"#;
        let records = parse_strace_reader(Cursor::new(trace)).expect("parse strace");
        let tmp_path =
            std::env::temp_dir().join(format!("epem_emit_jsonl_test_{}.jsonl", std::process::id()));
        write_trace_jsonl(&tmp_path, &records).expect("write normalized jsonl");
        let (fmt, reloaded) = load_trace(&tmp_path, TraceFormat::Auto).expect("reload jsonl");
        let _ = std::fs::remove_file(&tmp_path);

        assert_eq!(fmt, TraceFormat::Epem);
        assert_eq!(reloaded.len(), records.len());
        assert_eq!(reloaded[0].event, "File.Stat");
        assert_eq!(reloaded[1].event, "File.Open");
        assert_eq!(reloaded[0].path, "/app/config.toml");
        assert!((reloaded[0].injected_ms - 0.25).abs() < 1e-6);
    }

    #[test]
    fn baseline_diff_detects_regressions_beyond_top_n_and_ignores_wall_clock_noise() {
        let mut base_recs = Vec::new();
        for i in 0..10 {
            let p = format!("/app/file_{i:02}.toml");
            base_recs.push(mk_rec(i as f64, 10, "File.Open", "config/files", &p, 1.0));
            base_recs.push(mk_rec(
                i as f64 + 0.1,
                10,
                "File.Open",
                "config/files",
                &p,
                1.0,
            ));
        }
        let baseline = analyze_records(
            &base_recs,
            &AnalyzeOptions {
                top_n: 8,
                ..Default::default()
            },
        );
        assert_eq!(baseline.top_duplicate_opens.len(), 8);
        assert_eq!(baseline.all_duplicate_open_counts.len(), 10);

        let noisy_recs: Vec<TraceRecord> = base_recs
            .iter()
            .map(|r| {
                let mut nr = r.clone();
                nr.injected_ms *= 10.0;
                nr
            })
            .collect();
        let noisy_cur = analyze_records(
            &noisy_recs,
            &AnalyzeOptions {
                top_n: 8,
                ..Default::default()
            },
        );
        let pass_diff = diff_against_baseline(&noisy_cur, &baseline);
        assert!(!pass_diff.has_regression);
        assert_eq!(pass_diff.redundant_open_delta, 0);

        let mut reg_recs = base_recs.clone();
        reg_recs.push(mk_rec(
            20.0,
            10,
            "File.Open",
            "config/files",
            "/app/tail_regression.toml",
            0.01,
        ));
        reg_recs.push(mk_rec(
            20.1,
            10,
            "File.Open",
            "config/files",
            "/app/tail_regression.toml",
            0.01,
        ));
        let reg_cur = analyze_records(
            &reg_recs,
            &AnalyzeOptions {
                top_n: 8,
                ..Default::default()
            },
        );
        assert!(
            !reg_cur
                .top_duplicate_opens
                .iter()
                .any(|d| d.path == "/app/tail_regression.toml")
        );
        let fail_diff = diff_against_baseline(&reg_cur, &baseline);
        assert!(fail_diff.has_regression);
        assert_eq!(fail_diff.redundant_open_delta, 1);
        assert_eq!(
            fail_diff.newly_regressed_open_paths,
            vec!["/app/tail_regression.toml"]
        );

        let wrapped_json = serde_json::json!({
            "profile": "observe",
            "wall_ms": 100.0,
            "diagnostics": baseline
        })
        .to_string();
        let loaded_base =
            parse_baseline_report_json(&wrapped_json).expect("embedded diagnostics parse");
        assert_eq!(loaded_base.all_duplicate_open_counts.len(), 10);
    }

    #[test]
    fn emits_valid_sarif_2_1_0_with_region_and_normalized_posix_uris() {
        assert_eq!(
            normalize_sarif_uri(r"C:\Users\dev\config.toml"),
            "Users/dev/config.toml"
        );
        assert_eq!(normalize_sarif_uri("/app/config.toml"), "app/config.toml");

        let base_recs = vec![
            mk_rec(
                1.0,
                10,
                "File.Stat",
                "config/files",
                r"C:\app\config.toml",
                1.0,
            ),
            mk_rec(
                2.0,
                10,
                "File.Open",
                "config/files",
                r"C:\app\config.toml",
                1.0,
            ),
        ];
        let baseline = analyze_records(&base_recs, &AnalyzeOptions::default());

        let cur_recs = vec![
            mk_rec(
                1.0,
                10,
                "File.Stat",
                "config/files",
                r"C:\app\config.toml",
                1.0,
            ),
            mk_rec(
                2.0,
                10,
                "File.Open",
                "config/files",
                r"C:\app\config.toml",
                1.0,
            ),
            mk_rec(
                3.0,
                10,
                "File.Open",
                "config/files",
                r"C:\app\config.toml",
                1.0,
            ),
            mk_rec(10.0, 20, "Process.Create", "vcs/git", "/usr/bin/git", 1.0),
            mk_rec(12.0, 21, "Process.Create", "vcs/git", "/usr/bin/git", 1.0),
        ];
        let mut current = analyze_records(&cur_recs, &AnalyzeOptions::default());
        current.baseline_diff = Some(diff_against_baseline(&current, &baseline));

        let sarif = to_sarif(&current, Some("/tmp/trace.jsonl"));
        assert_eq!(
            sarif["$schema"].as_str(),
            Some("https://json.schemastore.org/sarif-2.1.0.json")
        );
        assert_eq!(sarif["version"].as_str(), Some("2.1.0"));
        let runs = sarif["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0]["tool"]["driver"]["name"].as_str(), Some("epem"));
        assert_eq!(
            runs[0]["tool"]["driver"]["rules"]
                .as_array()
                .expect("rules array")
                .len(),
            4
        );

        let results = runs[0]["results"].as_array().expect("results array");
        let rule_ids: Vec<&str> = results
            .iter()
            .filter_map(|r| r["ruleId"].as_str())
            .collect();
        assert!(rule_ids.contains(&"EPEM001"));
        assert!(rule_ids.contains(&"EPEM002"));
        assert!(rule_ids.contains(&"EPEM003"));
        assert!(rule_ids.contains(&"EPEM004"));

        for r in results {
            assert!(r["message"]["text"].as_str().is_some());
            let phys = &r["locations"][0]["physicalLocation"];
            let uri = phys["artifactLocation"]["uri"]
                .as_str()
                .expect("uri string");
            assert!(!uri.starts_with('/'), "URI must be relative: {uri}");
            assert!(!uri.contains('\\'), "URI must use POSIX slashes: {uri}");
            assert!(!uri.contains(':'), "URI must strip drive letters: {uri}");
            assert_eq!(phys["region"]["startLine"].as_u64(), Some(1));
        }
    }

    #[test]
    fn parses_bom_prefixed_quoted_procmon_csv_timestamps() {
        let csv = concat!(
            "\u{feff}\"Time of Day\",\"Process Name\",\"PID\",\"Operation\",\"Path\",\"Result\",\"Detail\",\"Duration\"\r\n",
            "\"12:00:01.0000000 AM\",\"app.exe\",\"4200\",\"QueryBasicInformationFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"ok\",\"0.0002000\"\r\n",
            "\"12:00:02.0000000 AM\",\"app.exe\",\"4200\",\"CreateFile\",\"C:\\Users\\dev\\config.toml\",\"SUCCESS\",\"ok\",\"0.0005000\"\r\n"
        );
        let records =
            parse_procmon_reader(Cursor::new(csv)).expect("BOM-prefixed Procmon CSV should parse");
        assert_eq!(records.len(), 2);
        assert!((records[0].t_ms - 0.0).abs() < 1e-6);
        assert!(
            (records[1].t_ms - 1000.0).abs() < 1e-6,
            "expected ~1000.0ms separation, got {}",
            records[1].t_ms
        );
        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(
            report.summary.double_scan_count, 0,
            "1.0s separation exceeds 50ms double-scan window"
        );
    }
}
