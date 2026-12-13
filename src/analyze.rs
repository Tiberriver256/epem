use crate::engine::TraceRecord;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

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

#[derive(Clone, Debug, Serialize)]
pub struct DoubleScanFinding {
    pub path: String,
    pub subsystem: String,
    pub tid: i32,
    pub first_t_ms: f64,
    pub second_t_ms: f64,
    pub gap_ms: f64,
    pub emulated_injected_ms: f64,
    pub emulated_queue_wait_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DuplicateOpenFinding {
    pub path: String,
    pub subsystem: String,
    pub kind: String,
    pub open_count: usize,
    pub redundant_count: usize,
    pub emulated_wasted_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DuplicateSpawnFinding {
    pub executable: String,
    pub spawn_count: usize,
    pub redundant_count: usize,
    pub path_probe_retries: usize,
    pub emulated_wasted_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CounterfactualBucket {
    pub bucket: String,
    pub calls: usize,
    pub direct_injected_ms: f64,
    pub queue_wait_ms: f64,
    pub total_recoverable_ms: f64,
    pub share_of_injected_pct: f64,
}

#[derive(Clone, Debug, Serialize)]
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

#[derive(Clone, Debug, Serialize)]
pub struct AnalysisReport {
    pub summary: AnalysisSummary,
    pub top_double_scans: Vec<DoubleScanFinding>,
    pub top_duplicate_opens: Vec<DuplicateOpenFinding>,
    pub top_duplicate_spawns: Vec<DuplicateSpawnFinding>,
    pub counterfactual_subsystems: Vec<CounterfactualBucket>,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn is_system_noise_path(path: &str) -> bool {
    path.is_empty()
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
        || path.starts_with("/dev/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
        || path.starts_with("/usr/lib/")
        || path.starts_with("/usr/share/locale")
        || path == "/etc/ld.so.cache"
        || path == "/etc/ld.so.preload"
}

fn classify_open_kind(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".sqlite")
        || lower.ends_with(".sqlite3")
        || lower.ends_with(".db")
        || lower.ends_with("-wal")
        || lower.ends_with("-shm")
    {
        "sqlite_open"
    } else if lower.ends_with(".pem")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.contains("ca-certificates")
        || lower.contains("ca-bundle")
    {
        "tls_cert_reload"
    } else if lower.ends_with(".toml")
        || lower.ends_with(".json")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".ini")
        || lower.ends_with(".gitconfig")
    {
        "config_reload"
    } else {
        "duplicate_file_open"
    }
}

fn extract_basename(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    normalized
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

pub fn load_trace_jsonl(path: &Path) -> Result<Vec<TraceRecord>, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open trace {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (line_no, line_res) in reader.lines().enumerate() {
        let line = line_res
            .map_err(|e| format!("failed reading line {} of {}: {e}", line_no + 1, path.display()))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: TraceRecord = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "invalid JSONL on line {} of {}: {e}",
                line_no + 1,
                path.display()
            )
        })?;
        records.push(rec);
    }
    Ok(records)
}

/// Linear-time O(N) trace analyzer for epem JSONL records.
///
/// Incorporates anti-false-positive and non-overlapping attribution rules:
/// - Tracks exact event indices so an event appearing in multiple anomaly
///   categories is never double-counted in `deduplicated_recoverable_ms`.
/// - Collapses consecutive `Process.Create` PATH-walk retries from the same
///   `tid` + executable basename into 1 logical spawn attempt.
/// - Filters OS loader/procfs noise from duplicate-open rankings unless
///   `include_system_paths` is enabled.
pub fn analyze_records(records: &[TraceRecord], opts: &AnalyzeOptions) -> AnalysisReport {
    let mut last_stat_by_tid_path: HashMap<(i32, String), (usize, &TraceRecord)> = HashMap::new();
    let mut opens_by_path: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut spawns_by_exe: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut by_subsys: BTreeMap<String, (usize, f64, f64)> = BTreeMap::new();

    let mut double_scans: Vec<DoubleScanFinding> = Vec::new();
    // Deduplicated set of trace event indices that represent recoverable waste.
    let mut waste_event_indices: HashSet<usize> = HashSet::new();

    let mut total_injected_ms = 0.0_f64;
    let mut total_queue_ms = 0.0_f64;

    for (idx, rec) in records.iter().enumerate() {
        total_injected_ms += rec.injected_ms;
        total_queue_ms += rec.queue_wait_ms;

        let sub = by_subsys.entry(rec.subsystem.clone()).or_insert((0, 0.0, 0.0));
        sub.0 += 1;
        sub.1 += rec.injected_ms;
        sub.2 += rec.queue_wait_ms;

        match rec.event.as_str() {
            "File.Stat" if !rec.path.is_empty() => {
                last_stat_by_tid_path.insert((rec.tid, rec.path.clone()), (idx, rec));
            }
            "File.Open" if !rec.path.is_empty() => {
                if let Some((stat_idx, stat_rec)) =
                    last_stat_by_tid_path.remove(&(rec.tid, rec.path.clone()))
                {
                    let gap = rec.t_ms - stat_rec.t_ms;
                    if gap >= 0.0 && gap <= opts.double_scan_window_ms {
                        // Attribute only the redundant stat event's emulated cost here
                        // (the open itself stays attributed once if it is also redundant).
                        waste_event_indices.insert(stat_idx);
                        double_scans.push(DoubleScanFinding {
                            path: rec.path.clone(),
                            subsystem: rec.subsystem.clone(),
                            tid: rec.tid,
                            first_t_ms: round2(stat_rec.t_ms),
                            second_t_ms: round2(rec.t_ms),
                            gap_ms: round2(gap),
                            emulated_injected_ms: round2(stat_rec.injected_ms + rec.injected_ms),
                            emulated_queue_wait_ms: round2(
                                stat_rec.queue_wait_ms + rec.queue_wait_ms,
                            ),
                        });
                    }
                }
                if opts.include_system_paths || !is_system_noise_path(&rec.path) {
                    opens_by_path
                        .entry(rec.path.clone())
                        .or_default()
                        .push((idx, rec));
                }
            }
            "Process.Create" if !rec.path.is_empty() => {
                let exe = extract_basename(&rec.path);
                if !exe.is_empty() {
                    spawns_by_exe.entry(exe).or_default().push((idx, rec));
                }
            }
            _ => {}
        }
    }

    // Duplicate opens (keeping first open as necessary, subsequent opens as redundant)
    let mut duplicate_opens: Vec<DuplicateOpenFinding> = Vec::new();
    for (path, evs) in opens_by_path {
        if evs.len() < 2 {
            continue;
        }
        let mut wasted_ms = 0.0_f64;
        for (ev_idx, ev) in evs.iter().skip(1) {
            waste_event_indices.insert(*ev_idx);
            wasted_ms += ev.injected_ms;
        }
        let subsys = evs[0].1.subsystem.clone();
        duplicate_opens.push(DuplicateOpenFinding {
            kind: classify_open_kind(&path).to_string(),
            path,
            subsystem: subsys,
            open_count: evs.len(),
            redundant_count: evs.len() - 1,
            emulated_wasted_ms: round2(wasted_ms),
        });
    }

    // Duplicate spawns: collapse same-tid execvp PATH-walk retries into 1 logical spawn.
    let mut duplicate_spawns: Vec<DuplicateSpawnFinding> = Vec::new();
    for (exe, evs) in spawns_by_exe {
        let mut groups_by_tid: Vec<(i32, Vec<(usize, &TraceRecord)>)> = Vec::new();
        let mut tid_pos: HashMap<i32, usize> = HashMap::new();
        for (ev_idx, ev) in evs {
            if let Some(&pos) = tid_pos.get(&ev.tid) {
                groups_by_tid[pos].1.push((ev_idx, ev));
            } else {
                tid_pos.insert(ev.tid, groups_by_tid.len());
                groups_by_tid.push((ev.tid, vec![(ev_idx, ev)]));
            }
        }
        let spawn_count = groups_by_tid.len();
        if spawn_count < 2 {
            continue;
        }
        let path_probe_retries: usize = groups_by_tid
            .iter()
            .map(|(_, g)| g.len().saturating_sub(1))
            .sum();
        let mut wasted_ms = 0.0_f64;
        for (_, grp) in groups_by_tid.iter().skip(1) {
            for (ev_idx, ev) in grp {
                waste_event_indices.insert(*ev_idx);
                wasted_ms += ev.injected_ms;
            }
        }
        duplicate_spawns.push(DuplicateSpawnFinding {
            executable: exe,
            spawn_count,
            redundant_count: spawn_count - 1,
            path_probe_retries,
            emulated_wasted_ms: round2(wasted_ms),
        });
    }

    // Non-overlapping deduplicated recoverable ms across all flagged trace indices
    let deduplicated_recoverable_ms: f64 = waste_event_indices
        .iter()
        .map(|&i| records[i].injected_ms)
        .sum();

    // Sort top tables deterministically by emulated impact then count
    double_scans.sort_by(|a, b| {
        b.emulated_injected_ms
            .total_cmp(&a.emulated_injected_ms)
            .then_with(|| a.path.cmp(&b.path))
    });
    duplicate_opens.sort_by(|a, b| {
        b.emulated_wasted_ms
            .total_cmp(&a.emulated_wasted_ms)
            .then_with(|| b.redundant_count.cmp(&a.redundant_count))
            .then_with(|| a.path.cmp(&b.path))
    });
    duplicate_spawns.sort_by(|a, b| {
        b.emulated_wasted_ms
            .total_cmp(&a.emulated_wasted_ms)
            .then_with(|| b.redundant_count.cmp(&a.redundant_count))
            .then_with(|| a.executable.cmp(&b.executable))
    });

    // Counterfactual subsystem attribution (what-if marginal speedup per subsystem)
    let mut counterfactual_subsystems: Vec<CounterfactualBucket> = by_subsys
        .into_iter()
        .map(|(bucket, (calls, direct_ms, queue_ms))| {
            let share = if total_injected_ms > 0.0 {
                (direct_ms / total_injected_ms) * 100.0
            } else {
                0.0
            };
            CounterfactualBucket {
                bucket,
                calls,
                direct_injected_ms: round2(direct_ms),
                queue_wait_ms: round2(queue_ms),
                total_recoverable_ms: round2(direct_ms),
                share_of_injected_pct: round2(share),
            }
        })
        .collect();
    counterfactual_subsystems.sort_by(|a, b| {
        b.direct_injected_ms
            .total_cmp(&a.direct_injected_ms)
            .then_with(|| b.calls.cmp(&a.calls))
    });

    let summary = AnalysisSummary {
        total_events: records.len(),
        double_scan_count: double_scans.len(),
        duplicate_open_groups: duplicate_opens.len(),
        redundant_opens: duplicate_opens.iter().map(|d| d.redundant_count).sum(),
        duplicate_spawn_groups: duplicate_spawns.len(),
        redundant_spawns: duplicate_spawns.iter().map(|s| s.redundant_count).sum(),
        total_emulated_injected_ms: round2(total_injected_ms),
        total_emulated_queue_wait_ms: round2(total_queue_ms),
        deduplicated_recoverable_ms: round2(deduplicated_recoverable_ms),
    };

    double_scans.truncate(opts.top_n);
    duplicate_opens.truncate(opts.top_n);
    duplicate_spawns.truncate(opts.top_n);
    counterfactual_subsystems.truncate(opts.top_n);

    AnalysisReport {
        summary,
        top_double_scans: double_scans,
        top_duplicate_opens: duplicate_opens,
        top_duplicate_spawns: duplicate_spawns,
        counterfactual_subsystems,
    }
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
            "epem analyze: events={} | emulated_injected={:.1}ms (queue_wait={:.1}ms)\n",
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
        "  deduplicated recoverable (emulated): {:.1}ms\n",
        s.deduplicated_recoverable_ms
    ));
    if let Some(top_sub) = report.counterfactual_subsystems.first() {
        out.push_str(&format!(
            "  top subsystem: {} ({:.1}ms, {:.1}% of injected, {} calls)\n",
            top_sub.bucket,
            top_sub.direct_injected_ms,
            top_sub.share_of_injected_pct,
            top_sub.calls
        ));
    }
    if let Some(top_open) = report.top_duplicate_opens.first() {
        out.push_str(&format!(
            "  top duplicate open: {} ({}x {}, {:.1}ms wasted)\n",
            top_open.path, top_open.open_count, top_open.kind, top_open.emulated_wasted_ms
        ));
    }
    if let Some(top_spawn) = report.top_duplicate_spawns.first() {
        out.push_str(&format!(
            "  top duplicate spawn: {} ({}x spawns, {} PATH retries, {:.1}ms wasted)\n",
            top_spawn.executable,
            top_spawn.spawn_count,
            top_spawn.path_probe_retries,
            top_spawn.emulated_wasted_ms
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rec(t_ms: f64, tid: i32, event: &str, subsys: &str, path: &str, injected_ms: f64) -> TraceRecord {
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

    #[test]
    fn detects_double_scans_duplicates_and_deduplicates_recovery() {
        let records = vec![
            // Double-scan on config.toml (stat 2ms + open 5ms)
            mk_rec(1.0, 10, "File.Stat", "config/toml-json", "/app/config.toml", 2.0),
            mk_rec(2.0, 10, "File.Open", "config/toml-json", "/app/config.toml", 5.0),
            // Second stat+open on config.toml (stat 2ms + redundant open 4ms)
            mk_rec(10.0, 10, "File.Stat", "config/toml-json", "/app/config.toml", 2.0),
            mk_rec(11.0, 10, "File.Open", "config/toml-json", "/app/config.toml", 4.0),
            // System loader noise (filtered out by default)
            mk_rec(12.0, 10, "File.Open", "system/loader-libs", "/etc/ld.so.cache", 0.5),
            mk_rec(13.0, 10, "File.Open", "system/loader-libs", "/etc/ld.so.cache", 0.5),
            // PATH-walk retries on tid 20 (3 probes = 1 logical spawn) + tid 21 (2 probes = 1 logical spawn)
            mk_rec(20.0, 20, "Process.Create", "os-info/path-probe", "/usr/local/bin/lsb_release", 1.0),
            mk_rec(20.5, 20, "Process.Create", "os-info/path-probe", "/usr/bin/lsb_release", 1.0),
            mk_rec(21.0, 20, "Process.Create", "os-info/path-probe", "/bin/lsb_release", 1.0),
            mk_rec(30.0, 21, "Process.Create", "os-info/path-probe", "/usr/local/bin/lsb_release", 1.0),
            mk_rec(30.5, 21, "Process.Create", "os-info/path-probe", "/usr/bin/lsb_release", 1.0),
        ];

        let report = analyze_records(&records, &AnalyzeOptions::default());
        assert_eq!(report.summary.double_scan_count, 2);
        assert_eq!(report.summary.duplicate_open_groups, 1);
        assert_eq!(report.summary.redundant_opens, 1);
        assert_eq!(report.summary.duplicate_spawn_groups, 1);
        assert_eq!(report.summary.redundant_spawns, 1);
        assert_eq!(report.top_duplicate_spawns[0].path_probe_retries, 3);
        // Deduplicated waste: stat#1 (2.0) + stat#2 (2.0) + redundant open#2 (4.0) + tid21 probes (2.0) = 10.0ms
        assert!((report.summary.deduplicated_recoverable_ms - 10.0).abs() < 1e-6);
    }
}
