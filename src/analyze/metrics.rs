use crate::analyze::{
    ANALYSIS_SCHEMA_VERSION, ANALYSIS_TOOL_NAME, AnalysisReport, AnalysisSummary, AnalyzeOptions,
    BaselineDiff, CounterfactualBucket, DoubleScanFinding, DuplicateOpenFinding,
    DuplicateSpawnFinding,
};
use crate::trace::TraceRecord;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

pub(crate) fn norm_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

pub(crate) fn round2(v: f64) -> f64 {
    norm_zero((v * 100.0).round() / 100.0)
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

/// Linear-time O(N) trace analyzer for epem JSONL, Linux strace, and Windows Procmon records.
///
/// Incorporates anti-false-positive and non-overlapping attribution rules:
/// - Tracks exact event indices so an event appearing in multiple anomaly
///   categories is never double-counted in `deduplicated_recoverable_ms`.
/// - Note on `queue_wait_ms` (`engine.rs:408`): `Engine::schedule_on_queue` returns
///   `(finish_at - now_ms, queue_wait)` where `finish_at - now_ms == queue_wait + service_ms`,
///   so `rec.injected_ms` ALREADY includes `rec.queue_wait_ms`. We therefore never add
///   `queue_wait_ms` on top of `injected_ms`.
/// - Collapses consecutive failed `ENOENT` `Process.Create` PATH-walk retries on the
///   same `tid` into 1 logical spawn attempt, while NEVER collapsing two distinct
///   `SUCCESS` (`injected_errno.is_none()`) spawns on the same parent `tid`.
/// - Filters OS loader/procfs noise from duplicate-open rankings unless
///   `include_system_paths` is enabled.
pub fn analyze_records(records: &[TraceRecord], opts: &AnalyzeOptions) -> AnalysisReport {
    let mut last_stat_by_tid_path: HashMap<(i32, String), (usize, &TraceRecord)> = HashMap::new();
    let mut opens_by_path: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut spawns_by_exe: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut by_subsys: BTreeMap<String, (usize, f64, f64)> = BTreeMap::new();

    let mut double_scans: Vec<DoubleScanFinding> = Vec::new();
    let mut all_double_scan_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut waste_event_indices: HashSet<usize> = HashSet::new();

    let mut total_injected_ms = 0.0_f64;
    let mut total_queue_ms = 0.0_f64;

    for (idx, rec) in records.iter().enumerate() {
        total_injected_ms += rec.injected_ms;
        total_queue_ms += rec.queue_wait_ms;

        let sub = by_subsys
            .entry(rec.subsystem.clone())
            .or_insert((0, 0.0, 0.0));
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
                        waste_event_indices.insert(stat_idx);
                        *all_double_scan_counts.entry(rec.path.clone()).or_insert(0) += 1;
                        let stat_cost = round2(stat_rec.injected_ms);
                        double_scans.push(DoubleScanFinding {
                            path: rec.path.clone(),
                            subsystem: rec.subsystem.clone(),
                            tid: rec.tid,
                            first_t_ms: round2(stat_rec.t_ms),
                            second_t_ms: round2(rec.t_ms),
                            gap_ms: round2(gap),
                            stat_ms: stat_cost,
                            emulated_injected_ms: stat_cost,
                            emulated_queue_wait_ms: round2(stat_rec.queue_wait_ms),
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

    let mut duplicate_opens: Vec<DuplicateOpenFinding> = Vec::new();
    let mut all_duplicate_open_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (path, evs) in opens_by_path {
        if evs.len() < 2 {
            continue;
        }
        let mut wasted_ms = 0.0_f64;
        for (ev_idx, ev) in evs.iter().skip(1) {
            waste_event_indices.insert(*ev_idx);
            wasted_ms += ev.injected_ms;
        }
        let redundant_count = evs.len() - 1;
        all_duplicate_open_counts.insert(path.clone(), redundant_count);
        let subsys = evs[0].1.subsystem.clone();
        duplicate_opens.push(DuplicateOpenFinding {
            kind: classify_open_kind(&path).to_string(),
            path,
            subsystem: subsys,
            open_count: evs.len(),
            redundant_count,
            emulated_wasted_ms: round2(wasted_ms),
        });
    }

    let mut duplicate_spawns: Vec<DuplicateSpawnFinding> = Vec::new();
    let mut all_duplicate_spawn_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (exe, evs) in spawns_by_exe {
        let mut logical_spawns: Vec<Vec<(usize, &TraceRecord)>> = Vec::new();
        let mut pending_enoent_by_tid: HashMap<i32, Vec<(usize, &TraceRecord)>> = HashMap::new();

        for (ev_idx, ev) in evs {
            if ev.injected_errno == Some(libc::ENOENT) {
                pending_enoent_by_tid
                    .entry(ev.tid)
                    .or_default()
                    .push((ev_idx, ev));
            } else {
                let mut grp = pending_enoent_by_tid.remove(&ev.tid).unwrap_or_default();
                grp.push((ev_idx, ev));
                logical_spawns.push(grp);
            }
        }
        let mut remaining: Vec<Vec<(usize, &TraceRecord)>> =
            pending_enoent_by_tid.into_values().collect();
        remaining.sort_by_key(|g| g.first().map(|(i, _)| *i).unwrap_or(usize::MAX));
        logical_spawns.extend(remaining);
        logical_spawns.sort_by_key(|g| g.first().map(|(i, _)| *i).unwrap_or(usize::MAX));

        let spawn_count = logical_spawns.len();
        if spawn_count < 2 {
            continue;
        }
        let path_probe_retries: usize = logical_spawns
            .iter()
            .map(|g| g.len().saturating_sub(1))
            .sum();
        let mut wasted_ms = 0.0_f64;
        for grp in logical_spawns.iter().skip(1) {
            for (ev_idx, ev) in grp {
                waste_event_indices.insert(*ev_idx);
                wasted_ms += ev.injected_ms;
            }
        }
        let redundant_count = spawn_count - 1;
        all_duplicate_spawn_counts.insert(exe.clone(), redundant_count);
        duplicate_spawns.push(DuplicateSpawnFinding {
            executable: exe,
            spawn_count,
            redundant_count,
            path_probe_retries,
            emulated_wasted_ms: round2(wasted_ms),
        });
    }

    let deduplicated_recoverable_ms: f64 = waste_event_indices
        .iter()
        .map(|&i| records[i].injected_ms)
        .sum();

    double_scans.sort_by(|a, b| {
        b.stat_ms
            .total_cmp(&a.stat_ms)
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
        schema_version: ANALYSIS_SCHEMA_VERSION.to_string(),
        tool: ANALYSIS_TOOL_NAME.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        summary,
        top_double_scans: double_scans,
        top_duplicate_opens: duplicate_opens,
        top_duplicate_spawns: duplicate_spawns,
        counterfactual_subsystems,
        all_double_scan_counts,
        all_duplicate_open_counts,
        all_duplicate_spawn_counts,
        baseline_diff: None,
    }
}

pub fn load_baseline_report(path: &Path) -> Result<AnalysisReport, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read baseline {}: {e}", path.display()))?;
    parse_baseline_report_json(&raw)
        .map_err(|e| format!("invalid baseline JSON in {}: {e}", path.display()))
}

pub fn parse_baseline_report_json(raw: &str) -> Result<AnalysisReport, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("JSON parse error: {e}"))?;
    if let Some(diag) = val.get("diagnostics") {
        if diag.is_object() {
            return serde_json::from_value::<AnalysisReport>(diag.clone())
                .map_err(|e| format!("failed to parse embedded 'diagnostics': {e}"));
        }
    }
    serde_json::from_value::<AnalysisReport>(val)
        .map_err(|e| format!("failed to parse AnalysisReport: {e}"))
}

fn effective_double_scan_counts(report: &AnalysisReport) -> BTreeMap<String, usize> {
    if !report.all_double_scan_counts.is_empty() {
        return report.all_double_scan_counts.clone();
    }
    let mut map = BTreeMap::new();
    for ds in &report.top_double_scans {
        *map.entry(ds.path.clone()).or_insert(0) += 1;
    }
    map
}

fn effective_duplicate_open_counts(report: &AnalysisReport) -> BTreeMap<String, usize> {
    if !report.all_duplicate_open_counts.is_empty() {
        return report.all_duplicate_open_counts.clone();
    }
    report
        .top_duplicate_opens
        .iter()
        .map(|d| (d.path.clone(), d.redundant_count))
        .collect()
}

fn effective_duplicate_spawn_counts(report: &AnalysisReport) -> BTreeMap<String, usize> {
    if !report.all_duplicate_spawn_counts.is_empty() {
        return report.all_duplicate_spawn_counts.clone();
    }
    report
        .top_duplicate_spawns
        .iter()
        .map(|s| (s.executable.clone(), s.redundant_count))
        .collect()
}

/// Computes deterministic net-new count regressions between `current` and `baseline`
/// using the full untruncated anomaly maps so regressions beyond `top_n` are never missed.
/// Never fails on noisy wall-clock milliseconds.
pub fn diff_against_baseline(current: &AnalysisReport, baseline: &AnalysisReport) -> BaselineDiff {
    let double_scan_delta =
        current.summary.double_scan_count as i64 - baseline.summary.double_scan_count as i64;
    let redundant_open_delta =
        current.summary.redundant_opens as i64 - baseline.summary.redundant_opens as i64;
    let duplicate_spawn_delta =
        current.summary.redundant_spawns as i64 - baseline.summary.redundant_spawns as i64;

    let base_ds = effective_double_scan_counts(baseline);
    let cur_ds = effective_double_scan_counts(current);
    let newly_regressed_double_scan_paths: Vec<String> = cur_ds
        .into_iter()
        .filter(|(p, cur_c)| *cur_c > *base_ds.get(p).unwrap_or(&0))
        .map(|(p, _)| p)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let base_opens = effective_duplicate_open_counts(baseline);
    let cur_opens = effective_duplicate_open_counts(current);
    let newly_regressed_open_paths: Vec<String> = cur_opens
        .into_iter()
        .filter(|(p, cur_c)| *cur_c > *base_opens.get(p).unwrap_or(&0))
        .map(|(p, _)| p)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let base_spawns = effective_duplicate_spawn_counts(baseline);
    let cur_spawns = effective_duplicate_spawn_counts(current);
    let newly_regressed_executables: Vec<String> = cur_spawns
        .into_iter()
        .filter(|(exe, cur_c)| *cur_c > *base_spawns.get(exe).unwrap_or(&0))
        .map(|(exe, _)| exe)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let has_regression =
        double_scan_delta > 0 || redundant_open_delta > 0 || duplicate_spawn_delta > 0;

    BaselineDiff {
        baseline_double_scans: baseline.summary.double_scan_count,
        current_double_scans: current.summary.double_scan_count,
        double_scan_delta,
        baseline_redundant_opens: baseline.summary.redundant_opens,
        current_redundant_opens: current.summary.redundant_opens,
        redundant_open_delta,
        baseline_duplicate_spawns: baseline.summary.redundant_spawns,
        current_duplicate_spawns: current.summary.redundant_spawns,
        duplicate_spawn_delta,
        newly_regressed_double_scan_paths,
        newly_regressed_open_paths,
        newly_regressed_executables,
        has_regression,
    }
}
