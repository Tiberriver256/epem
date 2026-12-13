use crate::analyze::{
    ANALYSIS_SCHEMA_VERSION, ANALYSIS_TOOL_NAME, AnalysisReport, AnalysisSummary, AnalyzeOptions,
    AncestorWalkOvershootFinding, BaselineDiff, CounterfactualBucket, DoubleScanFinding,
    DuplicateOpenFinding, DuplicateSpawnFinding, LockSyncPathStats, LockSyncSummary,
    ReadlinkStormSummary, RepeatedStatFinding, StatAmplifierSummary, WatchStormSummary,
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

fn watch_root_prefix(path: &str) -> String {
    let trimmed = path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return path.to_string();
    }
    match Path::new(trimmed).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_string_lossy().into_owned(),
        _ => trimmed.to_string(),
    }
}

fn normalize_stat_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn split_parent_and_marker(norm_path: &str) -> Option<(String, String)> {
    let slash = norm_path.rfind('/')?;
    let marker = &norm_path[slash + 1..];
    if marker.is_empty() {
        return None;
    }
    let parent = if slash == 0 {
        "/".to_string()
    } else {
        norm_path[..slash].to_string()
    };
    Some((parent, marker.to_string()))
}

fn is_strict_ancestor(shallow: &str, deep: &str) -> bool {
    if shallow == deep || shallow.len() >= deep.len() {
        return false;
    }
    if shallow == "/" {
        return deep.starts_with('/') && deep.len() > 1;
    }
    deep.starts_with(shallow) && deep.as_bytes().get(shallow.len()) == Some(&b'/')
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
/// - Tracks `EPEM005` (`File.Readlink`), `EPEM006` (`Watch.Add`), and `EPEM007`
///   (`File.Lock` / `File.Sync`) strictly separately from `EPEM001`–`EPEM004`.
pub fn analyze_records(records: &[TraceRecord], opts: &AnalyzeOptions) -> AnalysisReport {
    let mut last_stat_by_tid_path: HashMap<(i32, String), (usize, &TraceRecord)> = HashMap::new();
    let mut opens_by_path: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut spawns_by_exe: HashMap<String, Vec<(usize, &TraceRecord)>> = HashMap::new();
    let mut by_subsys: BTreeMap<String, (usize, f64, f64)> = BTreeMap::new();

    // EPEM005: readlink / canonicalization storm tracking
    let mut readlink_total_calls = 0usize;
    let mut readlink_einval_count = 0usize;
    let mut readlink_observed_ms = 0.0_f64;
    let mut readlink_counts_by_path: HashMap<String, usize> = HashMap::new();

    // EPEM006: inotify_add_watch storm tracking
    let mut watch_total = 0usize;
    let mut watch_unique_dirs: HashSet<String> = HashSet::new();
    let mut watch_observed_ms = 0.0_f64;
    let mut watch_roots: HashMap<String, usize> = HashMap::new();

    // EPEM007: FD->path lock & fsync attribution
    let mut lock_sync_total_locks = 0usize;
    let mut lock_sync_total_contended = 0usize;
    let mut lock_sync_total_syncs = 0usize;
    let mut lock_sync_observed_ms = 0.0_f64;
    // path -> (lock_ops, contended_retries, sync_ops, observed_ms)
    let mut lock_sync_by_path: HashMap<String, (usize, usize, usize, f64)> = HashMap::new();

    // EPEM008: repeated-path re-stats & ancestor-walk overshoot tracking
    // norm_path -> Vec<event_idx>
    let mut stats_by_path: HashMap<String, Vec<usize>> = HashMap::new();
    // marker basename -> Vec<(event_idx, parent_dir, norm_path, succeeded)>
    let mut stat_probes_by_marker: HashMap<String, Vec<(usize, String, String, bool)>> =
        HashMap::new();

    let mut double_scans: Vec<DoubleScanFinding> = Vec::new();
    let mut all_double_scan_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut waste_event_indices: HashSet<usize> = HashSet::new();

    let mut total_injected_ms = 0.0_f64;
    let mut total_queue_ms = 0.0_f64;

    for (idx, rec) in records.iter().enumerate() {
        let cost_ms = rec.effective_ms();
        total_injected_ms += cost_ms;
        total_queue_ms += rec.queue_wait_ms;

        let sub = by_subsys
            .entry(rec.subsystem.clone())
            .or_insert((0, 0.0, 0.0));
        sub.0 += 1;
        sub.1 += cost_ms;
        sub.2 += rec.queue_wait_ms;

        match rec.event.as_str() {
            "File.Stat" if !rec.path.is_empty() => {
                last_stat_by_tid_path.insert((rec.tid, rec.path.clone()), (idx, rec));
                if opts.include_system_paths || !is_system_noise_path(&rec.path) {
                    let norm = normalize_stat_path(&rec.path);
                    stats_by_path.entry(norm.clone()).or_default().push(idx);
                    if let Some((parent, marker)) = split_parent_and_marker(&norm) {
                        stat_probes_by_marker.entry(marker).or_default().push((
                            idx,
                            parent,
                            norm,
                            rec.injected_errno.is_none(),
                        ));
                    }
                }
            }
            "File.Open" if !rec.path.is_empty() => {
                if let Some((stat_idx, stat_rec)) =
                    last_stat_by_tid_path.remove(&(rec.tid, rec.path.clone()))
                {
                    let gap = rec.t_ms - stat_rec.t_ms;
                    if gap >= 0.0 && gap <= opts.double_scan_window_ms {
                        waste_event_indices.insert(stat_idx);
                        *all_double_scan_counts.entry(rec.path.clone()).or_insert(0) += 1;
                        let stat_cost = round2(stat_rec.effective_ms());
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
            "File.Readlink" if !rec.path.is_empty() => {
                readlink_total_calls += 1;
                if rec.injected_errno == Some(libc::EINVAL) {
                    readlink_einval_count += 1;
                }
                readlink_observed_ms += cost_ms;
                *readlink_counts_by_path.entry(rec.path.clone()).or_insert(0) += 1;
            }
            "Watch.Add" if !rec.path.is_empty() => {
                watch_total += 1;
                watch_unique_dirs.insert(rec.path.clone());
                watch_observed_ms += cost_ms;
                *watch_roots.entry(watch_root_prefix(&rec.path)).or_insert(0) += 1;
            }
            "File.Lock" => {
                let key = if rec.path.is_empty() {
                    "<fd:unknown>".to_string()
                } else {
                    rec.path.clone()
                };
                lock_sync_total_locks += 1;
                lock_sync_observed_ms += cost_ms;
                let contended = matches!(
                    rec.injected_errno,
                    Some(libc::EAGAIN | libc::EBUSY | libc::EACCES)
                );
                if contended {
                    lock_sync_total_contended += 1;
                }
                let entry = lock_sync_by_path.entry(key).or_insert((0, 0, 0, 0.0));
                entry.0 += 1;
                if contended {
                    entry.1 += 1;
                }
                entry.3 += cost_ms;
            }
            "File.Sync" => {
                let key = if rec.path.is_empty() {
                    "<fd:unknown>".to_string()
                } else {
                    rec.path.clone()
                };
                lock_sync_total_syncs += 1;
                lock_sync_observed_ms += cost_ms;
                let entry = lock_sync_by_path.entry(key).or_insert((0, 0, 0, 0.0));
                entry.2 += 1;
                entry.3 += cost_ms;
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
            wasted_ms += ev.effective_ms();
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
        // On POSIX (non-Procmon), back-to-back execve() calls on the same PID/TID are in-place
        // proxy/wrapper hops (e.g. rustup -> real toolchain cargo), not a second child spawn.
        let mut exec_spawn_idx_by_tid: HashMap<i32, usize> = HashMap::new();

        for (ev_idx, ev) in evs {
            if ev.injected_errno == Some(libc::ENOENT) {
                pending_enoent_by_tid
                    .entry(ev.tid)
                    .or_default()
                    .push((ev_idx, ev));
            } else {
                let mut grp = pending_enoent_by_tid.remove(&ev.tid).unwrap_or_default();
                grp.push((ev_idx, ev));
                if ev.state != "procmon" && ev.tid > 0 {
                    if let Some(&existing_idx) = exec_spawn_idx_by_tid.get(&ev.tid) {
                        logical_spawns[existing_idx].extend(grp);
                    } else {
                        let new_idx = logical_spawns.len();
                        exec_spawn_idx_by_tid.insert(ev.tid, new_idx);
                        logical_spawns.push(grp);
                    }
                } else {
                    logical_spawns.push(grp);
                }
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
                wasted_ms += ev.effective_ms();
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
        .map(|&i| records[i].effective_ms())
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

    // Finalize EPEM005: ReadlinkStormSummary
    let readlink_unique_paths = readlink_counts_by_path.len();
    let mut top_repeated_paths: Vec<(String, usize)> =
        readlink_counts_by_path.into_iter().collect();
    top_repeated_paths.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_repeated_paths.truncate(5);
    let readlink_storm = ReadlinkStormSummary {
        total_calls: readlink_total_calls,
        unique_paths: readlink_unique_paths,
        einval_count: readlink_einval_count,
        redundant_calls: readlink_total_calls.saturating_sub(readlink_unique_paths),
        observed_ms: round2(readlink_observed_ms),
        top_repeated_paths,
    };

    // Finalize EPEM006: WatchStormSummary
    let mut top_watch_roots: Vec<(String, usize)> = watch_roots.into_iter().collect();
    top_watch_roots.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_watch_roots.truncate(5);
    let watch_storm = WatchStormSummary {
        total_watches: watch_total,
        unique_dirs: watch_unique_dirs.len(),
        observed_ms: round2(watch_observed_ms),
        top_watch_roots,
    };

    // Finalize EPEM007: LockSyncSummary
    let mut top_lock_paths: Vec<LockSyncPathStats> = lock_sync_by_path
        .into_iter()
        .map(
            |(path, (lock_ops, contended_retries, sync_ops, obs_ms))| LockSyncPathStats {
                path,
                lock_ops,
                contended_retries,
                sync_ops,
                observed_ms: round2(obs_ms),
            },
        )
        .collect();
    top_lock_paths.sort_by(|a, b| {
        b.contended_retries
            .cmp(&a.contended_retries)
            .then_with(|| (b.lock_ops + b.sync_ops).cmp(&(a.lock_ops + a.sync_ops)))
            .then_with(|| b.observed_ms.total_cmp(&a.observed_ms))
            .then_with(|| a.path.cmp(&b.path))
    });
    top_lock_paths.truncate(10);
    let lock_sync = LockSyncSummary {
        total_lock_ops: lock_sync_total_locks,
        total_contended_retries: lock_sync_total_contended,
        total_sync_ops: lock_sync_total_syncs,
        observed_ms: round2(lock_sync_observed_ms),
        top_paths: top_lock_paths,
    };

    // Finalize EPEM008: StatAmplifierSummary
    let mut stat_amp_indices: HashSet<usize> = HashSet::new();
    let mut repeated_stat_findings: Vec<RepeatedStatFinding> = Vec::new();
    let mut redundant_repeated_stats = 0usize;
    for (path, indices) in stats_by_path {
        if indices.len() < 3 {
            continue;
        }
        let mut obs_ms = 0.0_f64;
        for &ev_idx in &indices {
            stat_amp_indices.insert(ev_idx);
            obs_ms += records[ev_idx].effective_ms();
        }
        redundant_repeated_stats += indices.len() - 1;
        repeated_stat_findings.push(RepeatedStatFinding {
            path,
            count: indices.len(),
            observed_ms: round2(obs_ms),
        });
    }
    let repeated_stat_groups = repeated_stat_findings.len();
    repeated_stat_findings.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.observed_ms.total_cmp(&a.observed_ms))
            .then_with(|| a.path.cmp(&b.path))
    });
    repeated_stat_findings.truncate(10);

    let mut ancestor_walk_overshoots: Vec<AncestorWalkOvershootFinding> = Vec::new();
    let mut total_overshoot_probes = 0usize;
    for (marker, probes) in stat_probes_by_marker {
        let mut unique_dirs: Vec<String> = probes
            .iter()
            .map(|(_, pdir, _, _)| pdir.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique_dirs.len() < 3 {
            continue;
        }
        unique_dirs.sort_by_key(|d| d.len());
        let mut chain_len = vec![1usize; unique_dirs.len()];
        let mut max_chain = 1usize;
        for i in 0..unique_dirs.len() {
            for j in 0..i {
                if is_strict_ancestor(&unique_dirs[j], &unique_dirs[i]) {
                    let cand = chain_len[j] + 1;
                    if cand > chain_len[i] {
                        chain_len[i] = cand;
                        if cand > max_chain {
                            max_chain = cand;
                        }
                    }
                }
            }
        }
        if max_chain < 3 {
            continue;
        }

        let mut hit_dirs: BTreeSet<String> = BTreeSet::new();
        let mut hit_paths: BTreeSet<String> = BTreeSet::new();
        for (_, pdir, norm, ok) in &probes {
            if *ok {
                hit_dirs.insert(pdir.clone());
                hit_paths.insert(norm.clone());
            }
        }
        if hit_dirs.is_empty() {
            continue;
        }

        let mut overshoot_probes = 0usize;
        let mut marker_observed_ms = 0.0_f64;
        for (ev_idx, pdir, _, _) in &probes {
            marker_observed_ms += records[*ev_idx].effective_ms();
            if hit_dirs.iter().any(|hd| is_strict_ancestor(pdir, hd)) {
                overshoot_probes += 1;
            }
        }
        if overshoot_probes > 0 {
            for (ev_idx, _, _, _) in &probes {
                stat_amp_indices.insert(*ev_idx);
            }
            total_overshoot_probes += overshoot_probes;
            ancestor_walk_overshoots.push(AncestorWalkOvershootFinding {
                marker,
                total_probes: probes.len(),
                hit_paths: hit_paths.into_iter().collect(),
                overshoot_probes,
                observed_ms: round2(marker_observed_ms),
            });
        }
    }
    ancestor_walk_overshoots.sort_by(|a, b| {
        b.overshoot_probes
            .cmp(&a.overshoot_probes)
            .then_with(|| b.total_probes.cmp(&a.total_probes))
            .then_with(|| b.observed_ms.total_cmp(&a.observed_ms))
            .then_with(|| a.marker.cmp(&b.marker))
    });
    ancestor_walk_overshoots.truncate(10);

    let stat_amp_observed_ms: f64 = stat_amp_indices
        .iter()
        .map(|&i| records[i].effective_ms())
        .sum();
    let stat_amplifier = StatAmplifierSummary {
        repeated_stat_groups,
        redundant_repeated_stats,
        total_overshoot_probes,
        observed_ms: round2(stat_amp_observed_ms),
        top_repeated_stats: repeated_stat_findings,
        ancestor_walk_overshoots,
    };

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
        readlink_storm,
        watch_storm,
        lock_sync,
        stat_amplifier,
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
