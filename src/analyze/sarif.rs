use crate::analyze::AnalysisReport;

/// Normalizes a filesystem path into a SARIF-compliant relative POSIX URI
/// (converts `\` to `/`, strips Windows drive prefixes like `C:/`, and strips leading `/`).
pub fn normalize_sarif_uri(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        s = s[2..].to_string();
    }
    let trimmed = s.trim_start_matches('/');
    if trimmed.is_empty() {
        "trace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sarif_location(raw_uri: &str) -> serde_json::Value {
    serde_json::json!({
        "physicalLocation": {
            "artifactLocation": { "uri": normalize_sarif_uri(raw_uri) },
            "region": { "startLine": 1 }
        }
    })
}

pub fn to_sarif(report: &AnalysisReport, trace_source: Option<&str>) -> serde_json::Value {
    let mut results: Vec<serde_json::Value> = Vec::new();
    let fallback_uri = trace_source.unwrap_or("trace");

    for ds in &report.top_double_scans {
        results.push(serde_json::json!({
            "ruleId": "EPEM001",
            "level": "warning",
            "message": {
                "text": format!(
                    "Double-scan (stat -> open) on '{}' (tid {}, gap {:.2}ms, recoverable stat {:.2}ms)",
                    ds.path, ds.tid, ds.gap_ms, ds.stat_ms
                )
            },
            "locations": [sarif_location(&ds.path)],
            "properties": {
                "subsystem": ds.subsystem,
                "tid": ds.tid,
                "gap_ms": ds.gap_ms,
                "stat_ms": ds.stat_ms,
                "emulated_injected_ms": ds.emulated_injected_ms,
                "emulated_queue_wait_ms": ds.emulated_queue_wait_ms
            }
        }));
    }

    for dup in &report.top_duplicate_opens {
        results.push(serde_json::json!({
            "ruleId": "EPEM002",
            "level": "warning",
            "message": {
                "text": format!(
                    "Duplicate file open ({}) on '{}': {} opens ({} redundant, {:.2}ms wasted)",
                    dup.kind, dup.path, dup.open_count, dup.redundant_count, dup.emulated_wasted_ms
                )
            },
            "locations": [sarif_location(&dup.path)],
            "properties": {
                "subsystem": dup.subsystem,
                "kind": dup.kind,
                "open_count": dup.open_count,
                "redundant_count": dup.redundant_count,
                "emulated_wasted_ms": dup.emulated_wasted_ms
            }
        }));
    }

    for sp in &report.top_duplicate_spawns {
        results.push(serde_json::json!({
            "ruleId": "EPEM003",
            "level": "warning",
            "message": {
                "text": format!(
                    "Duplicate process spawn of '{}': {} logical spawns ({} redundant, {} PATH retries, {:.2}ms wasted)",
                    sp.executable, sp.spawn_count, sp.redundant_count, sp.path_probe_retries, sp.emulated_wasted_ms
                )
            },
            "locations": [sarif_location(&sp.executable)],
            "properties": {
                "spawn_count": sp.spawn_count,
                "redundant_count": sp.redundant_count,
                "path_probe_retries": sp.path_probe_retries,
                "emulated_wasted_ms": sp.emulated_wasted_ms
            }
        }));
    }

    if let Some(ref diff) = report.baseline_diff {
        if diff.double_scan_delta > 0 {
            let uri = diff
                .newly_regressed_double_scan_paths
                .first()
                .map(|s| s.as_str())
                .unwrap_or(fallback_uri);
            results.push(serde_json::json!({
                "ruleId": "EPEM004",
                "level": "error",
                "message": {
                    "text": format!(
                        "Baseline regression: double-scans increased by +{} ({} -> {})",
                        diff.double_scan_delta, diff.baseline_double_scans, diff.current_double_scans
                    )
                },
                "locations": [sarif_location(uri)],
                "properties": {
                    "metric": "double_scan_delta",
                    "delta": diff.double_scan_delta,
                    "newly_regressed_paths": diff.newly_regressed_double_scan_paths
                }
            }));
        }
        if diff.redundant_open_delta > 0 {
            let uri = diff
                .newly_regressed_open_paths
                .first()
                .map(|s| s.as_str())
                .unwrap_or(fallback_uri);
            results.push(serde_json::json!({
                "ruleId": "EPEM004",
                "level": "error",
                "message": {
                    "text": format!(
                        "Baseline regression: redundant opens increased by +{} ({} -> {})",
                        diff.redundant_open_delta, diff.baseline_redundant_opens, diff.current_redundant_opens
                    )
                },
                "locations": [sarif_location(uri)],
                "properties": {
                    "metric": "redundant_open_delta",
                    "delta": diff.redundant_open_delta,
                    "newly_regressed_paths": diff.newly_regressed_open_paths
                }
            }));
        }
        if diff.duplicate_spawn_delta > 0 {
            let uri = diff
                .newly_regressed_executables
                .first()
                .map(|s| s.as_str())
                .unwrap_or(fallback_uri);
            results.push(serde_json::json!({
                "ruleId": "EPEM004",
                "level": "error",
                "message": {
                    "text": format!(
                        "Baseline regression: redundant spawns increased by +{} ({} -> {})",
                        diff.duplicate_spawn_delta, diff.baseline_duplicate_spawns, diff.current_duplicate_spawns
                    )
                },
                "locations": [sarif_location(uri)],
                "properties": {
                    "metric": "duplicate_spawn_delta",
                    "delta": diff.duplicate_spawn_delta,
                    "newly_regressed_executables": diff.newly_regressed_executables
                }
            }));
        }
    }

    // EPEM005: readlink / canonicalization storm
    let rl = &report.readlink_storm;
    if rl.redundant_calls >= 50 {
        let uri = rl
            .top_repeated_paths
            .first()
            .map(|(p, _)| p.as_str())
            .unwrap_or(fallback_uri);
        results.push(serde_json::json!({
            "ruleId": "EPEM005",
            "level": "warning",
            "message": {
                "text": format!(
                    "Readlink/canonicalization storm: {} total calls across {} unique paths ({} redundant, {} EINVAL, {:.2}ms observed)",
                    rl.total_calls, rl.unique_paths, rl.redundant_calls, rl.einval_count, rl.observed_ms
                )
            },
            "locations": [sarif_location(uri)],
            "properties": {
                "total_calls": rl.total_calls,
                "unique_paths": rl.unique_paths,
                "einval_count": rl.einval_count,
                "redundant_calls": rl.redundant_calls,
                "observed_ms": rl.observed_ms,
                "top_repeated_paths": rl.top_repeated_paths
            }
        }));
    }

    // EPEM006: inotify_add_watch storm
    let ws = &report.watch_storm;
    if ws.total_watches >= 50 {
        let uri = ws
            .top_watch_roots
            .first()
            .map(|(p, _)| p.as_str())
            .unwrap_or(fallback_uri);
        results.push(serde_json::json!({
            "ruleId": "EPEM006",
            "level": "warning",
            "message": {
                "text": format!(
                    "Filesystem watch storm: {} inotify_add_watch calls across {} unique dirs ({:.2}ms observed)",
                    ws.total_watches, ws.unique_dirs, ws.observed_ms
                )
            },
            "locations": [sarif_location(uri)],
            "properties": {
                "total_watches": ws.total_watches,
                "unique_dirs": ws.unique_dirs,
                "observed_ms": ws.observed_ms,
                "top_watch_roots": ws.top_watch_roots
            }
        }));
    }

    // EPEM007: SQLite/file lock contention & fsync attribution
    let ls = &report.lock_sync;
    let mut emitted_epem007 = false;
    for entry in &ls.top_paths {
        if entry.contended_retries > 0 || (entry.lock_ops >= 50 && entry.sync_ops > 0) {
            emitted_epem007 = true;
            results.push(serde_json::json!({
                "ruleId": "EPEM007",
                "level": "warning",
                "message": {
                    "text": format!(
                        "Lock/sync hotspot on '{}': {} lock ops ({} contended retries), {} sync ops ({:.2}ms observed)",
                        entry.path, entry.lock_ops, entry.contended_retries, entry.sync_ops, entry.observed_ms
                    )
                },
                "locations": [sarif_location(&entry.path)],
                "properties": {
                    "lock_ops": entry.lock_ops,
                    "contended_retries": entry.contended_retries,
                    "sync_ops": entry.sync_ops,
                    "observed_ms": entry.observed_ms
                }
            }));
        }
    }
    if !emitted_epem007
        && (ls.total_contended_retries > 0 || (ls.total_lock_ops >= 50 && ls.total_sync_ops > 0))
    {
        let uri = ls
            .top_paths
            .first()
            .map(|e| e.path.as_str())
            .unwrap_or(fallback_uri);
        results.push(serde_json::json!({
            "ruleId": "EPEM007",
            "level": "warning",
            "message": {
                "text": format!(
                    "Lock/sync hotspot: {} total lock ops ({} contended retries), {} sync ops ({:.2}ms observed)",
                    ls.total_lock_ops, ls.total_contended_retries, ls.total_sync_ops, ls.observed_ms
                )
            },
            "locations": [sarif_location(uri)],
            "properties": {
                "total_lock_ops": ls.total_lock_ops,
                "total_contended_retries": ls.total_contended_retries,
                "total_sync_ops": ls.total_sync_ops,
                "observed_ms": ls.observed_ms
            }
        }));
    }

    // EPEM008: Ancestor-walk overshoot & repeated-path stat multiplier
    let sa = &report.stat_amplifier;
    for ov in &sa.ancestor_walk_overshoots {
        if ov.overshoot_probes > 0 {
            let uri = ov
                .hit_paths
                .first()
                .map(|s| s.as_str())
                .unwrap_or(&ov.marker);
            results.push(serde_json::json!({
                "ruleId": "EPEM008",
                "level": "warning",
                "message": {
                    "text": format!(
                        "Ancestor-walk overshoot on marker '{}': {} overshoot probes past {} hit path(s) ({} total probes, {:.2}ms observed)",
                        ov.marker, ov.overshoot_probes, ov.hit_paths.len(), ov.total_probes, ov.observed_ms
                    )
                },
                "locations": [sarif_location(uri)],
                "properties": {
                    "kind": "ancestor_walk_overshoot",
                    "marker": ov.marker,
                    "total_probes": ov.total_probes,
                    "hit_paths": ov.hit_paths,
                    "overshoot_probes": ov.overshoot_probes,
                    "observed_ms": ov.observed_ms
                }
            }));
        }
    }
    if sa.redundant_repeated_stats >= 20 {
        let uri = sa
            .top_repeated_stats
            .first()
            .map(|f| f.path.as_str())
            .unwrap_or(fallback_uri);
        results.push(serde_json::json!({
            "ruleId": "EPEM008",
            "level": "warning",
            "message": {
                "text": format!(
                    "Repeated-path stat multiplier: {} paths stat'd >=3x ({} redundant stats, {:.2}ms observed)",
                    sa.repeated_stat_groups, sa.redundant_repeated_stats, sa.observed_ms
                )
            },
            "locations": [sarif_location(uri)],
            "properties": {
                "kind": "repeated_stat_multiplier",
                "repeated_stat_groups": sa.repeated_stat_groups,
                "redundant_repeated_stats": sa.redundant_repeated_stats,
                "observed_ms": sa.observed_ms,
                "top_repeated_stats": sa.top_repeated_stats
            }
        }));
    }

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "epem",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/Tiberriver256/epem",
                    "rules": [
                        {
                            "id": "EPEM001",
                            "name": "DoubleScan",
                            "shortDescription": { "text": "Stat followed immediately by open on the same path" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM002",
                            "name": "DuplicateOpen",
                            "shortDescription": { "text": "Same file path opened redundantly multiple times" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM003",
                            "name": "DuplicateSpawn",
                            "shortDescription": { "text": "Same executable spawned redundantly across processes" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM004",
                            "name": "BaselineRegression",
                            "shortDescription": { "text": "Net-new deterministic syscall waste regression versus baseline" },
                            "defaultConfiguration": { "level": "error" }
                        },
                        {
                            "id": "EPEM005",
                            "name": "ReadlinkStorm",
                            "shortDescription": { "text": "Excessive redundant readlink/canonicalization syscalls" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM006",
                            "name": "WatchStorm",
                            "shortDescription": { "text": "Excessive inotify_add_watch directory registrations" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM007",
                            "name": "LockSyncHotspot",
                            "shortDescription": { "text": "File/SQLite lock contention or high-frequency lock+fsync churn" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "EPEM008",
                            "name": "StatMultiplier",
                            "shortDescription": { "text": "Ancestor-walk overshoot or repeated-path stat() multiplier" },
                            "defaultConfiguration": { "level": "warning" }
                        }
                    ]
                }
            },
            "results": results
        }]
    })
}
