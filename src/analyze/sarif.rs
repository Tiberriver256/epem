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
        let fallback_uri = trace_source.unwrap_or("trace");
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
                        }
                    ]
                }
            },
            "results": results
        }]
    })
}
