use crate::glob::GlobPattern;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

pub const API_VERSION: &str = "epem.dev/v1alpha1";
pub const KIND: &str = "EndpointScenario";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointScenario {
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    #[serde(default)]
    pub spec: ScenarioSpec,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScenarioSpec {
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub initial_state: Option<String>,
    #[serde(default)]
    pub scope: ScopeSpec,
    #[serde(default)]
    pub queues: BTreeMap<String, QueueSpec>,
    #[serde(default)]
    pub latent_variables: BTreeMap<String, LatentVariableSpec>,
    #[serde(default)]
    pub states: BTreeMap<String, StateSpec>,
    #[serde(default)]
    pub subsystems: Vec<SubsystemRuleSpec>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubsystemRuleSpec {
    pub name: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub path_contains: Vec<String>,
    #[serde(default)]
    pub path_globs: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeSpec {
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub include_processes: Vec<String>,
    #[serde(default)]
    pub exclude_processes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueSpec {
    pub workers: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatentVariableSpec {
    pub initial: String,
    #[serde(default)]
    pub states: BTreeMap<String, LatentStateSpec>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatentStateSpec {
    #[serde(default)]
    pub delay_multiplier: Option<f64>,
    #[serde(default)]
    pub tail_probability: Option<f64>,
    #[serde(default)]
    pub tail_extra_ms: Option<f64>,
    #[serde(default)]
    pub transitions: Vec<LatentTransitionSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LatentTransitionSpec {
    pub to: String,
    #[serde(default)]
    pub probability: Option<f64>,
    #[serde(default)]
    pub after_events: Option<u64>,
    #[serde(default)]
    pub after_sec: Option<f64>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StateSpec {
    #[serde(default)]
    pub delay_multiplier: Option<f64>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub transitions: Vec<StateTransitionSpec>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NoveltyFilter {
    #[default]
    Any,
    Cold,
    Warm,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub path_globs: Vec<String>,
    #[serde(default)]
    pub novelty: NoveltyFilter,
    #[serde(default)]
    pub only_after_recent_write_sec: Option<f64>,
    #[serde(default)]
    pub match_temp_paths: Option<bool>,
    #[serde(default)]
    pub delay: Option<DelaySpec>,
    #[serde(default)]
    pub cloud_tail: Option<CloudTailSpec>,
    #[serde(default)]
    pub fault: Option<FaultSpec>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelaySpec {
    #[serde(default)]
    pub median_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub fixed_ms: Option<f64>,
    #[serde(default)]
    pub warm_multiplier: Option<f64>,
    #[serde(default)]
    pub dir_correlation: Option<f64>,
    #[serde(default)]
    pub queue: Option<String>,
    #[serde(default)]
    pub scale_by_state: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudTailSpec {
    #[serde(default = "default_cloud_var")]
    pub variable: String,
    #[serde(default)]
    pub probability: f64,
    #[serde(default)]
    pub extra_ms: f64,
    #[serde(default)]
    pub only_cold: bool,
    #[serde(default)]
    pub warm_multiplier: Option<f64>,
}

fn default_cloud_var() -> String {
    "cloud".to_string()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultSpec {
    pub errno: ErrnoSpec,
    #[serde(default = "default_one")]
    pub probability: f64,
    #[serde(default)]
    pub max_fires: Option<u64>,
    #[serde(default)]
    pub when_match_index: Option<u64>,
}

fn default_one() -> f64 {
    1.0
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ErrnoSpec {
    Name(String),
    Code(i32),
}

impl ErrnoSpec {
    pub fn to_errno(&self) -> Result<i32, String> {
        match self {
            ErrnoSpec::Code(code) => Ok(*code),
            ErrnoSpec::Name(name) => match name.to_ascii_uppercase().as_str() {
                "EACCES" | "ERROR_ACCESS_DENIED" => Ok(libc::EACCES),
                "EBUSY" | "ERROR_SHARING_VIOLATION" => Ok(libc::EBUSY),
                "EAGAIN" | "EWOULDBLOCK" => Ok(libc::EAGAIN),
                "EPERM" => Ok(libc::EPERM),
                "ETXTBSY" => {
                    #[cfg(unix)]
                    {
                        Ok(libc::ETXTBSY)
                    }
                    #[cfg(not(unix))]
                    {
                        Ok(26)
                    }
                }
                "ENOENT" => Ok(libc::ENOENT),
                other => Err(format!("unknown errno name: {other}")),
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StateTransitionSpec {
    pub to: String,
    #[serde(default)]
    pub event_count_in_window: Option<WindowTrigger>,
    #[serde(default)]
    pub after_sec: Option<f64>,
    #[serde(default)]
    pub after_events: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowTrigger {
    pub count: usize,
    pub window_sec: f64,
}

#[derive(Clone, Debug)]
pub struct CompiledScope {
    pub include_paths: Vec<GlobPattern>,
    pub exclude_paths: Vec<GlobPattern>,
    pub include_processes: Vec<GlobPattern>,
    pub exclude_processes: Vec<GlobPattern>,
}

impl CompiledScope {
    pub fn matches(&self, path: &str, proc_name: &str) -> bool {
        if !proc_name.is_empty() {
            if self.exclude_processes.iter().any(|g| g.matches(proc_name)) {
                return false;
            }
            if !self.include_processes.is_empty()
                && !self.include_processes.iter().any(|g| g.matches(proc_name))
            {
                return false;
            }
        }
        if !path.is_empty() {
            if self.exclude_paths.iter().any(|g| g.matches(path)) {
                return false;
            }
            if !self.include_paths.is_empty() && !self.include_paths.iter().any(|g| g.matches(path))
            {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct CompiledRule {
    pub id: usize,
    pub name: String,
    pub events: HashSet<String>,
    pub extensions: Vec<String>,
    pub path_globs: Vec<GlobPattern>,
    pub novelty: NoveltyFilter,
    pub only_after_recent_write_sec: Option<f64>,
    pub match_temp_paths: bool,
    pub delay: Option<DelaySpec>,
    pub cloud_tail: Option<CloudTailSpec>,
    pub fault_errno: Option<i32>,
    pub fault_probability: f64,
    pub fault_max_fires: Option<u64>,
    pub fault_when_match_index: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct CompiledState {
    pub delay_multiplier: f64,
    pub rules: Vec<CompiledRule>,
    pub transitions: Vec<StateTransitionSpec>,
}

#[derive(Clone, Debug)]
pub struct CompiledSubsystemRule {
    pub name: String,
    pub events: HashSet<String>,
    pub path_contains: Vec<String>,
    pub path_globs: Vec<GlobPattern>,
}

#[derive(Clone, Debug)]
pub struct CompiledScenario {
    pub names: Vec<String>,
    pub seed: u64,
    pub initial_state: String,
    pub scope: CompiledScope,
    pub queues: BTreeMap<String, usize>,
    pub latent_variables: BTreeMap<String, LatentVariableSpec>,
    pub states: BTreeMap<String, CompiledState>,
    pub subsystems: Vec<CompiledSubsystemRule>,
}

#[derive(Clone, Debug, Default)]
pub struct RuntimeFilters {
    pub event_filter: Option<HashSet<String>>,
    pub path_filter: Option<GlobPattern>,
    pub fault_index: Option<u64>,
}

impl EndpointScenario {
    pub fn from_yaml_str(yaml: &str) -> Result<Self, String> {
        let parsed: EndpointScenario =
            yaml_serde::from_str(yaml).map_err(|e| format!("YAML parse error: {e}"))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn from_yaml_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read scenario {}: {e}", path.display()))?;
        Self::from_yaml_str(&raw).map_err(|e| format!("invalid scenario {}: {e}", path.display()))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.api_version != API_VERSION {
            return Err(format!(
                "unsupported apiVersion '{}', expected '{API_VERSION}'",
                self.api_version
            ));
        }
        if self.kind != KIND {
            return Err(format!(
                "unsupported kind '{}', expected '{KIND}'",
                self.kind
            ));
        }
        if self.metadata.name.trim().is_empty() {
            return Err("metadata.name must not be empty".to_string());
        }
        for (qname, q) in &self.spec.queues {
            if q.workers == 0 {
                return Err(format!("queue '{qname}' must have workers >= 1"));
            }
        }
        for (sname, st) in &self.spec.states {
            for rule in &st.rules {
                if let Some(ref f) = rule.fault {
                    f.errno
                        .to_errno()
                        .map_err(|e| format!("state '{sname}' rule '{:?}': {e}", rule.name))?;
                    if !(0.0..=1.0).contains(&f.probability) {
                        return Err(format!(
                            "state '{sname}' fault probability {} out of [0, 1]",
                            f.probability
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl CompiledScenario {
    /// Additively compose one or more EndpointScenario documents into a runtime scenario.
    pub fn compose(
        scenarios: &[EndpointScenario],
        seed_override: Option<u64>,
    ) -> Result<Self, String> {
        let mut names = Vec::new();
        let mut seed: u64 = 47291;
        let mut initial_state = "normal".to_string();

        let mut include_paths: Vec<String> = Vec::new();
        let mut exclude_paths: Vec<String> = Vec::new();
        let mut include_processes: Vec<String> = Vec::new();
        let mut exclude_processes: Vec<String> = Vec::new();

        let mut queues: BTreeMap<String, usize> = BTreeMap::new();
        let mut latent_variables: BTreeMap<String, LatentVariableSpec> = BTreeMap::new();
        let mut merged_states: BTreeMap<String, StateSpec> = BTreeMap::new();
        let mut merged_subsystems: Vec<CompiledSubsystemRule> = Vec::new();

        for sc in scenarios {
            sc.validate()?;
            names.push(sc.metadata.name.clone());
            if let Some(s) = sc.spec.seed {
                seed = s;
            }
            if let Some(ref init) = sc.spec.initial_state {
                initial_state = init.clone();
            }
            extend_unique(&mut include_paths, &sc.spec.scope.include_paths);
            extend_unique(&mut exclude_paths, &sc.spec.scope.exclude_paths);
            extend_unique(&mut include_processes, &sc.spec.scope.include_processes);
            extend_unique(&mut exclude_processes, &sc.spec.scope.exclude_processes);

            for (k, v) in &sc.spec.queues {
                queues.insert(k.clone(), v.workers.max(1));
            }
            for (k, v) in &sc.spec.latent_variables {
                let entry =
                    latent_variables
                        .entry(k.clone())
                        .or_insert_with(|| LatentVariableSpec {
                            initial: v.initial.clone(),
                            states: BTreeMap::new(),
                        });
                if !v.initial.is_empty() {
                    entry.initial = v.initial.clone();
                }
                for (ls_name, ls_spec) in &v.states {
                    entry.states.insert(ls_name.clone(), ls_spec.clone());
                }
            }
            for (state_name, state_spec) in &sc.spec.states {
                let entry = merged_states.entry(state_name.clone()).or_default();
                if let Some(mult) = state_spec.delay_multiplier {
                    entry.delay_multiplier = Some(
                        entry
                            .delay_multiplier
                            .map(|prev| prev.max(mult))
                            .unwrap_or(mult),
                    );
                }
                entry.rules.extend(state_spec.rules.iter().cloned());
                entry
                    .transitions
                    .extend(state_spec.transitions.iter().cloned());
            }
            for sub in &sc.spec.subsystems {
                if !sub.name.trim().is_empty() {
                    merged_subsystems.push(CompiledSubsystemRule {
                        name: sub.name.clone(),
                        events: sub.events.iter().cloned().collect(),
                        path_contains: sub.path_contains.clone(),
                        path_globs: sub.path_globs.iter().map(|g| GlobPattern::new(g)).collect(),
                    });
                }
            }
        }

        if let Some(s) = seed_override {
            seed = s;
        }

        // Always exclude Linux virtual filesystems unless explicitly overridden, matching real AV filters.
        for vfs in ["/proc/**", "/sys/**", "/dev/**", "/proc", "/sys", "/dev"] {
            if !exclude_paths.iter().any(|p| p == vfs) {
                exclude_paths.push(vfs.to_string());
            }
        }

        if !merged_states.contains_key(&initial_state) {
            merged_states.insert(initial_state.clone(), StateSpec::default());
        }

        // If a secondary state like scan_burst inherits rules from normal when it defines no rules of its own,
        // keep explicit rules on each state and allow a state with empty rules to inherit initial_state's rules.
        let base_rules = merged_states
            .get(&initial_state)
            .map(|s| s.rules.clone())
            .unwrap_or_default();

        let mut next_rule_id = 0usize;
        let mut states = BTreeMap::new();
        for (sname, sspec) in merged_states {
            let effective_rules = if sname != initial_state && sspec.rules.is_empty() {
                base_rules.clone()
            } else {
                sspec.rules
            };
            let mut compiled_rules = Vec::with_capacity(effective_rules.len());
            for r in effective_rules {
                let id = next_rule_id;
                next_rule_id += 1;
                let fault_errno = match &r.fault {
                    Some(f) => Some(f.errno.to_errno()?),
                    None => None,
                };
                let (fault_probability, fault_max_fires, fault_when_match_index) = match &r.fault {
                    Some(f) => (f.probability, f.max_fires, f.when_match_index),
                    None => (0.0, None, None),
                };
                compiled_rules.push(CompiledRule {
                    id,
                    name: r.name.unwrap_or_else(|| format!("{sname}#rule-{id}")),
                    events: r.events.into_iter().collect(),
                    extensions: r.extensions,
                    path_globs: r.path_globs.iter().map(|g| GlobPattern::new(g)).collect(),
                    novelty: r.novelty,
                    only_after_recent_write_sec: r.only_after_recent_write_sec,
                    match_temp_paths: r.match_temp_paths.unwrap_or(false),
                    delay: r.delay,
                    cloud_tail: r.cloud_tail,
                    fault_errno,
                    fault_probability,
                    fault_max_fires,
                    fault_when_match_index,
                });
            }
            states.insert(
                sname,
                CompiledState {
                    delay_multiplier: sspec.delay_multiplier.unwrap_or(1.0),
                    rules: compiled_rules,
                    transitions: sspec.transitions,
                },
            );
        }

        if queues.is_empty() {
            queues.insert("scanner".to_string(), 3);
        }

        Ok(CompiledScenario {
            names,
            seed,
            initial_state,
            scope: CompiledScope {
                include_paths: include_paths.iter().map(|g| GlobPattern::new(g)).collect(),
                exclude_paths: exclude_paths.iter().map(|g| GlobPattern::new(g)).collect(),
                include_processes: include_processes
                    .iter()
                    .map(|g| GlobPattern::new(g))
                    .collect(),
                exclude_processes: exclude_processes
                    .iter()
                    .map(|g| GlobPattern::new(g))
                    .collect(),
            },
            queues,
            latent_variables,
            states,
            subsystems: merged_subsystems,
        })
    }
}

fn extend_unique(dst: &mut Vec<String>, src: &[String]) {
    for item in src {
        if !dst.iter().any(|existing| existing == item) {
            dst.push(item.clone());
        }
    }
}

/// Built-in --profile presets expressed as EndpointScenario documents so one unified engine handles all runs.
pub fn builtin_profile(name: &str) -> Result<EndpointScenario, String> {
    match name {
        "observe" => Ok(EndpointScenario {
            api_version: API_VERSION.to_string(),
            kind: KIND.to_string(),
            metadata: Metadata {
                name: "observe".to_string(),
                description: Some(
                    "Observe-only telemetry baseline with zero injected latency or faults."
                        .to_string(),
                ),
            },
            spec: ScenarioSpec {
                seed: Some(47291),
                initial_state: Some("normal".to_string()),
                scope: ScopeSpec::default(),
                queues: BTreeMap::from([("scanner".to_string(), QueueSpec { workers: 4 })]),
                latent_variables: BTreeMap::new(),
                states: BTreeMap::from([("normal".to_string(), StateSpec::default())]),
                subsystems: Vec::new(),
            },
        }),
        "enterprise-normal" => Ok(build_enterprise_preset(
            "enterprise-normal",
            "Calibrated enterprise desktop profile (Defender real-time + App Control).",
            14.0,
            65.0,
            4.5,
            28.0,
            1.5,
            10.0,
            0.12,
            0.35,
            2.5,
            35.0,
            180.0,
            0.015,
            450.0,
            12.0,
            60.0,
            3,
            0.45,
            250,
            1.8,
            0.0,
        )),
        "enterprise-heavy" => Ok(build_enterprise_preset(
            "enterprise-heavy",
            "Heavy managed enterprise laptop (Defender + EDR + App Control + scan-burst queue).",
            32.0,
            180.0,
            11.0,
            85.0,
            4.0,
            30.0,
            0.18,
            1.0,
            8.0,
            85.0,
            520.0,
            0.03,
            1200.0,
            25.0,
            140.0,
            3,
            0.55,
            150,
            2.4,
            0.0,
        )),
        "enterprise-av-lock" => Ok(build_enterprise_preset(
            "enterprise-av-lock",
            "Fault-injection preset targeting transient AV sharing violations on rename after write.",
            5.0,
            20.0,
            2.0,
            10.0,
            0.5,
            3.0,
            0.10,
            0.1,
            0.5,
            10.0,
            40.0,
            0.0,
            0.0,
            0.0,
            0.0,
            3,
            0.30,
            500,
            1.5,
            0.5,
        )),
        other => Err(format!("unknown profile: {other}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_enterprise_preset(
    name: &str,
    desc: &str,
    exec_med: f64,
    exec_p99: f64,
    data_med: f64,
    data_p99: f64,
    other_med: f64,
    other_p99: f64,
    warm_mult: f64,
    stat_med: f64,
    stat_p99: f64,
    proc_med: f64,
    proc_p99: f64,
    cloud_prob: f64,
    cloud_ms: f64,
    conn_med: f64,
    conn_p99: f64,
    workers: usize,
    dir_corr: f64,
    burst_threshold: usize,
    burst_mult: f64,
    rename_eacces_prob: f64,
) -> EndpointScenario {
    let mut rules = vec![
        RuleSpec {
            name: Some("open-executable".to_string()),
            events: vec!["File.Open".to_string()],
            extensions: vec!["tier:executable".to_string()],
            delay: Some(DelaySpec {
                median_ms: exec_med,
                p99_ms: exec_p99,
                warm_multiplier: Some(warm_mult),
                dir_correlation: Some(dir_corr),
                queue: Some("scanner".to_string()),
                scale_by_state: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        RuleSpec {
            name: Some("open-data".to_string()),
            events: vec!["File.Open".to_string()],
            extensions: vec!["tier:data".to_string()],
            delay: Some(DelaySpec {
                median_ms: data_med,
                p99_ms: data_p99,
                warm_multiplier: Some(warm_mult),
                dir_correlation: Some(dir_corr),
                queue: Some("scanner".to_string()),
                scale_by_state: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        RuleSpec {
            name: Some("open-other".to_string()),
            events: vec!["File.Open".to_string()],
            extensions: vec!["tier:other".to_string()],
            delay: Some(DelaySpec {
                median_ms: other_med,
                p99_ms: other_p99,
                warm_multiplier: Some(warm_mult),
                dir_correlation: Some(dir_corr),
                queue: Some("scanner".to_string()),
                scale_by_state: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        RuleSpec {
            name: Some("stat-and-path-probe".to_string()),
            events: vec!["File.Stat".to_string(), "Process.PathProbe".to_string()],
            delay: Some(DelaySpec {
                median_ms: stat_med,
                p99_ms: stat_p99,
                scale_by_state: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        },
        RuleSpec {
            name: Some("process-create-app-control".to_string()),
            events: vec!["Process.Create".to_string()],
            delay: Some(DelaySpec {
                median_ms: proc_med,
                p99_ms: proc_p99,
                warm_multiplier: Some(0.4),
                queue: Some("scanner".to_string()),
                scale_by_state: Some(true),
                ..Default::default()
            }),
            cloud_tail: if cloud_prob > 0.0 && cloud_ms > 0.0 {
                Some(CloudTailSpec {
                    variable: "cloud".to_string(),
                    probability: cloud_prob,
                    extra_ms: cloud_ms,
                    only_cold: false,
                    warm_multiplier: Some(0.4),
                })
            } else {
                None
            },
            ..Default::default()
        },
        RuleSpec {
            name: Some("rename-scan".to_string()),
            events: vec!["File.Rename".to_string()],
            delay: Some(DelaySpec {
                median_ms: data_med * 0.5,
                p99_ms: data_p99 * 0.5,
                scale_by_state: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        },
        RuleSpec {
            name: Some("unlink-scan".to_string()),
            events: vec!["File.Unlink".to_string()],
            delay: Some(DelaySpec {
                median_ms: stat_med,
                p99_ms: stat_p99,
                scale_by_state: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        },
    ];

    if conn_med > 0.0 {
        rules.push(RuleSpec {
            name: Some("network-tls-inspect".to_string()),
            events: vec!["Network.Connect".to_string()],
            delay: Some(DelaySpec {
                median_ms: conn_med,
                p99_ms: conn_p99,
                scale_by_state: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        });
    }

    if rename_eacces_prob > 0.0 {
        rules.push(RuleSpec {
            name: Some("av-rename-lock".to_string()),
            events: vec!["File.Rename".to_string()],
            only_after_recent_write_sec: Some(5.0),
            match_temp_paths: Some(true),
            fault: Some(FaultSpec {
                errno: ErrnoSpec::Name("EACCES".to_string()),
                probability: rename_eacces_prob,
                max_fires: None,
                when_match_index: None,
            }),
            ..Default::default()
        });
    }

    let mut latent_variables = BTreeMap::new();
    if cloud_prob > 0.0 {
        latent_variables.insert(
            "cloud".to_string(),
            LatentVariableSpec {
                initial: "healthy".to_string(),
                states: BTreeMap::from([
                    (
                        "healthy".to_string(),
                        LatentStateSpec {
                            delay_multiplier: Some(1.0),
                            tail_probability: Some(cloud_prob),
                            tail_extra_ms: Some(cloud_ms),
                            transitions: vec![LatentTransitionSpec {
                                to: "degraded".to_string(),
                                probability: Some(0.05),
                                after_events: None,
                                after_sec: None,
                            }],
                        },
                    ),
                    (
                        "degraded".to_string(),
                        LatentStateSpec {
                            delay_multiplier: Some(1.5),
                            tail_probability: Some((cloud_prob * 4.0).min(0.4)),
                            tail_extra_ms: Some(cloud_ms * 1.5),
                            transitions: vec![
                                LatentTransitionSpec {
                                    to: "unavailable".to_string(),
                                    probability: Some(0.10),
                                    after_events: None,
                                    after_sec: None,
                                },
                                LatentTransitionSpec {
                                    to: "healthy".to_string(),
                                    probability: None,
                                    after_events: Some(8),
                                    after_sec: Some(10.0),
                                },
                            ],
                        },
                    ),
                    (
                        "unavailable".to_string(),
                        LatentStateSpec {
                            delay_multiplier: Some(2.0),
                            tail_probability: Some(0.5),
                            tail_extra_ms: Some(cloud_ms * 2.5),
                            transitions: vec![LatentTransitionSpec {
                                to: "healthy".to_string(),
                                probability: None,
                                after_events: Some(4),
                                after_sec: Some(6.0),
                            }],
                        },
                    ),
                ]),
            },
        );
    }

    EndpointScenario {
        api_version: API_VERSION.to_string(),
        kind: KIND.to_string(),
        metadata: Metadata {
            name: name.to_string(),
            description: Some(desc.to_string()),
        },
        spec: ScenarioSpec {
            seed: Some(47291),
            initial_state: Some("normal".to_string()),
            scope: ScopeSpec::default(),
            queues: BTreeMap::from([("scanner".to_string(), QueueSpec { workers })]),
            latent_variables,
            subsystems: Vec::new(),
            states: BTreeMap::from([
                (
                    "normal".to_string(),
                    StateSpec {
                        delay_multiplier: Some(1.0),
                        rules,
                        transitions: vec![StateTransitionSpec {
                            to: "scan_burst".to_string(),
                            event_count_in_window: Some(WindowTrigger {
                                count: burst_threshold,
                                window_sec: 2.0,
                            }),
                            after_sec: None,
                            after_events: None,
                        }],
                    },
                ),
                (
                    "scan_burst".to_string(),
                    StateSpec {
                        delay_multiplier: Some(burst_mult),
                        rules: Vec::new(), // inherits initial_state rules with burst delay_multiplier
                        transitions: vec![StateTransitionSpec {
                            to: "normal".to_string(),
                            event_count_in_window: None,
                            after_sec: Some(4.0),
                            after_events: None,
                        }],
                    },
                ),
            ]),
        },
    }
}
