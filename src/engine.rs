use crate::analyze::{AnalyzeOptions, analyze_records, format_human_summary};
use crate::rng::Rng;
use crate::schema::{CompiledRule, CompiledScenario, NoveltyFilter, RuntimeFilters};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Duration;

pub use crate::trace::TraceRecord;

#[derive(Clone, Default, Debug, Serialize)]
pub struct BucketStats {
    pub calls: u64,
    pub cold_calls: u64,
    pub injected_ms: f64,
    pub queue_wait_ms: f64,
    pub injected_errors: u64,
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub delay: Duration,
    pub injected_ms: f64,
    pub queue_wait_ms: f64,
    pub inject_errno: Option<i32>,
    pub cold: bool,
    pub state: String,
    pub cloud_state: Option<String>,
    pub matched_rules: Vec<String>,
    pub record_idx: usize,
}

#[derive(Clone, Debug)]
struct LatentRuntime {
    current: String,
    entered_at_ms: f64,
    events_in_state: u64,
    transitions: u64,
}

#[derive(Debug)]
pub struct Engine {
    scenario: CompiledScenario,
    filters: RuntimeFilters,
    rng: Rng,
    state_name: String,
    state_entered_at_ms: f64,
    state_events: u64,
    state_transitions: u64,
    recent_events_ms: VecDeque<f64>,
    warm_paths: HashSet<String>,
    recent_writes_ms: HashMap<String, f64>,
    dir_last_ms: HashMap<(usize, String), f64>,
    queues: BTreeMap<String, Vec<f64>>,
    latent: BTreeMap<String, LatentRuntime>,
    rule_match_counts: HashMap<usize, u64>,
    rule_fire_counts: HashMap<usize, u64>,
    global_fault_match_index: u64,
    by_event: BTreeMap<String, BucketStats>,
    by_subsystem: HashMap<String, BucketStats>,
    by_path: HashMap<String, BucketStats>,
    by_rule: BTreeMap<String, BucketStats>,
    trace_writer: Option<BufWriter<File>>,
    defer_trace_write: bool,
    written_records: Vec<bool>,
    records: Vec<TraceRecord>,
}

impl Engine {
    pub fn new(
        scenario: CompiledScenario,
        filters: RuntimeFilters,
        trace_path: Option<&str>,
    ) -> Self {
        let seed = scenario.seed;
        let initial_state = scenario.initial_state.clone();
        let mut queues = BTreeMap::new();
        for (name, &workers) in &scenario.queues {
            queues.insert(name.clone(), vec![0.0_f64; workers.max(1)]);
        }
        let mut latent = BTreeMap::new();
        for (name, spec) in &scenario.latent_variables {
            latent.insert(
                name.clone(),
                LatentRuntime {
                    current: spec.initial.clone(),
                    entered_at_ms: 0.0,
                    events_in_state: 0,
                    transitions: 0,
                },
            );
        }
        let trace_writer = trace_path
            .map(|p| BufWriter::new(File::create(p).expect("failed to create trace file")));

        Self {
            scenario,
            filters,
            rng: Rng::new(seed),
            state_name: initial_state,
            state_entered_at_ms: 0.0,
            state_events: 0,
            state_transitions: 0,
            recent_events_ms: VecDeque::new(),
            warm_paths: HashSet::new(),
            recent_writes_ms: HashMap::new(),
            dir_last_ms: HashMap::new(),
            queues,
            latent,
            rule_match_counts: HashMap::new(),
            rule_fire_counts: HashMap::new(),
            global_fault_match_index: 0,
            by_event: BTreeMap::new(),
            by_subsystem: HashMap::new(),
            by_path: HashMap::new(),
            by_rule: BTreeMap::new(),
            trace_writer,
            defer_trace_write: false,
            written_records: Vec::new(),
            records: Vec::new(),
        }
    }

    /// Defers writing each `TraceRecord` to the JSONL trace file until `record_syscall_exit`
    /// populates its real entry-to-exit `duration_us` (used by live `linux_trace`).
    pub fn set_defer_trace_write(&mut self, defer: bool) {
        self.defer_trace_write = defer;
    }

    /// Records the measured wall-clock syscall duration (in microseconds) on syscall exit
    /// and flushes the completed `TraceRecord` to the trace writer if deferred.
    pub fn record_syscall_exit(&mut self, record_idx: usize, duration_us: f64) {
        if let Some(rec) = self.records.get_mut(record_idx) {
            let clean_us = if duration_us.is_finite() && duration_us >= 0.0 {
                let rounded = (duration_us * 100.0).round() / 100.0;
                if rounded == 0.0 { 0.0 } else { rounded }
            } else {
                0.0
            };
            rec.duration_us = Some(clean_us);
            if let Some(written) = self.written_records.get_mut(record_idx) {
                if !*written {
                    if let Some(ref mut w) = self.trace_writer {
                        let _ = serde_json::to_writer(&mut *w, rec);
                        let _ = w.write_all(b"\n");
                    }
                    *written = true;
                }
            }
        }
    }

    pub fn state_name(&self) -> &str {
        &self.state_name
    }

    pub fn state_transitions(&self) -> u64 {
        self.state_transitions
    }

    pub fn latent_state(&self, var: &str) -> Option<&str> {
        self.latent.get(var).map(|r| r.current.as_str())
    }

    pub fn is_warm(&self, path: &str) -> bool {
        self.warm_paths.contains(path)
    }

    pub fn classify_subsystem_with_rules(&self, event: &str, path: &str) -> String {
        for rule in &self.scenario.subsystems {
            if !rule.events.is_empty() && !rule.events.contains(event) {
                continue;
            }
            let has_contains = !rule.path_contains.is_empty();
            let has_globs = !rule.path_globs.is_empty();
            let matched = if !has_contains && !has_globs {
                true
            } else {
                rule.path_contains.iter().any(|s| path.contains(s.as_str()))
                    || rule.path_globs.iter().any(|g| g.matches(path))
            };
            if matched {
                return rule.name.clone();
            }
        }
        Self::classify_subsystem(event, path)
    }

    pub fn classify_subsystem(event: &str, path: &str) -> String {
        crate::trace::classify_subsystem(event, path)
    }

    pub fn ext_tier(path: &str) -> &'static str {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".so")
            || lower.contains(".so.")
            || lower.ends_with(".exe")
            || lower.ends_with(".dll")
            || lower.ends_with(".bat")
            || lower.ends_with(".cmd")
            || lower.ends_with(".ps1")
            || lower.ends_with(".sh")
            || lower.contains("/bin/")
        {
            "tier:executable"
        } else if lower.ends_with(".toml")
            || lower.ends_with(".json")
            || lower.ends_with(".jsonl")
            || lower.ends_with(".yaml")
            || lower.ends_with(".yml")
            || lower.ends_with(".zst")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite-wal")
            || lower.ends_with(".sqlite-shm")
            || lower.ends_with(".rules")
            || lower.ends_with(".md")
            || lower.ends_with(".pem")
            || lower.ends_with(".crt")
            || lower.ends_with(".cer")
        {
            "tier:data"
        } else {
            "tier:other"
        }
    }

    fn matches_extensions(rule_exts: &[String], path: &str) -> bool {
        if rule_exts.is_empty() {
            return true;
        }
        let lower = path.to_ascii_lowercase();
        let tier = Self::ext_tier(path);
        for ext in rule_exts {
            let e = ext.to_ascii_lowercase();
            if e.starts_with("tier:") {
                if e == tier {
                    return true;
                }
            } else if e == ".so" {
                if lower.ends_with(".so") || lower.contains(".so.") {
                    return true;
                }
            } else if lower.ends_with(&e) {
                return true;
            }
        }
        false
    }

    fn update_state_machine(&mut self, now_ms: f64) {
        self.recent_events_ms.push_back(now_ms);
        self.state_events += 1;

        let max_window_ms = self
            .scenario
            .states
            .values()
            .flat_map(|s| s.transitions.iter())
            .filter_map(|t| t.event_count_in_window.as_ref())
            .map(|w| w.window_sec * 1000.0)
            .fold(2000.0_f64, f64::max);

        let cutoff = (now_ms - max_window_ms).max(0.0);
        while let Some(&front) = self.recent_events_ms.front() {
            if front < cutoff {
                self.recent_events_ms.pop_front();
            } else {
                break;
            }
        }

        let transitions = self
            .scenario
            .states
            .get(&self.state_name)
            .map(|s| s.transitions.clone())
            .unwrap_or_default();

        for tr in transitions {
            let mut fired = false;
            if let Some(ref w) = tr.event_count_in_window {
                let win_cutoff = now_ms - (w.window_sec * 1000.0);
                let count = self
                    .recent_events_ms
                    .iter()
                    .rev()
                    .take_while(|&&ts| ts >= win_cutoff)
                    .count();
                if count > w.count {
                    fired = true;
                }
            }
            if !fired {
                if let Some(sec) = tr.after_sec {
                    if now_ms - self.state_entered_at_ms >= sec * 1000.0 {
                        fired = true;
                    }
                }
            }
            if !fired {
                if let Some(ev_cnt) = tr.after_events {
                    if self.state_events >= ev_cnt {
                        fired = true;
                    }
                }
            }
            if fired && self.scenario.states.contains_key(&tr.to) && tr.to != self.state_name {
                self.state_name = tr.to;
                self.state_entered_at_ms = now_ms;
                self.state_events = 0;
                self.state_transitions += 1;
                break;
            }
        }
    }

    fn advance_latent_variable(
        &mut self,
        var_name: &str,
        now_ms: f64,
    ) -> Option<(String, f64, Option<f64>, Option<f64>)> {
        let spec = self.scenario.latent_variables.get(var_name)?.clone();
        let rt = self.latent.get_mut(var_name)?;
        rt.events_in_state += 1;

        if let Some(cur_spec) = spec.states.get(&rt.current) {
            for tr in &cur_spec.transitions {
                let mut fire = false;
                if let Some(p) = tr.probability {
                    if self.rng.next_f64() < p {
                        fire = true;
                    }
                }
                if !fire {
                    if let Some(ev) = tr.after_events {
                        if rt.events_in_state >= ev {
                            fire = true;
                        }
                    }
                }
                if !fire {
                    if let Some(sec) = tr.after_sec {
                        if now_ms - rt.entered_at_ms >= sec * 1000.0 {
                            fire = true;
                        }
                    }
                }
                if fire && spec.states.contains_key(&tr.to) && tr.to != rt.current {
                    rt.current = tr.to.clone();
                    rt.entered_at_ms = now_ms;
                    rt.events_in_state = 0;
                    rt.transitions += 1;
                    break;
                }
            }
        }

        let cur = rt.current.clone();
        let cur_spec = spec.states.get(&cur);
        let mult = cur_spec.and_then(|s| s.delay_multiplier).unwrap_or(1.0);
        let tail_prob = cur_spec.and_then(|s| s.tail_probability);
        let tail_ms = cur_spec.and_then(|s| s.tail_extra_ms);
        Some((cur, mult, tail_prob, tail_ms))
    }

    fn schedule_on_queue(&mut self, queue_name: &str, now_ms: f64, service_ms: f64) -> (f64, f64) {
        if service_ms <= 0.001 {
            return (0.0, 0.0);
        }
        let workers = self
            .queues
            .entry(queue_name.to_string())
            .or_insert_with(|| vec![0.0; 3]);
        let mut best_idx = 0usize;
        for i in 1..workers.len() {
            if workers[i] < workers[best_idx] {
                best_idx = i;
            }
        }
        let start_at = workers[best_idx].max(now_ms);
        let queue_wait = (start_at - now_ms).max(0.0);
        let finish_at = start_at + service_ms;
        workers[best_idx] = finish_at;
        ((finish_at - now_ms).max(0.0), queue_wait)
    }

    fn is_recently_written(
        &self,
        path: &str,
        secondary_path: Option<&str>,
        now_ms: f64,
        window_sec: f64,
    ) -> bool {
        let win_ms = window_sec * 1000.0;
        let check = |p: &str| {
            self.recent_writes_ms
                .get(p)
                .map(|&t| now_ms >= t && (now_ms - t) <= win_ms)
                .unwrap_or(false)
        };
        if check(path) {
            return true;
        }
        if let Some(sp) = secondary_path {
            if check(sp) {
                return true;
            }
        }
        false
    }

    fn matches_path_globs(rule: &CompiledRule, path: &str, secondary_path: Option<&str>) -> bool {
        if rule.path_globs.is_empty() {
            return true;
        }
        if rule.path_globs.iter().any(|g| g.matches(path)) {
            return true;
        }
        if let Some(sp) = secondary_path {
            if rule.path_globs.iter().any(|g| g.matches(sp)) {
                return true;
            }
        }
        false
    }

    /// Evaluate one intercepted OS event at elapsed timestamp `now_ms`.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_at(
        &mut self,
        now_ms: f64,
        tid: i32,
        proc_name: &str,
        event: &str,
        path: &str,
        secondary_path: Option<&str>,
        is_write: bool,
    ) -> Decision {
        let primary_scope_ok = self.scenario.scope.matches(path, proc_name);
        let in_scope = primary_scope_ok
            || secondary_path
                .map(|sp| self.scenario.scope.matches(sp, proc_name))
                .unwrap_or(false);

        let runtime_event_allowed = self
            .filters
            .event_filter
            .as_ref()
            .map(|set| set.contains(event))
            .unwrap_or(true);
        let runtime_path_allowed = self
            .filters
            .path_filter
            .as_ref()
            .map(|g| g.matches(path) || secondary_path.map(|sp| g.matches(sp)).unwrap_or(false))
            .unwrap_or(true);

        // Track cache invalidation and recent writes regardless of active rule filters.
        let mut cold = false;
        if in_scope {
            self.update_state_machine(now_ms);
            match event {
                "File.Open" => {
                    if is_write {
                        self.warm_paths.remove(path);
                        self.recent_writes_ms.insert(path.to_string(), now_ms);
                    }
                    cold = !self.warm_paths.contains(path);
                }
                "Process.Create" => {
                    cold = !self.warm_paths.contains(path);
                }
                "File.Rename" | "File.Unlink" => {
                    cold = !self.warm_paths.contains(path);
                    self.warm_paths.remove(path);
                    if let Some(sp) = secondary_path {
                        self.warm_paths.remove(sp);
                    }
                }
                _ => {}
            }
        }

        let mut total_delay_ms = 0.0_f64;
        let mut total_queue_wait_ms = 0.0_f64;
        let mut inject_errno: Option<i32> = None;
        let mut matched_rules: Vec<String> = Vec::new();
        let mut cloud_state_out: Option<String> =
            self.latent.get("cloud").map(|r| r.current.clone());

        if in_scope && runtime_event_allowed && runtime_path_allowed {
            let state_opt = self.scenario.states.get(&self.state_name).cloned();
            if let Some(cur_state) = state_opt {
                let state_mult = cur_state.delay_multiplier;
                for rule in &cur_state.rules {
                    if !rule.events.is_empty() && !rule.events.contains(event) {
                        continue;
                    }
                    if !Self::matches_extensions(&rule.extensions, path)
                        && !secondary_path
                            .map(|sp| Self::matches_extensions(&rule.extensions, sp))
                            .unwrap_or(false)
                    {
                        continue;
                    }
                    if !Self::matches_path_globs(rule, path, secondary_path) {
                        continue;
                    }
                    match rule.novelty {
                        NoveltyFilter::Any => {}
                        NoveltyFilter::Cold if !cold => continue,
                        NoveltyFilter::Warm if cold => continue,
                        _ => {}
                    }
                    if let Some(win_sec) = rule.only_after_recent_write_sec {
                        let recent =
                            self.is_recently_written(path, secondary_path, now_ms, win_sec);
                        let is_temp = rule.match_temp_paths
                            && (path.contains(".tmp")
                                || path.contains(".lock")
                                || secondary_path
                                    .map(|sp| sp.contains(".tmp") || sp.contains(".lock"))
                                    .unwrap_or(false));
                        if !recent && !is_temp {
                            continue;
                        }
                    }

                    let mut rule_service_ms = 0.0_f64;
                    let mut rule_queue_name: Option<String> = None;
                    let mut rule_errno: Option<i32> = None;

                    if let Some(ref d) = rule.delay {
                        let raw = if let Some(fixed) = d.fixed_ms {
                            fixed
                        } else {
                            self.rng.lognormal_ms(d.median_ms, d.p99_ms)
                        };
                        let correlated = if let Some(corr) = d.dir_correlation {
                            let dir = Path::new(path)
                                .parent()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let key = (rule.id, dir);
                            let val = if let Some(&prev) = self.dir_last_ms.get(&key) {
                                corr * prev + (1.0 - corr) * raw
                            } else {
                                raw
                            };
                            self.dir_last_ms.insert(key, val);
                            val
                        } else {
                            raw
                        };
                        let novelty_mult = if cold {
                            1.0
                        } else {
                            d.warm_multiplier.unwrap_or(1.0)
                        };
                        let s_mult = if d.scale_by_state.unwrap_or(true) {
                            state_mult
                        } else {
                            1.0
                        };
                        rule_service_ms += correlated * novelty_mult * s_mult;
                        rule_queue_name = d.queue.clone();
                    }

                    if let Some(ref ct) = rule.cloud_tail {
                        let (eff_prob, eff_ms, lat_mult) =
                            if let Some((cur_lat, lmult, lprob, lms)) =
                                self.advance_latent_variable(&ct.variable, now_ms)
                            {
                                if ct.variable == "cloud" {
                                    cloud_state_out = Some(cur_lat);
                                }
                                (
                                    lprob.unwrap_or(ct.probability),
                                    lms.unwrap_or(ct.extra_ms),
                                    lmult,
                                )
                            } else {
                                (ct.probability, ct.extra_ms, 1.0)
                            };
                        let eligible = !ct.only_cold || cold;
                        if eligible && eff_prob > 0.0 && self.rng.next_f64() < eff_prob {
                            let n_mult = if cold {
                                1.0
                            } else {
                                ct.warm_multiplier.unwrap_or(1.0)
                            };
                            rule_service_ms += eff_ms * n_mult * lat_mult * state_mult;
                        }
                    }

                    if let Some(errno) = rule.fault_errno {
                        let match_idx = self.rule_match_counts.entry(rule.id).or_insert(0);
                        *match_idx += 1;
                        let cur_rule_match = *match_idx;

                        self.global_fault_match_index += 1;
                        let cur_global_match = self.global_fault_match_index;

                        let fired_so_far = *self.rule_fire_counts.get(&rule.id).unwrap_or(&0);
                        let under_cap = rule
                            .fault_max_fires
                            .map(|cap| fired_so_far < cap)
                            .unwrap_or(true);
                        let rule_index_ok = rule
                            .fault_when_match_index
                            .map(|idx| idx == cur_rule_match)
                            .unwrap_or(true);
                        let global_index_ok = self
                            .filters
                            .fault_index
                            .map(|idx| idx == cur_global_match)
                            .unwrap_or(true);

                        if under_cap && rule_index_ok && global_index_ok {
                            let roll = self.rng.next_f64();
                            if roll < rule.fault_probability {
                                rule_errno = Some(errno);
                                *self.rule_fire_counts.entry(rule.id).or_insert(0) += 1;
                            }
                        }
                    }

                    let (rule_total_ms, rule_q_ms) = if let Some(ref qname) = rule_queue_name {
                        self.schedule_on_queue(qname, now_ms + total_delay_ms, rule_service_ms)
                    } else {
                        (rule_service_ms, 0.0)
                    };

                    if rule_total_ms > 0.0 || rule_errno.is_some() {
                        total_delay_ms += rule_total_ms;
                        total_queue_wait_ms += rule_q_ms;
                        if inject_errno.is_none() {
                            inject_errno = rule_errno;
                        }
                        matched_rules.push(rule.name.clone());
                        let rb = self.by_rule.entry(rule.name.clone()).or_default();
                        rb.calls += 1;
                        if cold {
                            rb.cold_calls += 1;
                        }
                        rb.injected_ms += rule_total_ms;
                        rb.queue_wait_ms += rule_q_ms;
                        if rule_errno.is_some() {
                            rb.injected_errors += 1;
                        }
                    }
                }
            }
        }

        // Update warm cache after rule evaluation so first read/exec is cold and subsequent ones are warm.
        if in_scope {
            match event {
                "File.Open" if !is_write => {
                    self.warm_paths.insert(path.to_string());
                }
                "Process.Create" => {
                    self.warm_paths.insert(path.to_string());
                }
                _ => {}
            }
        }

        let report_path = secondary_path.unwrap_or(path);
        let subsys = self.classify_subsystem_with_rules(event, report_path);
        let update = |b: &mut BucketStats| {
            b.calls += 1;
            if cold {
                b.cold_calls += 1;
            }
            b.injected_ms += total_delay_ms;
            b.queue_wait_ms += total_queue_wait_ms;
            if inject_errno.is_some() {
                b.injected_errors += 1;
            }
        };
        update(self.by_event.entry(event.to_string()).or_default());
        update(self.by_subsystem.entry(subsys.clone()).or_default());
        if !report_path.is_empty() {
            update(self.by_path.entry(report_path.to_string()).or_default());
        }

        let rec = TraceRecord {
            t_ms: now_ms,
            tid,
            process: proc_name.to_string(),
            event: event.to_string(),
            subsystem: subsys,
            path: report_path.to_string(),
            cold,
            state: self.state_name.clone(),
            cloud_state: cloud_state_out.clone(),
            injected_ms: total_delay_ms,
            duration_us: None,
            queue_wait_ms: total_queue_wait_ms,
            injected_errno: inject_errno,
            matched_rules: matched_rules.clone(),
        };
        let mut wrote_now = false;
        if !self.defer_trace_write {
            if let Some(ref mut w) = self.trace_writer {
                let _ = serde_json::to_writer(&mut *w, &rec);
                let _ = w.write_all(b"\n");
            }
            wrote_now = true;
        }
        let record_idx = self.records.len();
        self.records.push(rec);
        self.written_records.push(wrote_now);

        Decision {
            delay: Duration::from_secs_f64((total_delay_ms / 1000.0).max(0.0)),
            injected_ms: total_delay_ms,
            queue_wait_ms: total_queue_wait_ms,
            inject_errno,
            cold,
            state: self.state_name.clone(),
            cloud_state: cloud_state_out,
            matched_rules,
            record_idx,
        }
    }

    pub fn build_report(&mut self, wall_ms: f64) -> serde_json::Value {
        if let Some(ref mut w) = self.trace_writer {
            for (idx, rec) in self.records.iter().enumerate() {
                if !self.written_records.get(idx).copied().unwrap_or(true) {
                    let _ = serde_json::to_writer(&mut *w, rec);
                    let _ = w.write_all(b"\n");
                    if let Some(slot) = self.written_records.get_mut(idx) {
                        *slot = true;
                    }
                }
            }
            let _ = w.flush();
        }
        let mut subsys_vec: Vec<(&String, &BucketStats)> = self.by_subsystem.iter().collect();
        subsys_vec.sort_by(|a, b| {
            b.1.injected_ms
                .total_cmp(&a.1.injected_ms)
                .then_with(|| b.1.calls.cmp(&a.1.calls))
        });

        let mut path_vec: Vec<(&String, &BucketStats)> = self.by_path.iter().collect();
        path_vec.sort_by(|a, b| {
            b.1.injected_ms
                .total_cmp(&a.1.injected_ms)
                .then_with(|| b.1.calls.cmp(&a.1.calls))
        });

        let total_injected_ms: f64 = self.by_event.values().map(|b| b.injected_ms).sum();
        let total_queue_ms: f64 = self.by_event.values().map(|b| b.queue_wait_ms).sum();
        let total_errors: u64 = self.by_event.values().map(|b| b.injected_errors).sum();

        let latent_summary: BTreeMap<String, serde_json::Value> = self
            .latent
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    serde_json::json!({
                        "final_state": v.current,
                        "transitions": v.transitions,
                    }),
                )
            })
            .collect();

        serde_json::json!({
            "profile": self.scenario.names.join("+"),
            "scenarios": self.scenario.names,
            "seed": self.scenario.seed,
            "wall_ms": (wall_ms * 100.0).round() / 100.0,
            "total_injected_ms": (total_injected_ms * 100.0).round() / 100.0,
            "total_queue_wait_ms": (total_queue_ms * 100.0).round() / 100.0,
            "total_injected_errors": total_errors,
            "scan_burst_transitions": self.state_transitions,
            "final_state": self.state_name,
            "latent_variables": latent_summary,
            "by_event": self.by_event,
            "by_rule": self.by_rule,
            "by_subsystem": subsys_vec.iter().map(|(k, v)| serde_json::json!({
                "subsystem": k,
                "calls": v.calls,
                "cold_calls": v.cold_calls,
                "injected_ms": (v.injected_ms * 100.0).round() / 100.0,
                "queue_wait_ms": (v.queue_wait_ms * 100.0).round() / 100.0,
                "injected_errors": v.injected_errors,
            })).collect::<Vec<_>>(),
            "top_paths": path_vec.iter().take(25).map(|(k, v)| serde_json::json!({
                "path": k,
                "calls": v.calls,
                "cold_calls": v.cold_calls,
                "injected_ms": (v.injected_ms * 100.0).round() / 100.0,
                "injected_errors": v.injected_errors,
            })).collect::<Vec<_>>(),
            "diagnostics": analyze_records(&self.records, &AnalyzeOptions::default()),
        })
    }

    pub fn write_report(&mut self, report_path: Option<&str>, wall_ms: f64) {
        self.write_report_with_options(report_path, wall_ms, false);
    }

    pub fn write_report_with_options(
        &mut self,
        report_path: Option<&str>,
        wall_ms: f64,
        json_to_stderr: bool,
    ) {
        let summary = self.build_report(wall_ms);
        if let Some(p) = report_path {
            std::fs::write(p, serde_json::to_string_pretty(&summary).unwrap())
                .expect("failed to write report");
        }
        if json_to_stderr {
            eprintln!("{}", serde_json::to_string_pretty(&summary).unwrap());
        } else {
            let diag = analyze_records(&self.records, &AnalyzeOptions::default());
            eprint!("{}", format_human_summary(&diag, Some(wall_ms)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EndpointScenario, builtin_profile};
    use std::path::PathBuf;

    #[test]
    fn deterministic_prng_replay_across_runs() {
        let sc1 =
            CompiledScenario::compose(&[builtin_profile("enterprise-heavy").unwrap()], Some(47291))
                .unwrap();
        let sc2 =
            CompiledScenario::compose(&[builtin_profile("enterprise-heavy").unwrap()], Some(47291))
                .unwrap();
        let mut e1 = Engine::new(sc1, RuntimeFilters::default(), None);
        let mut e2 = Engine::new(sc2, RuntimeFilters::default(), None);

        let events = [
            (0.0, "File.Open", "/tmp/work/config.toml", false),
            (2.0, "File.Stat", "/tmp/work/SKILL.md", false),
            (5.0, "Process.Create", "/usr/bin/git", false),
            (10.0, "File.Open", "/tmp/work/config.toml", true),
            (15.0, "File.Open", "/tmp/work/config.toml", false),
            (20.0, "Network.Connect", "", false),
        ];
        for (ts, ev, p, wr) in events {
            let d1 = e1.decide_at(ts, 1, "app", ev, p, None, wr);
            let d2 = e2.decide_at(ts, 1, "app", ev, p, None, wr);
            assert_eq!(d1.injected_ms.to_bits(), d2.injected_ms.to_bits());
            assert_eq!(d1.queue_wait_ms.to_bits(), d2.queue_wait_ms.to_bits());
            assert_eq!(d1.inject_errno, d2.inject_errno);
            assert_eq!(d1.cold, d2.cold);
            assert_eq!(d1.state, d2.state);
        }
    }

    #[test]
    fn yaml_parsing_and_additive_composition() {
        let yaml_a = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: layer-a
spec:
  seed: 101
  queues:
    scanner:
      workers: 2
  states:
    normal:
      delayMultiplier: 1.0
      rules:
        - name: open-fixed
          events: [File.Open]
          extensions: [.toml]
          delay:
            fixedMs: 10.0
            queue: scanner
"#;
        let yaml_b = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: layer-b
spec:
  states:
    normal:
      rules:
        - name: open-extra-av
          events: [File.Open]
          extensions: [.toml]
          delay:
            fixedMs: 7.5
        - name: rename-fault
          events: [File.Rename]
          onlyAfterRecentWriteSec: 5.0
          fault:
            errno: EACCES
            probability: 1.0
"#;
        let a = EndpointScenario::from_yaml_str(yaml_a).expect("parse layer-a");
        let b = EndpointScenario::from_yaml_str(yaml_b).expect("parse layer-b");
        let composed = CompiledScenario::compose(&[a, b], None).expect("compose");
        assert_eq!(composed.names, vec!["layer-a", "layer-b"]);
        assert_eq!(composed.seed, 101);

        let mut engine = Engine::new(composed, RuntimeFilters::default(), None);
        let d_open = engine.decide_at(
            0.0,
            1,
            "app",
            "File.Open",
            "/home/u/.app/config.toml",
            None,
            true,
        );
        // Additive composition: 10.0 ms from layer-a + 7.5 ms from layer-b = 17.5 ms
        assert!(
            (d_open.injected_ms - 17.5).abs() < 1e-6,
            "got {}",
            d_open.injected_ms
        );
        assert_eq!(d_open.matched_rules, vec!["open-fixed", "open-extra-av"]);

        let d_ren = engine.decide_at(
            50.0,
            1,
            "app",
            "File.Rename",
            "/home/u/.app/config.toml",
            Some("/home/u/.app/config.toml"),
            true,
        );
        assert_eq!(d_ren.inject_errno, Some(libc::EACCES));
    }

    #[test]
    fn queue_backlog_accumulates_under_bursts() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: queue-burst-test
spec:
  queues:
    scanner:
      workers: 2
  states:
    normal:
      delayMultiplier: 1.0
      rules:
        - name: fixed-open
          events: [File.Open]
          delay:
            fixedMs: 20.0
            queue: scanner
      transitions:
        - to: scan_burst
          eventCountInWindow:
            count: 3
            windowSec: 2.0
    scan_burst:
      delayMultiplier: 2.0
      transitions:
        - to: normal
          afterSec: 4.0
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(1))
                .unwrap();
        let mut engine = Engine::new(sc, RuntimeFilters::default(), None);

        // 2 workers: first 2 concurrent opens at t=0 have 0 queue wait.
        let d1 = engine.decide_at(0.0, 1, "app", "File.Open", "/a/1", None, false);
        let d2 = engine.decide_at(0.0, 2, "app", "File.Open", "/a/2", None, false);
        // 3rd concurrent open at t=0 waits 20 ms for a worker to free up.
        let d3 = engine.decide_at(0.0, 3, "app", "File.Open", "/a/3", None, false);
        // 4th open trips count > 3 into scan_burst (2x multiplier => 40 ms service) plus 20 ms queue wait.
        let d4 = engine.decide_at(0.0, 4, "app", "File.Open", "/a/4", None, false);

        assert_eq!(d1.queue_wait_ms, 0.0);
        assert_eq!(d2.queue_wait_ms, 0.0);
        assert!((d3.queue_wait_ms - 20.0).abs() < 1e-6);
        assert_eq!(d4.state, "scan_burst");
        assert!((d4.queue_wait_ms - 20.0).abs() < 1e-6);
        assert!((d4.injected_ms - 60.0).abs() < 1e-6);
        assert_eq!(engine.state_transitions(), 1);

        // After 4 seconds, scan_burst transitions back to normal.
        let d5 = engine.decide_at(4500.0, 1, "app", "File.Open", "/a/5", None, false);
        assert_eq!(d5.state, "normal");
        assert!((d5.injected_ms - 20.0).abs() < 1e-6);
    }

    #[test]
    fn novelty_cache_invalidates_on_write() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: novelty-test
spec:
  states:
    normal:
      rules:
        - name: open-scan
          events: [File.Open]
          delay:
            fixedMs: 10.0
            warmMultiplier: 0.1
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(7))
                .unwrap();
        let mut engine = Engine::new(sc, RuntimeFilters::default(), None);

        let p = "/workspace/app.toml";
        let d_cold = engine.decide_at(0.0, 1, "app", "File.Open", p, None, false);
        assert!(d_cold.cold);
        assert!((d_cold.injected_ms - 10.0).abs() < 1e-6);
        assert!(engine.is_warm(p));

        let d_warm = engine.decide_at(50.0, 1, "app", "File.Open", p, None, false);
        assert!(!d_warm.cold);
        assert!((d_warm.injected_ms - 1.0).abs() < 1e-6);

        // Write open invalidates warm cache.
        let d_write = engine.decide_at(100.0, 1, "app", "File.Open", p, None, true);
        assert!(d_write.cold);
        assert!(!engine.is_warm(p));

        // Next read after write must be cold again.
        let d_after = engine.decide_at(150.0, 1, "app", "File.Open", p, None, false);
        assert!(d_after.cold);
        assert!((d_after.injected_ms - 10.0).abs() < 1e-6);
    }

    #[test]
    fn eacces_and_ebusy_fault_rules_fire_only_after_recent_write() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: av-lock-test
spec:
  states:
    normal:
      rules:
        - name: rename-eacces
          events: [File.Rename]
          onlyAfterRecentWriteSec: 5.0
          fault:
            errno: EACCES
            probability: 1.0
        - name: unlink-ebusy
          events: [File.Unlink]
          onlyAfterRecentWriteSec: 5.0
          fault:
            errno: EBUSY
            probability: 1.0
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(42))
                .unwrap();
        let mut engine = Engine::new(sc, RuntimeFilters::default(), None);

        // Rename of a file not recently written must not fire.
        let d_no = engine.decide_at(
            100.0,
            1,
            "app",
            "File.Rename",
            "/tmp/never-written",
            Some("/tmp/dst"),
            true,
        );
        assert_eq!(d_no.inject_errno, None);

        // Write a temp file, then rename it within 5s -> EACCES fires.
        engine.decide_at(
            200.0,
            1,
            "app",
            "File.Open",
            "/tmp/config.toml.new",
            None,
            true,
        );
        let d_yes = engine.decide_at(
            300.0,
            1,
            "app",
            "File.Rename",
            "/tmp/config.toml.new",
            Some("/tmp/config.toml"),
            true,
        );
        assert_eq!(d_yes.inject_errno, Some(libc::EACCES));

        // After > 5s, recent write window expires -> does not fire.
        let d_expired = engine.decide_at(
            6000.0,
            1,
            "app",
            "File.Rename",
            "/tmp/config.toml.new",
            Some("/tmp/config.toml"),
            true,
        );
        assert_eq!(d_expired.inject_errno, None);

        // Unlink after recent write -> EBUSY fires.
        engine.decide_at(6100.0, 1, "app", "File.Open", "/tmp/stale.lock", None, true);
        let d_unlink = engine.decide_at(
            6200.0,
            1,
            "app",
            "File.Unlink",
            "/tmp/stale.lock",
            None,
            true,
        );
        assert_eq!(d_unlink.inject_errno, Some(libc::EBUSY));
    }

    #[test]
    fn latent_cloud_variable_transitions_and_adds_tail_delay() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: cloud-test
spec:
  latentVariables:
    cloud:
      initial: healthy
      states:
        healthy:
          delayMultiplier: 1.0
          tailProbability: 0.0
          tailExtraMs: 0.0
          transitions:
            - to: degraded
              afterEvents: 2
        degraded:
          delayMultiplier: 1.0
          tailProbability: 1.0
          tailExtraMs: 500.0
          transitions:
            - to: unavailable
              afterEvents: 2
        unavailable:
          delayMultiplier: 1.0
          tailProbability: 1.0
          tailExtraMs: 1200.0
  states:
    normal:
      rules:
        - name: proc-cloud
          events: [Process.Create]
          delay:
            fixedMs: 10.0
          cloudTail:
            variable: cloud
            probability: 0.0
            extraMs: 0.0
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(99))
                .unwrap();
        let mut engine = Engine::new(sc, RuntimeFilters::default(), None);

        let d1 = engine.decide_at(0.0, 1, "app", "Process.Create", "/bin/a", None, false);
        assert_eq!(d1.cloud_state.as_deref(), Some("healthy"));
        assert!((d1.injected_ms - 10.0).abs() < 1e-6);

        let d2 = engine.decide_at(100.0, 1, "app", "Process.Create", "/bin/b", None, false);
        assert_eq!(d2.cloud_state.as_deref(), Some("degraded"));
        assert!((d2.injected_ms - 510.0).abs() < 1e-6);

        let d3 = engine.decide_at(200.0, 1, "app", "Process.Create", "/bin/c", None, false);
        assert_eq!(d3.cloud_state.as_deref(), Some("degraded"));
        assert!((d3.injected_ms - 510.0).abs() < 1e-6);

        let d4 = engine.decide_at(300.0, 1, "app", "Process.Create", "/bin/d", None, false);
        assert_eq!(d4.cloud_state.as_deref(), Some("unavailable"));
        assert!((d4.injected_ms - 1210.0).abs() < 1e-6);
    }

    #[test]
    fn shipped_yaml_scenarios_parse_and_compose() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios");
        let files = [
            "realtime-file-inspection.yaml",
            "app-control.yaml",
            "enterprise-heavy.yaml",
            "av-rename-lock.yaml",
        ];
        let mut loaded = Vec::new();
        for f in files {
            let p = dir.join(f);
            let sc = EndpointScenario::from_yaml_file(&p)
                .unwrap_or_else(|e| panic!("failed to parse {}: {e}", p.display()));
            loaded.push(sc);
        }
        // Compose realtime-file-inspection + app-control + av-rename-lock together.
        let composed = CompiledScenario::compose(
            &[loaded[0].clone(), loaded[1].clone(), loaded[3].clone()],
            Some(47291),
        )
        .expect("compose 3 scenarios");
        assert_eq!(composed.names.len(), 3);
        let mut engine = Engine::new(composed, RuntimeFilters::default(), None);
        let d_open = engine.decide_at(0.0, 1, "app", "File.Open", "/tmp/test.toml", None, true);
        assert!(d_open.injected_ms > 0.0);
        let d_exec = engine.decide_at(
            10.0,
            1,
            "app",
            "Process.Create",
            "/usr/bin/git",
            None,
            false,
        );
        assert!(d_exec.injected_ms > 0.0);
    }

    #[test]
    fn scope_include_exclude_paths_and_processes() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: scope-test
spec:
  scope:
    includePaths:
      - /work/**
    excludePaths:
      - /work/ignored/**
    includeProcesses:
      - app*
    excludeProcesses:
      - app-helper
  states:
    normal:
      rules:
        - name: fixed
          events: [File.Open]
          delay:
            fixedMs: 12.0
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(1))
                .unwrap();
        let mut engine = Engine::new(sc, RuntimeFilters::default(), None);

        let d_in = engine.decide_at(0.0, 1, "app", "File.Open", "/work/src/a.rs", None, false);
        assert!((d_in.injected_ms - 12.0).abs() < 1e-6);

        let d_excl_path = engine.decide_at(
            1.0,
            1,
            "app",
            "File.Open",
            "/work/ignored/b.rs",
            None,
            false,
        );
        assert_eq!(d_excl_path.injected_ms, 0.0);

        let d_other_path = engine.decide_at(2.0, 1, "app", "File.Open", "/etc/hosts", None, false);
        assert_eq!(d_other_path.injected_ms, 0.0);

        let d_excl_proc = engine.decide_at(
            3.0,
            1,
            "app-helper",
            "File.Open",
            "/work/src/c.rs",
            None,
            false,
        );
        assert_eq!(d_excl_proc.injected_ms, 0.0);

        let d_other_proc = engine.decide_at(
            4.0,
            1,
            "python3",
            "File.Open",
            "/work/src/d.rs",
            None,
            false,
        );
        assert_eq!(d_other_proc.injected_ms, 0.0);
    }

    #[test]
    fn runtime_shrink_filters_isolate_single_fault_index() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: shrink-filter-test
spec:
  states:
    normal:
      rules:
        - name: rename-eacces
          events: [File.Rename]
          onlyAfterRecentWriteSec: 5.0
          fault:
            errno: EACCES
            probability: 1.0
"#;
        let sc =
            CompiledScenario::compose(&[EndpointScenario::from_yaml_str(yaml).unwrap()], Some(1))
                .unwrap();
        let filters = RuntimeFilters {
            event_filter: Some(HashSet::from(["File.Rename".to_string()])),
            path_filter: Some(crate::glob::GlobPattern::new("**/config.toml*")),
            fault_index: Some(2),
        };
        let mut engine = Engine::new(sc, filters, None);

        engine.decide_at(
            0.0,
            1,
            "app",
            "File.Open",
            "/h/.config.toml.tmp1",
            None,
            true,
        );
        let d1 = engine.decide_at(
            10.0,
            1,
            "app",
            "File.Rename",
            "/h/.config.toml.tmp1",
            Some("/h/config.toml"),
            true,
        );
        assert_eq!(d1.inject_errno, None, "fault_index=2 skips first match");

        engine.decide_at(
            20.0,
            1,
            "app",
            "File.Open",
            "/h/.config.toml.tmp2",
            None,
            true,
        );
        let d2 = engine.decide_at(
            30.0,
            1,
            "app",
            "File.Rename",
            "/h/.config.toml.tmp2",
            Some("/h/config.toml"),
            true,
        );
        assert_eq!(
            d2.inject_errno,
            Some(libc::EACCES),
            "fault_index=2 fires on second match"
        );
    }

    #[test]
    fn yaml_subsystem_rules_override_generic_classifier() {
        let yaml = r#"
apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: custom-subsystems
spec:
  subsystems:
    - name: myapp/plugins
      pathContains: ["my-plugins"]
  states:
    normal:
      rules: []
"#;
        let sc = EndpointScenario::from_yaml_str(yaml).expect("parse yaml");
        let compiled = CompiledScenario::compose(&[sc], Some(42)).expect("compose");
        let eng = Engine::new(compiled, RuntimeFilters::default(), None);
        assert_eq!(
            eng.classify_subsystem_with_rules("File.Open", "/work/my-plugins/foo.toml"),
            "myapp/plugins"
        );
        assert_eq!(
            eng.classify_subsystem_with_rules("File.Open", "/work/state.sqlite"),
            "db/sqlite"
        );
        assert_eq!(
            eng.classify_subsystem_with_rules("File.Open", "/etc/ssl/ca-bundle.pem"),
            "tls/certs"
        );
    }
}
