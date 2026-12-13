# epem — Enterprise Endpoint Interference Emulator

Deterministic endpoint-interference emulator and trace analyzer for application developers (the local-endpoint analogue of Linux `netem`).

`epem` intercepts local OS interactions that enterprise security and management software commonly sits near — file opens, metadata stats, renames, unlinks, child process creation, and network connects — applies reproducible, stateful, composable interference models, and diagnoses AV-amplified syscall waste in one zero-bloat Rust binary:

- Seeded PRNG (`--seed`) for deterministic replay
- Extension, path-glob, and custom `subsystems` rules (`epem.dev/v1alpha1` `EndpointScenario` YAML)
- Cold vs. warm file-novelty scan cache (invalidated on write)
- Directory-correlated lognormal latency
- Multi-worker scan queues and `Normal -> ScanBurst -> Normal` state machines
- Latent `cloud` reputation tail delays on newly created processes
- Transient `EACCES`/`EBUSY` fault injection on `rename`/`unlink` after recent writes
- Structured JSONL syscall traces, concise default human summaries, and `epem analyze` diagnostics (`stat`→`open` double-scans, duplicate opens/config/SQLite/TLS reloads, duplicate spawns with `execvp` PATH-walk collapse, and deduplicated recoverable latency)

## Build and Test

```bash
cargo test --release
cargo build --release
```

## Quick Start (Linux `ptrace` Backend)

```bash
# Observe baseline syscalls with zero injected latency (prints concise summary to stderr)
./target/release/epem --profile observe --seed 47291 --report observe.json -- <command> [args...]

# Compose YAML scenarios additively and emit a JSONL trace
./target/release/epem \
  --scenario scenarios/realtime-file-inspection.yaml \
  --scenario scenarios/app-control.yaml \
  --seed 47291 \
  --report enterprise.json \
  --trace enterprise.jsonl \
  -- <command> [args...]

# Diagnose an existing JSONL trace offline (add --json for machine-readable output)
./target/release/epem analyze enterprise.jsonl
```

Pass `--json-report` to print the full JSON report (including embedded `diagnostics`) to stderr instead of the concise summary.

## Scenarios & Custom Subsystems

- `scenarios/realtime-file-inspection.yaml` — cold/warm real-time file open scanning with directory correlation and scan-burst queue
- `scenarios/app-control.yaml` — executable/DLL verification and cloud-reputation latency model
- `scenarios/enterprise-heavy.yaml` — combined heavy enterprise laptop interference profile
- `scenarios/av-rename-lock.yaml` — transient `EACCES` fault injection on atomic renames after recent writes

Define app-specific subsystem buckets in any YAML scenario via `spec.subsystems` (see `examples/codex/subsystems-codex.yaml`).

## Examples & Playbook

- `examples/codex/` — Codex subsystem rules (`subsystems-codex.yaml`) and Hegel-style property fuzzing/shrinking harness (`epem_fuzz.py`).
- `docs/ENDPOINT_PERF_PLAYBOOK.md` — Six recurring AV-amplified startup anti-patterns and four anti-false-positive verification guardrails.
- `DESIGN_WINDOWS.md` — Tier 1 (user-mode wrappers) and Tier 2 (test-only Windows minifilter with `FLT_PREOP_PENDING` + `FltCbdq`) architecture and Defender Performance Analyzer calibration guidance.
