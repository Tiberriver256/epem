# epem — Enterprise Endpoint Interference Emulator

Deterministic endpoint-interference emulator for application developers (the local-endpoint analogue of Linux `netem`).

`epem` intercepts local OS interactions that enterprise security and management software commonly sits near — file opens, metadata stats, renames, unlinks, child process creation, and network connects — and applies reproducible, stateful, composable interference models:

- Seeded PRNG (`--seed`) for deterministic replay
- Extension and path-glob cost tiers (`epem.dev/v1alpha1` `EndpointScenario` YAML)
- Cold vs. warm file-novelty scan cache (invalidated on write)
- Directory-correlated lognormal latency
- Multi-worker scan queues and `Normal -> ScanBurst -> Normal` state machines
- Latent `cloud` reputation tail delays on newly created processes
- Transient `EACCES`/`EBUSY` fault injection on `rename`/`unlink` after recent writes
- Structured JSONL syscall traces and subsystem latency attribution reports

## Build and Test

```bash
cargo test --release
cargo build --release
```

## Quick Start (Linux `ptrace` Backend)

```bash
# Observe baseline syscalls with zero injected latency
./target/release/epem --profile observe --seed 47291 --report observe.json -- <command> [args...]

# Compose YAML scenarios additively
./target/release/epem \
  --scenario scenarios/realtime-file-inspection.yaml \
  --scenario scenarios/app-control.yaml \
  --seed 47291 \
  --report enterprise.json \
  --trace enterprise.jsonl \
  -- <command> [args...]
```

## Scenarios

- `scenarios/realtime-file-inspection.yaml` — cold/warm real-time file open scanning with directory correlation and scan-burst queue
- `scenarios/app-control.yaml` — executable/DLL verification and cloud-reputation latency model
- `scenarios/enterprise-heavy.yaml` — combined heavy enterprise laptop interference profile
- `scenarios/av-rename-lock.yaml` — transient `EACCES` fault injection on atomic renames after recent writes

## Property Fuzzing and Shrinking

`epem_fuzz.py` sweeps randomized seeds and fault schedules and shrinks failing runs to a single deterministic replay command.

## Windows Architecture

See [DESIGN_WINDOWS.md](DESIGN_WINDOWS.md) for Tier 1 (user-mode wrappers) and Tier 2 (test-only Windows minifilter with `FLT_PREOP_PENDING` + `FltCbdq`) architecture and Defender Performance Analyzer calibration guidance.
