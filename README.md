# epem

**Zero-bloat pure-Rust syscall profiler, multi-format trace analyzer, and deterministic CI regression gate for catching startup and I/O waste.**

`epem` analyzes real `strace` (Linux), Process Monitor CSV (Windows), and `epem` JSONL traces to pinpoint `stat`→`open` double-scans, duplicate file opens (configs, SQLite WALs, TLS cert bundles), and redundant child-process spawns—then fails PRs deterministically on net-new syscall counts (never noisy wall-clock milliseconds) with native SARIF 2.1.0 annotations. On Linux, it also ships a live `ptrace` endpoint-interference emulator for reproducing enterprise AV/EDR scan latency and transient rename/unlink locks.

## Install

```bash
cargo install --git https://github.com/Tiberriver256/epem
```

> `epem analyze` runs cross-platform on Linux, macOS, and Windows. Live `ptrace` interception is Linux-only.

## Quick Start

```bash
# Capture a trace of any Linux CLI and analyze it offline (auto-detects strace / Procmon CSV / JSONL)
strace -f -T -tt -o trace.strace -- my-cli --help
epem analyze trace.strace

# Normalize strace or Windows Procmon CSV to canonical JSONL for downstream tools
epem analyze trace.strace --emit-jsonl trace.jsonl --json > baseline.json

# Gate PRs on deterministic count regressions and emit SARIF 2.1.0
epem analyze pr-trace.strace --baseline baseline.json --fail-on-regression --sarif > epem.sarif
```

### Sample Output (Real `strace` Trace)

```text
epem analyze: events=846 | observed/emulated_ms=20.91ms (queue_wait=0.00ms)
  anomalies: 36 double-scans | 40 redundant opens (18 files) | 3 redundant spawns (3 executables)
  deduplicated recoverable (thread-time upper bound): 3.72ms
  top subsystem (thread-time upper bound): other/workspace (6.24ms, 29.9% of total, 233 calls)
  top duplicate open: .../codex_home/.tmp/.staging/marketplace-linux/checkout/config (3x duplicate_file_open, 1.37ms wasted)
  top duplicate spawn: getconf (2x spawns, 20 PATH retries, 0.32ms wasted)
```

### Reproducible Before/After Regression Proof

Comparing two real `strace -f -T -tt` startup captures (`app_server_init` baseline vs. `app_server_thread_start` candidate) with `--fail-on-regression`:

```bash
epem analyze app_server_init.strace --json > baseline.json
epem analyze app_server_thread_start.strace --baseline baseline.json --fail-on-regression
```

```text
epem analyze: events=1577 | observed/emulated_ms=58.98ms (queue_wait=0.00ms)
  anomalies: 72 double-scans | 98 redundant opens (60 files) | 5 redundant spawns (5 executables)
  deduplicated recoverable (thread-time upper bound): 6.76ms
  top duplicate open: /etc/codex/requirements.toml (12x config_reload, 0.24ms wasted)
  top duplicate spawn: tr (2x spawns, 0 PATH retries, 0.42ms wasted)
  baseline diff [REGRESSION]: double_scans=+36 | redundant_opens=+58 | duplicate_spawns=+2
  newly regressed executables: tr, wc
# exit code: 1 (deterministic count regression; immune to runner CPU/wall-clock noise)
```

## Drop-In PR CI Gate (GitHub Actions)

```yaml
name: Syscall Regression Gate
on: [pull_request]
permissions:
  contents: read
  security-events: write

jobs:
  epem-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - name: Install epem
        run: cargo install --git https://github.com/Tiberriver256/epem
      - name: Capture & gate startup syscalls
        run: |
          strace -f -T -tt -o pr.strace -- ./target/release/my-app --version
          epem analyze pr.strace \
            --baseline ci/epem-baseline.json \
            --fail-on-regression \
            --sarif > epem.sarif
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@ff0a06e83cb2de871e5a09832bc6a81e7276941f # v3.28.18
        with:
          sarif_file: epem.sarif
```

## How `epem` + `perfgate-rs` Fit Together

| Stage | Tool | Role |
| --- | --- | --- |
| 1. Capture & Normalize | **`epem`** | Intercepts syscalls (Linux `ptrace`) or ingests `strace` / Windows Procmon CSV and normalizes to canonical JSONL (`--emit-jsonl`). |
| 2. Syscall Waste Gate | **`epem analyze`** | Catches `stat`→`open` double-scans, duplicate opens, and redundant spawns; gates PRs on deterministic count deltas (`--baseline --fail-on-regression`) and emits SARIF 2.1.0 (`--sarif`). |
| 3. Critical-Path & Timing Budget | **[`perfgate-rs`](https://github.com/Tiberriver256/perfgate-rs)** | Consumes normalized JSONL traces (`perfgate critical-path`) and paired benchmark runs for statistical latency budgeting and critical-path flame/span analysis. |

## CLI Reference

### `epem analyze <trace_file> [options]`
- `--format <auto|epem|strace|procmon>` — Trace input format (default: `auto`)
- `--emit-jsonl <path>` — Write normalized `epem` JSONL trace for downstream tools
- `--baseline <report.json>` — Diff against a baseline `epem analyze --json` or `epem --report` JSON
- `--fail-on-regression` — Exit `1` if net-new deterministic count regressions > 0 (ignores wall-clock ms)
- `--sarif` — Emit SARIF 2.1.0 JSON (`EPEM001`–`EPEM004`) with relative POSIX URIs and `region.startLine`
- `--json` — Emit machine-readable `AnalysisReport` JSON (`schema_version: "1.0"`)
- `--window-ms <f64>`, `--top <N>`, `--include-system` — Tune double-scan window, ranking size, and OS path filtering
- `--help` / `-h`, `--version` / `-V` — Print help or version (`epem <version>`) and exit `0`

### Live Endpoint-Interference Emulator (Linux `ptrace`)

```bash
# Observe baseline syscalls with zero injected latency
epem --profile observe --seed 47291 --report observe.json -- my-cli [args...]

# Compose YAML interference scenarios additively and emit a JSONL trace
epem \
  --scenario scenarios/realtime-file-inspection.yaml \
  --scenario scenarios/app-control.yaml \
  --seed 47291 \
  --report enterprise.json \
  --trace enterprise.jsonl \
  -- my-cli [args...]
```

Pass `--json-report` to print the full JSON report (including embedded `diagnostics`) to stderr. Shipped scenarios live under `scenarios/` (`realtime-file-inspection.yaml`, `app-control.yaml`, `enterprise-heavy.yaml`, `av-rename-lock.yaml`).

### Exit Codes
- `0` — Success (or no net-new count regressions under `--fail-on-regression`)
- `1` — Regression gate failed under `epem analyze --fail-on-regression`
- `2` — CLI usage, invalid flag/argument, file I/O, or trace/baseline parse error

## Examples & Design Docs

- `examples/generic-cli/` — Profile any Linux CLI (`rg`, `git`, `epem`) with `strace` → `epem analyze --emit-jsonl --baseline --sarif`.
- `examples/codex/` — Optional Codex-specific subsystem rules (`subsystems-codex.yaml`) and property-based fuzzing/shrinking harness (`epem_fuzz.py`).
- `docs/ENDPOINT_PERF_PLAYBOOK.md` — Six recurring AV-amplified startup anti-patterns and four anti-false-positive verification guardrails.
- `DESIGN_WINDOWS.md` — Tier 1 (user-mode wrappers) and Tier 2 (test-only Windows minifilter) architecture and Defender Performance Analyzer calibration guidance.

## Scope, Non-Goals & Maintenance Policy

- **Tier 1 (Active):** `epem analyze` multi-format ingestion (`epem` JSONL, Linux `strace`, Windows Procmon CSV), `--emit-jsonl`, deterministic `--baseline` / `--fail-on-regression` gating, SARIF 2.1.0 output, and zero-bloat Rust dependency hygiene.
- **Tier 2 (Stable / Best-Effort):** Linux `ptrace` live interference emulator (`scenarios/*.yaml`), optional Codex example harness, and Windows minifilter design documentation.
- **Non-Goals:** Kernel-mode driver distribution, heuristic wall-clock AV penalty multipliers, or speculative `futex` lock-cycle guessing. All offline measurements stay strictly empirical.

## License

MIT
