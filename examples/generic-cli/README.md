# Generic CLI Profiling Example

Profile any Linux CLI binary (such as `rg`, `git`, or `epem` itself) with `strace`, normalize the trace to JSONL, gate regressions against a baseline, and emit SARIF 2.1.0 annotations for GitHub Code Scanning.

## Usage

```bash
# Profile `epem --version` (or pass any command, e.g. `rg --version`)
./examples/generic-cli/profile-cli.sh epem --version
```

The script writes:
- `trace.strace` — raw `strace -f -T -tt` capture
- `trace.jsonl` — normalized `epem` JSONL trace (ready for `perfgate-rs critical-path`)
- `report.json` — `epem analyze --json` report (can be saved as `baseline.json` for PR gating)
- `epem.sarif` — SARIF 2.1.0 report for CI code scanning
