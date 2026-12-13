# Changelog

All notable changes to `epem` are documented in this file.

## [0.1.0] - 2026-12-13

### Added
- Deterministic Linux `ptrace` endpoint-interference emulator with composable `epem.dev/v1alpha1` YAML scenarios, seeded PRNG, cold/warm novelty cache, directory-correlated lognormal latency, multi-worker scan queues, `Normal -> ScanBurst -> Normal` state machines, latent `cloud` reputation tails, and transient `EACCES`/`EBUSY` fault injection.
- Multi-format offline trace analyzer (`epem analyze`) supporting `epem` JSONL, Linux `strace -f -T -tt` (including `[pid N]`, C octal/hex escapes, `<unfinished>`/`<resumed>` validation, and `execvp` `ENOENT` PATH-walk collapse), and Windows Process Monitor (Procmon) RFC-4180 CSV exports.
- Deterministic CI regression gating (`--baseline`, `--fail-on-regression`) using untruncated anomaly counts rather than noisy wall-clock milliseconds.
- SARIF 2.1.0 output (`--sarif`) with `EPEM001`–`EPEM004` rules, `region.startLine`, and normalized relative POSIX artifact URIs.
- Cross-platform compilation for `epem analyze` (Linux-only `ptrace` code gated behind `#[cfg(target_os = "linux")]`), `--version` / `-V`, dedicated `epem analyze --help`, and documented exit codes (`0`, `1`, `2`).
