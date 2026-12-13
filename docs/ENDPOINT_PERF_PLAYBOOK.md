# Endpoint Performance Playbook (Lessons from Live Audits)

This playbook distills the recurring startup anti-patterns and verification guardrails learned while auditing real Rust/CLI/daemon codebases under `epem` and live `strace` traces.

## 1. Six Startup Anti-Patterns Amplified by Enterprise AV

1. **`stat()`-then-`open()` Double-Scans**
   - Calling `Path::exists()` / `metadata()` right before `File::open()` triggers two `IRP_MJ_CREATE` minifilter traversals per file on Windows Defender.
   - **Fix:** Open directly and handle `ErrorKind::NotFound` (or inspect `File::metadata()` on the open handle).
   - **Verify:** `epem analyze trace.jsonl` → `double_scan_count` drops to 0 on your app paths.

2. **Repeated TLS Root-Cert Bundle Reloads**
   - Constructing multiple HTTP clients (`reqwest::Client::builder()`) during startup re-reads `SSL_CERT_FILE` / corporate PEM bundles on every client build (observed 8× in a single CLI startup).
   - **Fix:** Share one process-wide `Client` or cached root-cert store (`OnceLock`).
   - **Verify:** `epem analyze trace.jsonl` → `tls_cert_reload` count = 0.

3. **Multi-Database SQLite Startup Storms**
   - Opening 4–5 separate SQLite databases eagerly at startup creates 5–8× `stat` + `open` + WAL extension writes (`pwrite64`) before the first user prompt renders.
   - **Fix:** Lazy-open non-essential DBs (memories, queues, background logs) on first use or consolidate tables.
   - **Verify:** `epem analyze trace.jsonl` → `sqlite_open` redundant count drops; `db/sqlite` subsystem share falls.

4. **Synchronous OS/Environment Subprocess Probes**
   - Libraries like `os_info::get()` or uncached `git rev-parse` fork/exec `lsb_release`, `getconf`, or `git.exe` (which on Windows spawns MSYS2 wrapper chains + MinGW DLL scans), often walking 10+ missing `PATH` directories.
   - **Fix:** Memoize once per process (`OnceLock`), read `/etc/os-release` or native Win32 APIs directly, and defer git/sandbox probes off the startup critical path.
   - **Verify:** `epem analyze trace.jsonl` → `duplicate_spawn_groups` = 0.

5. **Repeated Config Layer Reads**
   - Re-parsing user/system config files (`config.toml`, `requirements.toml`, `.gitconfig`, `auth.json`) across independent subsystems on startup multiplies cold-path I/O.
   - **Fix:** Load and merge config layers once into an immutable `Arc<Config>` snapshot passed down to subsystems.

6. **Non-Atomic Writes Under AV Rename-Lock Contention**
   - Immediately renaming or unlinking a freshly written temp file triggers transient `EACCES`/`EBUSY` (`STATUS_SHARING_VIOLATION` / `STATUS_DELETE_PENDING`) while an AV minifilter holds a post-write scan handle.
   - **Fix:** Use bounded exponential backoff on `EACCES`/`EBUSY` during atomic rename commits.
   - **Verify:** Run under `--scenario scenarios/av-rename-lock.yaml` with `epem`.

## 2. Four Anti-False-Positive Verification Guardrails

When auditing startup latency (whether manually or with static tools), apply these four discipline checks before opening an optimization PR:

1. **Separate Measured OS Time from Emulated AV Overhead:** Never add synthetic Defender multipliers to Linux `-T` syscall timings without labeling them explicitly as emulated projections.
2. **Never Double-Count Overlapping Fixes:** A file that appears in *both* `double_scans` and `duplicate_opens` only saves its latency once. Always deduplicate recoverable time by unique trace event index (`epem analyze` does this automatically).
3. **Verify Real Target APIs Before Proposing Cross-Platform Fixes:** Confirm `cfg(windows)` vs `cfg(unix)` API availability (e.g., Unix-only Tokio primitives) and check whether a call is actually on the shared startup critical path rather than a lazy background task or `#[cfg(test)]` helper.
4. **Collapse `execvp` `PATH`-Walk Retries:** A single child process failing 12 `ENOENT` `execve` lookups along `PATH` is 1 spawn attempt, not 12—deduplicate by child PID/TID before claiming a spawn storm.
