# Windows backend and scenario calibration for epem

This document specifies how to run `epem.dev/v1alpha1` scenarios on Windows and how to calibrate scenario parameters from Windows Defender and Windows Performance Recorder (WPR) traces.

## Goals and deployment tiers

Windows enterprise endpoints delay and lock filesystem and process operations inside kernel minifilters and user-mode security services. The Linux `ptrace` backend reproduces the latency distributions and fault shapes, yet Windows-specific APIs (such as `CreateFileW` sharing flags, `MoveFileExW` atomic replace, and `RemoveDirectoryW` open-handle semantics) require a native Windows backend.

The Windows backend uses two tiers so teams can run CI tests without kernel privileges and run high-fidelity lab tests against unmodified binaries.

| Tier | Interception mechanism | Privileges and signing | Target scope | Best use |
| --- | --- | --- | --- | --- |
| Tier 1 | User-mode wrappers and API hooks | Standard user, no driver signing | Application VFS/process traits or Detours/MinHook DLL injection | Pull-request CI, unit tests, deterministic fault shrinking |
| Tier 2 | Kernel filesystem minifilter (`epemflt.sys`) + user-mode rule service | Administrator, test-signing or EV attestation | Unmodified Windows binaries, child processes, shell tools | Dedicated lab VMs, release qualification, WPR parity validation |

## Tier 1. User-mode wrappers and fault injection

Tier 1 keeps the same `epem::engine::Engine` rule evaluator and `EndpointScenario` YAML schema as Linux. Two user-mode integration paths cover both white-box and black-box testing.

### Trait-level interception for application tests

Define thin storage and process boundaries in test builds so `epem::engine::Engine` runs in-process with zero external hooks.

1. Intercept file open, stat, atomic rename, unlink, and child process spawn at the trait boundary.
2. Translate each operation into an `epem` event (`File.Open`, `File.Stat`, `File.Rename`, `File.Unlink`, `Process.Create`).
3. Call `Engine::decide_at` with monotonic milliseconds and the current thread ID.
4. Sleep on a tokio timer or OS waitable timer for `Decision::delay`, then return a synthesized `std::io::Error` when `Decision::inject_errno` is set.

Map `epem` fault names to native Win32 errors at the Windows boundary:

- `EACCES` or `ERROR_ACCESS_DENIED` maps to Win32 code `5` (`ERROR_ACCESS_DENIED`).
- `EBUSY` or `ERROR_SHARING_VIOLATION` maps to Win32 code `32` (`ERROR_SHARING_VIOLATION`).
- `ETXTBSY` maps to Win32 code `33` (`ERROR_LOCK_VIOLATION`).

### Black-box Win32 API hooks for unmodified binaries

When testing an unmodified release binary (`<app>.exe`, for example `codex.exe`) on a standard developer runner, inject an `epem_hook.dll` into the target process tree at launch via `CreateProcessW` with `CREATE_SUSPENDED` and Detours or MinHook.

1. Hook `NtCreateFile`, `NtSetInformationFile` (filtering `FileRenameInformation`, `FileRenameInformationEx`, and `FileDispositionInformation`), `NtQueryAttributesFile`, `CreateProcessInternalW`, and `WSAConnect`.
2. Propagate DLL injection across child processes inside the `CreateProcessInternalW` hook so spawned `git.exe`, `rg.exe`, and sandbox helpers share one scenario state.
3. Forward decisions over a local named pipe (`\\.\pipe\epem-<session-id>`) to a single `epem.exe` coordinator process so scanner queues, novelty caches, and `scan_burst` state stay consistent across all processes in the tree.
4. Return `STATUS_SHARING_VIOLATION` (`0xC0000043`) or `STATUS_ACCESS_DENIED` (`0xC0000022`) directly from the `NtSetInformationFile` hook without invoking the real syscall when a fault rule fires.

Tier 1 cannot intercept static direct syscalls or kernel-initiated image loads inside `ntdll.dll` before the hook installs, so Tier 1 under-reports early loader DLL scans by roughly 5 to 15 opens per process.

## Tier 2. Test-only Windows minifilter (`epemflt.sys`)

Tier 2 implements a test-only Filter Manager minifilter in the FSFilter Activity Monitor altitude range (for example an internal test altitude in `360000` to `389999`) paired with a user-mode Rust service (`epemd.exe`) that compiles YAML scenarios.

### Kernel-to-user architecture

Keep YAML parsing, PRNG state, glob matching, and JSON trace writing in user mode (`epemd.exe`) to minimize kernel attack surface and avoid kernel crashes.

1. `epemd.exe` parses and composes all `--scenario` files into a flat binary rule table (`CompiledRuleTable`) and uploads it to `epemflt.sys` over a Filter Manager communication port created with `FltCreateCommunicationPort`.
2. `epemflt.sys` registers pre-operation callbacks for `IRP_MJ_CREATE` (`File.Open`), `IRP_MJ_SET_INFORMATION` (`File.Rename` and `File.Unlink`), and `IRP_MJ_QUERY_INFORMATION` (`File.Stat`), plus `PsSetCreateProcessNotifyRoutineEx` for `Process.Create` and a minimal WFP callout (optional) for `Network.Connect`.
3. `epemflt.sys` scopes interception strictly to process IDs descended from the registered test root PID (tracked in a kernel hash table updated by `PsSetCreateProcessNotifyRoutineEx`) so the host OS and test runner stay unaffected.

### Asynchronous delaying with `FLT_PREOP_PENDING` and `FltCbdq`

Never call `KeDelayExecutionThread` inside a minifilter pre-operation callback, because blocking an arbitrary thread starves Filter Manager paging paths and breaks I/O cancellation. Use cancel-safe queuing instead.

1. In the pre-operation callback, check whether the calling PID is in the tracked test tree and whether the normalized file name (via `FltGetFileNameInformation`) matches an active rule.
2. If a fault rule fires on rename or delete, set `Data->IoStatus.Status = STATUS_SHARING_VIOLATION` (or `STATUS_ACCESS_DENIED`), set `Data->IoStatus.Information = 0`, and return `FLT_PREOP_COMPLETE`.
3. If a delay rule fires, allocate a small context with the target `DueTime` (computed from the uploaded rule table or queried from `epemd.exe` via `FltSendMessage` for stateful queue/burst evaluation).
4. Insert `CallbackData` into a cancel-safe queue initialized with `FltCbdqInitialize` and backed by a min-heap ordered by `DueTime`.
5. Return `FLT_PREOP_PENDING` immediately from the pre-operation callback.
6. A dedicated kernel timer DPC or system worker thread drains expired entries via `FltCbdqRemoveNextIo` and calls `FltCompletePendedPreOperation(Data, FLT_PREOP_SUCCESS_NO_CALLBACK, NULL)` to resume the IRP.
7. If the caller cancels the IRP (for example on process termination or timeout), the `FltCbdq` cancel callback removes the item and completes it with `STATUS_CANCELLED` so no hung IRPs leak on teardown.

### Signing, attestation, and operational tradeoffs

Kernel drivers on 64-bit Windows require driver signatures enforced by Code Integrity and Secure Boot.

- **Test-signing mode (`bcdedit /set testsigning on`)** works immediately on dedicated Hyper-V or Azure lab VMs with Secure Boot disabled. It requires zero Microsoft Hardware Dev Center turnaround, so teams can iterate on `epemflt.sys` rapidly, yet it cannot run on corporate laptops with Secure Boot enabled.
- **Microsoft attestation signing (EV certificate + Partner Center portal)** produces a Microsoft-signed `.sys` and `.cat` that loads on Secure Boot systems with HVCI enabled, yet it requires an Extended Validation code-signing certificate, strict SDV/HLK static checks, and a manual or gated submission workflow.
- **Safety boundary.** Keep `epemflt.sys` strictly test-only. Refuse to load without an explicit registry opt-in key (`HKLM\SYSTEM\CurrentControlSet\Services\epemflt\Parameters\AllowTestInjection = 1`), enforce a hard cap on maximum injected delay per IRP (for example 10 seconds), and flush all pended IRPs immediately if `epemd.exe` disconnects from the communication port.

## Calibrating scenarios from Windows Defender and WPR traces

Do not guess latency medians or tail multipliers. Capture real endpoint traces on a managed Windows machine and fit `epem` parameters directly from the exported CSV or JSON tables.

### Step 1. Capture Defender Performance Analyzer data

Run the target `<app>.exe` workflow inside a Microsoft Defender Antivirus performance recording on a representative managed workstation:

```powershell
New-MpPerformanceRecording -RecordTo C:\temp\app-defender.etl
# Run the target <app>.exe workflow (e.g., cold CLI/TUI start or server init)
# Press Enter in the recording terminal to stop
Get-MpPerformanceReport -Path C:\temp\app-defender.etl -TopFiles 50 -TopExtensions 20 -TopProcesses 20 -TopScans 50 -Overview
```

Extract three parameter groups from `Get-MpPerformanceReport`:

1. **Extension tiers and cold-open medians.** Group `-TopExtensions` durations by executable extensions (`.exe`, `.dll`, `.ps1`, `.cmd`, `.bat`) versus data extensions (`.toml`, `.json`, `.jsonl`, `.sqlite`, `.md`). Compute the 50th and 99th percentiles for `medianMs` and `p99Ms`.
2. **Process-level scan hotspots.** Use `-TopProcesses` and `-TopFiles` to verify that `epem` subsystem attribution matches real Defender scan time on `<app>.exe`, `git.exe`, plugin/asset trees, and SQLite WAL files.
3. **Cloud lookup tails.** Identify outliers above 300 ms in `-TopScans` on newly written or unsigned binaries, then set `cloudTail.probability` and `cloudTail.extraMs` (plus `degraded` and `unavailable` states under `latentVariables.cloud`).

### Step 2. Capture WPR minifilter and process traces

Capture an Event Tracing for Windows (ETW) trace with Windows Performance Recorder to measure minifilter callback latency across all installed security products (Defender plus third-party EDR and App Control):

```powershell
wpr -start FileIO -start Minifilter -start GeneralProfile -filemode
# Run the target <app>.exe workflow once cold and once warm
wpr -stop C:\temp\app-wpr.etl
```

Analyze `C:\temp\app-wpr.etl` in Windows Performance Analyzer (WPA) or export tables with `wpaexporter`:

1. **Minifilter pre/post latency.** Open the **MiniFilter Delay** table grouped by `Filter Name` (`WdFilter.sys`, third-party EDR drivers) and `Major Function` (`IRP_MJ_CREATE`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_QUERY_INFORMATION`). Fit lognormal `medianMs` and `p99Ms` per major function.
2. **Warm cache ratio.** Compare the median `IRP_MJ_CREATE` filter delay on the first cold run against the second warm run for the same paths to set `warmMultiplier`.
3. **Burst threshold and worker concurrency.** Plot `IRP_MJ_CREATE` arrival rate in 2-second buckets against `MiniFilter Delay`. Locate the event-rate knee where delay jumps by 1.5x or more to set `eventCountInWindow.count`, `delayMultiplier` for `scan_burst`, and `queues.scanner.workers`.
4. **Transient sharing violations.** Filter the **File I/O** table for `STATUS_SHARING_VIOLATION` (`0xC0000043`) and `STATUS_ACCESS_DENIED` (`0xC0000022`) on `SetInformation (Rename)` and `Delete` events within 5 seconds of a write to the same file. Set `av-rename-lock.yaml` fault probabilities to match or stress-multiply the observed rate.

### Step 3. Validate parity against the target trace

Replay the calibrated YAML scenario under `epem --trace` against the same `<app>.exe` workload and verify three parity checks before locking the scenario into CI:

1. Total `File.Open`, `File.Stat`, and `Process.Create` event counts match within 15 percent.
2. End-to-end startup wall time falls within the 25th to 75th percentile band of the measured Windows runs.
3. Top three subsystems ranked by cumulative injected delay match the top three subsystems in the Defender and WPA reports.
