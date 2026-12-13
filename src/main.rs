use epem::analyze::{
    AnalyzeOptions, TraceFormat, analyze_records, diff_against_baseline, format_human_summary,
    load_baseline_report, load_trace, to_sarif, write_trace_jsonl,
};
use std::env;
use std::path::Path;
use std::process;

#[cfg(target_os = "linux")]
use epem::engine::Engine;
#[cfg(target_os = "linux")]
use epem::glob::GlobPattern;
#[cfg(target_os = "linux")]
use epem::schema::{CompiledScenario, EndpointScenario, RuntimeFilters, builtin_profile};
#[cfg(target_os = "linux")]
use std::collections::HashSet;

fn die_usage(msg: &str) -> ! {
    eprintln!("epem: error: {msg}");
    process::exit(2);
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> &'a str {
    *i += 1;
    match args.get(*i) {
        Some(v) => v.as_str(),
        None => die_usage(&format!("{flag} requires a value")),
    }
}

fn print_version() {
    println!("epem {}", env!("CARGO_PKG_VERSION"));
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         epem [--profile <name>] [--scenario <file.yaml> ...] [--seed <u64>] \\\n       \
         [--event-filter <csv>] [--path-filter <glob>] [--fault-index <N>] \\\n       \
         [--report <path>] [--trace <path>] [--json-report] -- <cmd> [args...]\n  \
         epem analyze <trace_file> [options]   (run 'epem analyze --help' for details)\n  \
         epem --version | -V\n  \
         epem --help | -h\n\n\
         Exit codes:\n  \
         0  Success (or no regressions under --fail-on-regression)\n  \
         1  CI regression gate failed (--fail-on-regression)\n  \
         2  CLI usage, invalid argument, I/O, or parse error"
    );
}

fn print_analyze_usage() {
    eprintln!(
        "Usage:\n  \
         epem analyze <trace_file> [options]\n\n\
         Options:\n  \
         --format <auto|epem|strace|procmon>  Trace input format (default: auto)\n  \
         --emit-jsonl <path>                  Write normalized epem JSONL trace for downstream tools\n  \
         --window-ms <f64>                    Stat->open double-scan window in ms (default: 500.0)\n  \
         --top <N>                            Max entries per top-* table (default: 8)\n  \
         --include-system                     Include OS loader/procfs paths in duplicate-open rankings\n  \
         --baseline <report.json>             Diff against baseline analyze or --report JSON\n  \
         --fail-on-regression                 Exit 1 if net-new count regressions > 0 (requires --baseline)\n  \
         --json                               Emit machine-readable AnalysisReport JSON\n  \
         --sarif                              Emit SARIF 2.1.0 JSON (EPEM001-EPEM004)\n  \
         --version, -V                        Print epem version and exit 0\n  \
         --help, -h                           Show this help message and exit 0\n\n\
         Exit codes:\n  \
         0  Success (or no regressions under --fail-on-regression)\n  \
         1  CI regression gate failed (--fail-on-regression)\n  \
         2  CLI usage, invalid argument, I/O, or parse error"
    );
}

fn run_analyze_cli(args: &[String]) -> ! {
    let mut trace_path: Option<String> = None;
    let mut format = TraceFormat::Auto;
    let mut emit_jsonl_path: Option<String> = None;
    let mut opts = AnalyzeOptions::default();
    let mut baseline_path: Option<String> = None;
    let mut fail_on_regression = false;
    let mut as_json = false;
    let mut as_sarif = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_analyze_usage();
                process::exit(0);
            }
            "--version" | "-V" => {
                print_version();
                process::exit(0);
            }
            "--format" => {
                let raw = next_arg(args, &mut i, "--format");
                format = TraceFormat::parse(raw).unwrap_or_else(|e| die_usage(&e));
            }
            "--emit-jsonl" => {
                let raw = next_arg(args, &mut i, "--emit-jsonl");
                emit_jsonl_path = Some(raw.to_string());
            }
            "--window-ms" => {
                let raw = next_arg(args, &mut i, "--window-ms");
                let v: f64 = raw.parse().unwrap_or_else(|_| {
                    die_usage(&format!("invalid f64 for --window-ms: '{raw}'"))
                });
                if !v.is_finite() || v < 0.0 {
                    die_usage(&format!(
                        "--window-ms must be a non-negative finite number: '{raw}'"
                    ));
                }
                opts.double_scan_window_ms = v;
            }
            "--top" => {
                let raw = next_arg(args, &mut i, "--top");
                opts.top_n = raw
                    .parse()
                    .unwrap_or_else(|_| die_usage(&format!("invalid usize for --top: '{raw}'")));
            }
            "--include-system" => {
                opts.include_system_paths = true;
            }
            "--baseline" => {
                let raw = next_arg(args, &mut i, "--baseline");
                baseline_path = Some(raw.to_string());
            }
            "--fail-on-regression" => {
                fail_on_regression = true;
            }
            "--json" => {
                as_json = true;
            }
            "--sarif" => {
                as_sarif = true;
            }
            val if !val.starts_with('-') && trace_path.is_none() => {
                trace_path = Some(val.to_string());
            }
            other => {
                eprintln!("epem: error: unknown analyze argument '{other}'");
                print_analyze_usage();
                process::exit(2);
            }
        }
        i += 1;
    }

    if fail_on_regression && baseline_path.is_none() {
        die_usage("--fail-on-regression requires --baseline <report.json>");
    }

    let path = match trace_path {
        Some(p) => p,
        None => {
            eprintln!("epem: error: epem analyze requires a <trace_file> path");
            print_analyze_usage();
            process::exit(2);
        }
    };

    let (_resolved_fmt, records) =
        load_trace(Path::new(&path), format).unwrap_or_else(|e| die_usage(&e));

    if let Some(ref out_jsonl) = emit_jsonl_path {
        write_trace_jsonl(Path::new(out_jsonl), &records).unwrap_or_else(|e| die_usage(&e));
    }

    let mut report = analyze_records(&records, &opts);

    if let Some(ref base_path) = baseline_path {
        let baseline = load_baseline_report(Path::new(base_path)).unwrap_or_else(|e| die_usage(&e));
        report.baseline_diff = Some(diff_against_baseline(&report, &baseline));
    }

    if as_sarif {
        let sarif = to_sarif(&report, Some(&path));
        match serde_json::to_string_pretty(&sarif) {
            Ok(s) => println!("{s}"),
            Err(e) => die_usage(&format!("failed to serialize SARIF output: {e}")),
        }
    } else if as_json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => die_usage(&format!("failed to serialize JSON output: {e}")),
        }
    } else {
        print!("{}", format_human_summary(&report, None));
    }

    if fail_on_regression {
        if let Some(ref diff) = report.baseline_diff {
            if diff.has_regression {
                process::exit(1);
            }
        }
    }
    process::exit(0);
}

#[cfg(target_os = "linux")]
mod linux_trace {
    use super::*;
    use libc::{
        PTRACE_GETEVENTMSG, PTRACE_GETREGS, PTRACE_O_EXITKILL, PTRACE_O_TRACECLONE,
        PTRACE_O_TRACEEXEC, PTRACE_O_TRACEFORK, PTRACE_O_TRACESYSGOOD, PTRACE_O_TRACEVFORK,
        PTRACE_SETOPTIONS, PTRACE_SETREGS, PTRACE_SYSCALL, PTRACE_TRACEME, SIGSTOP, SIGTRAP,
        WIFEXITED, WIFSIGNALED, WIFSTOPPED, WNOHANG, WSTOPSIG, c_void, iovec, pid_t,
        process_vm_readv, ptrace, user_regs_struct, waitpid,
    };
    use std::cmp::Reverse;
    use std::collections::{BinaryHeap, HashMap};
    use std::ffi::CString;
    use std::fs;
    use std::time::{Duration, Instant};

    // Linux x86_64 syscall numbers
    const SYS_STAT: u64 = 4;
    const SYS_LSTAT: u64 = 6;
    const SYS_ACCESS: u64 = 21;
    const SYS_CONNECT: u64 = 42;
    const SYS_EXECVE: u64 = 59;
    const SYS_RENAME: u64 = 82;
    const SYS_UNLINK: u64 = 87;
    const SYS_OPENAT: u64 = 257;
    const SYS_NEWFSTATAT: u64 = 262;
    const SYS_UNLINKAT: u64 = 263;
    const SYS_RENAMEAT: u64 = 264;
    const SYS_FACCESSAT: u64 = 269;
    const SYS_RENAMEAT2: u64 = 316;
    const SYS_STATX: u64 = 332;
    const SYS_OPENAT2: u64 = 437;
    const SYS_FACCESSAT2: u64 = 439;

    const O_WRONLY: u64 = 1;
    const O_RDWR: u64 = 2;
    const O_CREAT: u64 = 0o100;
    const O_TRUNC: u64 = 0o1000;
    const AT_FDCWD_U64: u64 = (-100i64) as u64;

    fn read_remote_cstr(pid: pid_t, addr: u64) -> String {
        if addr == 0 {
            return String::new();
        }
        let mut buf = [0u8; 512];
        let local = iovec {
            iov_base: buf.as_mut_ptr() as *mut c_void,
            iov_len: buf.len(),
        };
        let remote = iovec {
            iov_base: addr as *mut c_void,
            iov_len: buf.len(),
        };
        let n = unsafe { process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return String::new();
        }
        let slice = &buf[..(n as usize)];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..end]).into_owned()
    }

    fn read_remote_u64(pid: pid_t, addr: u64) -> u64 {
        if addr == 0 {
            return 0;
        }
        let mut val: u64 = 0;
        let local = iovec {
            iov_base: (&mut val as *mut u64) as *mut c_void,
            iov_len: std::mem::size_of::<u64>(),
        };
        let remote = iovec {
            iov_base: addr as *mut c_void,
            iov_len: std::mem::size_of::<u64>(),
        };
        let n = unsafe { process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        if n == std::mem::size_of::<u64>() as isize {
            val
        } else {
            0
        }
    }

    fn read_proc_comm(pid: pid_t) -> String {
        fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    fn resolve_path(pid: pid_t, dirfd: Option<u64>, raw: String) -> String {
        if raw.is_empty() || raw.starts_with('/') {
            return raw;
        }
        let base = match dirfd {
            None | Some(AT_FDCWD_U64) => fs::read_link(format!("/proc/{pid}/cwd")).ok(),
            Some(fd) => fs::read_link(format!("/proc/{pid}/fd/{}", fd as i32)).ok(),
        };
        if let Some(dir) = base {
            dir.join(&raw).to_string_lossy().into_owned()
        } else {
            raw
        }
    }

    struct ThreadState {
        in_syscall: bool,
        pending_errno: Option<i32>,
        pending_record_idx: Option<usize>,
        syscall_enter_at: Option<Instant>,
        comm: String,
    }

    #[derive(Eq, PartialEq)]
    struct PendingResume {
        wake_at: Instant,
        tid: pid_t,
    }

    impl Ord for PendingResume {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.wake_at
                .cmp(&other.wake_at)
                .then_with(|| self.tid.cmp(&other.tid))
        }
    }

    impl PartialOrd for PendingResume {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    pub(super) fn run_live_trace(args: &[String]) -> ! {
        let mut profile_name: Option<String> = None;
        let mut json_report = false;
        let mut scenario_paths: Vec<String> = Vec::new();
        let mut seed_override: Option<u64> = None;
        let mut report_path: Option<String> = None;
        let mut trace_path: Option<String> = None;
        let mut filters = RuntimeFilters::default();
        let mut cmd_idx = None;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--help" | "-h" => {
                    print_usage();
                    process::exit(0);
                }
                "--version" | "-V" => {
                    print_version();
                    process::exit(0);
                }
                "--profile" => {
                    profile_name = Some(next_arg(args, &mut i, "--profile").to_string());
                }
                "--scenario" => {
                    scenario_paths.push(next_arg(args, &mut i, "--scenario").to_string());
                }
                "--seed" => {
                    let raw = next_arg(args, &mut i, "--seed");
                    let s: u64 = raw
                        .parse()
                        .unwrap_or_else(|_| die_usage(&format!("invalid u64 for --seed: '{raw}'")));
                    seed_override = Some(s);
                }
                "--event-filter" => {
                    let raw = next_arg(args, &mut i, "--event-filter");
                    let set: HashSet<String> = raw
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    filters.event_filter = Some(set);
                }
                "--path-filter" => {
                    let raw = next_arg(args, &mut i, "--path-filter");
                    filters.path_filter = Some(GlobPattern::new(raw));
                }
                "--fault-index" => {
                    let raw = next_arg(args, &mut i, "--fault-index");
                    let idx: u64 = raw.parse().unwrap_or_else(|_| {
                        die_usage(&format!("invalid u64 for --fault-index: '{raw}'"))
                    });
                    filters.fault_index = Some(idx);
                }
                "--report" => {
                    report_path = Some(next_arg(args, &mut i, "--report").to_string());
                }
                "--trace" => {
                    trace_path = Some(next_arg(args, &mut i, "--trace").to_string());
                }
                "--json-report" => {
                    json_report = true;
                }
                "--" => {
                    cmd_idx = Some(i + 1);
                    break;
                }
                other => {
                    eprintln!("epem: error: unknown flag '{other}'");
                    print_usage();
                    process::exit(2);
                }
            }
            i += 1;
        }

        let cmd_start = match cmd_idx {
            Some(idx) if idx < args.len() => idx,
            _ => {
                print_usage();
                process::exit(2);
            }
        };
        let target_args = &args[cmd_start..];

        let mut docs: Vec<EndpointScenario> = Vec::new();
        if let Some(ref prof) = profile_name {
            docs.push(builtin_profile(prof).unwrap_or_else(|e| die_usage(&e)));
        } else if scenario_paths.is_empty() {
            docs.push(builtin_profile("enterprise-normal").unwrap_or_else(|e| die_usage(&e)));
        }

        for sp in &scenario_paths {
            let doc =
                EndpointScenario::from_yaml_file(Path::new(sp)).unwrap_or_else(|e| die_usage(&e));
            docs.push(doc);
        }

        let compiled = CompiledScenario::compose(&docs, seed_override)
            .unwrap_or_else(|e| die_usage(&format!("error compiling scenarios: {e}")));

        let prog = CString::new(target_args[0].as_str())
            .unwrap_or_else(|_| die_usage("target command contains an interior NUL byte"));
        let cargs: Vec<CString> = target_args
            .iter()
            .map(|s| {
                CString::new(s.as_str())
                    .unwrap_or_else(|_| die_usage("target argument contains an interior NUL byte"))
            })
            .collect();

        let child = unsafe { libc::fork() };
        if child < 0 {
            die_usage(&format!("fork failed: {}", std::io::Error::last_os_error()));
        }
        if child == 0 {
            unsafe {
                ptrace(PTRACE_TRACEME, 0, 0, 0);
                libc::raise(SIGSTOP);
            }
            let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|s| s.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            unsafe {
                libc::execvp(prog.as_ptr(), ptrs.as_ptr());
            }
            eprintln!("epem: error: execvp failed for '{}'", target_args[0]);
            process::exit(127);
        }

        let start_wall = Instant::now();
        let mut engine = Engine::new(compiled, filters, trace_path.as_deref());
        engine.set_defer_trace_write(true);
        let mut threads: HashMap<pid_t, ThreadState> = HashMap::new();
        let mut pending: BinaryHeap<Reverse<PendingResume>> = BinaryHeap::new();

        let mut status: i32 = 0;
        unsafe {
            waitpid(child, &mut status, 0);
            let opts = PTRACE_O_TRACESYSGOOD
                | PTRACE_O_TRACECLONE
                | PTRACE_O_TRACEFORK
                | PTRACE_O_TRACEVFORK
                | PTRACE_O_TRACEEXEC
                | PTRACE_O_EXITKILL;
            ptrace(PTRACE_SETOPTIONS, child, 0, opts);
            ptrace(PTRACE_SYSCALL, child, 0, 0);
        }
        threads.insert(
            child,
            ThreadState {
                in_syscall: false,
                pending_errno: None,
                pending_record_idx: None,
                syscall_enter_at: None,
                comm: read_proc_comm(child),
            },
        );

        let mut root_exit_code: i32 = 0;

        loop {
            let now = Instant::now();
            while let Some(Reverse(top)) = pending.peek() {
                if top.wake_at <= now {
                    let item = pending.pop().unwrap().0;
                    if let Some(st) = threads.get_mut(&item.tid) {
                        st.syscall_enter_at = Some(Instant::now());
                    }
                    unsafe {
                        ptrace(PTRACE_SYSCALL, item.tid, 0, 0);
                    }
                } else {
                    break;
                }
            }

            let flags = if pending.is_empty() {
                libc::__WALL
            } else {
                libc::__WALL | WNOHANG
            };
            let pid = unsafe { waitpid(-1, &mut status, flags) };
            if pid == 0 {
                if let Some(Reverse(top)) = pending.peek() {
                    let rem = top.wake_at.saturating_duration_since(Instant::now());
                    std::thread::sleep(rem.min(Duration::from_millis(1)));
                }
                continue;
            }
            if pid < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ECHILD) {
                    break;
                }
                continue;
            }

            if WIFEXITED(status) {
                if pid == child {
                    root_exit_code = libc::WEXITSTATUS(status);
                }
                threads.remove(&pid);
                if threads.is_empty() && pending.is_empty() {
                    break;
                }
                continue;
            }
            if WIFSIGNALED(status) {
                if pid == child {
                    root_exit_code = 128 + libc::WTERMSIG(status);
                }
                threads.remove(&pid);
                if threads.is_empty() && pending.is_empty() {
                    break;
                }
                continue;
            }

            if !WIFSTOPPED(status) {
                continue;
            }

            let sig = WSTOPSIG(status);
            let event = status >> 16;

            if sig == (SIGTRAP | 0x80) {
                let st = threads.entry(pid).or_insert_with(|| ThreadState {
                    in_syscall: false,
                    pending_errno: None,
                    pending_record_idx: None,
                    syscall_enter_at: None,
                    comm: read_proc_comm(pid),
                });
                let mut regs: user_regs_struct = unsafe { std::mem::zeroed() };
                unsafe {
                    ptrace(PTRACE_GETREGS, pid, 0, &mut regs);
                }

                if !st.in_syscall {
                    st.in_syscall = true;
                    st.pending_errno = None;
                    let sc = regs.orig_rax;
                    let handled: Option<(&str, String, Option<String>, bool)> = match sc {
                        SYS_OPENAT => {
                            let path =
                                resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                            let is_write =
                                (regs.rdx & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0;
                            Some(("File.Open", path, None, is_write))
                        }
                        SYS_OPENAT2 => {
                            let path =
                                resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                            let open_flags = read_remote_u64(pid, regs.rdx);
                            let is_write =
                                (open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0;
                            Some(("File.Open", path, None, is_write))
                        }
                        SYS_NEWFSTATAT | SYS_STATX | SYS_FACCESSAT | SYS_FACCESSAT2 => {
                            let path =
                                resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                            Some(("File.Stat", path, None, false))
                        }
                        SYS_STAT | SYS_LSTAT | SYS_ACCESS => {
                            let path = resolve_path(pid, None, read_remote_cstr(pid, regs.rdi));
                            Some(("File.Stat", path, None, false))
                        }
                        SYS_EXECVE => {
                            let path = resolve_path(pid, None, read_remote_cstr(pid, regs.rdi));
                            if !path.is_empty() && Path::new(&path).exists() {
                                Some(("Process.Create", path, None, false))
                            } else {
                                Some(("Process.PathProbe", path, None, false))
                            }
                        }
                        SYS_RENAME => {
                            let oldp = resolve_path(pid, None, read_remote_cstr(pid, regs.rdi));
                            let newp = resolve_path(pid, None, read_remote_cstr(pid, regs.rsi));
                            Some(("File.Rename", oldp, Some(newp), true))
                        }
                        SYS_RENAMEAT | SYS_RENAMEAT2 => {
                            let oldp =
                                resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                            let newp =
                                resolve_path(pid, Some(regs.rdx), read_remote_cstr(pid, regs.r10));
                            Some(("File.Rename", oldp, Some(newp), true))
                        }
                        SYS_UNLINK => {
                            let path = resolve_path(pid, None, read_remote_cstr(pid, regs.rdi));
                            Some(("File.Unlink", path, None, true))
                        }
                        SYS_UNLINKAT => {
                            let path =
                                resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                            Some(("File.Unlink", path, None, true))
                        }
                        SYS_CONNECT => Some(("Network.Connect", String::new(), None, false)),
                        _ => None,
                    };

                    if let Some((ev_name, path, secondary_path, is_write)) = handled {
                        let now_ms = start_wall.elapsed().as_secs_f64() * 1000.0;
                        let dec = engine.decide_at(
                            now_ms,
                            pid,
                            &st.comm,
                            ev_name,
                            &path,
                            secondary_path.as_deref(),
                            is_write,
                        );
                        st.pending_record_idx = Some(dec.record_idx);
                        if let Some(err) = dec.inject_errno {
                            regs.orig_rax = u64::MAX;
                            unsafe {
                                ptrace(PTRACE_SETREGS, pid, 0, &regs);
                            }
                            st.pending_errno = Some(err);
                        }
                        if dec.delay > Duration::from_micros(50) {
                            pending.push(Reverse(PendingResume {
                                wake_at: Instant::now() + dec.delay,
                                tid: pid,
                            }));
                            continue;
                        }
                        st.syscall_enter_at = Some(Instant::now());
                    }
                } else {
                    st.in_syscall = false;
                    if let Some(rec_idx) = st.pending_record_idx.take() {
                        let dur_us = st
                            .syscall_enter_at
                            .take()
                            .map(|t| t.elapsed().as_secs_f64() * 1_000_000.0)
                            .unwrap_or(0.0);
                        engine.record_syscall_exit(rec_idx, dur_us);
                    }
                    if let Some(err) = st.pending_errno.take() {
                        regs.rax = (-(err as i64)) as u64;
                        unsafe {
                            ptrace(PTRACE_SETREGS, pid, 0, &regs);
                        }
                    }
                }
                unsafe {
                    ptrace(PTRACE_SYSCALL, pid, 0, 0);
                }
                continue;
            }

            if sig == SIGTRAP && event != 0 {
                if event == libc::PTRACE_EVENT_CLONE
                    || event == libc::PTRACE_EVENT_FORK
                    || event == libc::PTRACE_EVENT_VFORK
                {
                    let mut new_pid: libc::c_ulong = 0;
                    unsafe {
                        ptrace(PTRACE_GETEVENTMSG, pid, 0, &mut new_pid);
                    }
                    let npid = new_pid as pid_t;
                    let parent_comm = threads
                        .get(&pid)
                        .map(|t| t.comm.clone())
                        .unwrap_or_else(|| read_proc_comm(npid));
                    threads.entry(npid).or_insert(ThreadState {
                        in_syscall: false,
                        pending_errno: None,
                        pending_record_idx: None,
                        syscall_enter_at: None,
                        comm: parent_comm,
                    });
                } else if event == libc::PTRACE_EVENT_EXEC {
                    if let Some(st) = threads.get_mut(&pid) {
                        if let Some(rec_idx) = st.pending_record_idx.take() {
                            let dur_us = st
                                .syscall_enter_at
                                .take()
                                .map(|t| t.elapsed().as_secs_f64() * 1_000_000.0)
                                .unwrap_or(0.0);
                            engine.record_syscall_exit(rec_idx, dur_us);
                        }
                        st.in_syscall = false;
                        st.pending_errno = None;
                        st.comm = read_proc_comm(pid);
                    }
                }
                unsafe {
                    ptrace(PTRACE_SYSCALL, pid, 0, 0);
                }
                continue;
            }

            let deliver_sig = if sig == SIGSTOP && !threads.contains_key(&pid) {
                threads.insert(
                    pid,
                    ThreadState {
                        in_syscall: false,
                        pending_errno: None,
                        pending_record_idx: None,
                        syscall_enter_at: None,
                        comm: read_proc_comm(pid),
                    },
                );
                0
            } else if sig == SIGSTOP {
                0
            } else {
                sig
            };
            unsafe {
                ptrace(PTRACE_SYSCALL, pid, 0, deliver_sig);
            }
        }

        let wall_ms = start_wall.elapsed().as_secs_f64() * 1000.0;
        engine.write_report_with_options(report_path.as_deref(), wall_ms, json_report);
        process::exit(root_exit_code);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("analyze") => run_analyze_cli(&args[2..]),
        Some("--version" | "-V") => {
            print_version();
            process::exit(0);
        }
        Some("--help" | "-h") => {
            print_usage();
            process::exit(0);
        }
        _ => {}
    }

    #[cfg(target_os = "linux")]
    linux_trace::run_live_trace(&args);

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "epem: error: live ptrace tracing is only supported on Linux; use 'epem analyze' for offline trace analysis on this platform"
        );
        process::exit(2);
    }
}
