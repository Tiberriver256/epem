use epem::analyze::{analyze_records, format_human_summary, load_trace_jsonl, AnalyzeOptions};
use epem::engine::Engine;
use epem::glob::GlobPattern;
use epem::schema::{builtin_profile, CompiledScenario, EndpointScenario, RuntimeFilters};
use libc::{
    c_void, iovec, pid_t, process_vm_readv, ptrace, user_regs_struct, waitpid, PTRACE_CONT,
    PTRACE_GETEVENTMSG, PTRACE_GETREGS, PTRACE_O_EXITKILL, PTRACE_O_TRACECLONE,
    PTRACE_O_TRACEEXEC, PTRACE_O_TRACEFORK, PTRACE_O_TRACESYSGOOD, PTRACE_O_TRACEVFORK,
    PTRACE_SETOPTIONS, PTRACE_SETREGS, PTRACE_SYSCALL, PTRACE_TRACEME, SIGSTOP, SIGTRAP,
    WIFEXITED, WIFSIGNALED, WIFSTOPPED, WNOHANG, WSTOPSIG,
};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::env;
use std::ffi::CString;
use std::fs;
use std::path::Path;
use std::process;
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

fn print_usage() {
    eprintln!(
        "Usage:\n           epem [--profile <name>] [--scenario <file.yaml> ...] [--seed <u64>] \
         [--event-filter <csv>] [--path-filter <glob>] [--fault-index <N>] \
         [--report <path>] [--trace <path>] [--json-report] -- <cmd> [args...]\n           epem analyze <trace.jsonl> [--window-ms <f64>] [--include-system] [--top <N>] [--json]"
    );
}

fn run_analyze_cli(args: &[String]) -> ! {
    let mut trace_path: Option<String> = None;
    let mut opts = AnalyzeOptions::default();
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                process::exit(0);
            }
            "--window-ms" => {
                i += 1;
                opts.double_scan_window_ms = args
                    .get(i)
                    .expect("--window-ms requires a number")
                    .parse()
                    .expect("valid f64 for --window-ms");
            }
            "--top" => {
                i += 1;
                opts.top_n = args
                    .get(i)
                    .expect("--top requires an integer")
                    .parse()
                    .expect("valid usize for --top");
            }
            "--include-system" => {
                opts.include_system_paths = true;
            }
            "--json" => {
                as_json = true;
            }
            val if !val.starts_with('-') && trace_path.is_none() => {
                trace_path = Some(val.to_string());
            }
            other => {
                eprintln!("Unknown analyze argument: {other}");
                print_usage();
                process::exit(2);
            }
        }
        i += 1;
    }

    let path = match trace_path {
        Some(p) => p,
        None => {
            eprintln!("error: epem analyze requires a <trace.jsonl> path");
            print_usage();
            process::exit(2);
        }
    };

    let records = load_trace_jsonl(Path::new(&path)).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        process::exit(1);
    });
    let report = analyze_records(&records, &opts);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print!("{}", format_human_summary(&report, None));
    }
    process::exit(0);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("analyze") {
        run_analyze_cli(&args[2..]);
    }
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
            "--profile" => {
                i += 1;
                profile_name = Some(args.get(i).expect("--profile requires a value").clone());
            }
            "--scenario" => {
                i += 1;
                scenario_paths.push(args.get(i).expect("--scenario requires a path").clone());
            }
            "--seed" => {
                i += 1;
                let s: u64 = args
                    .get(i)
                    .expect("--seed requires a u64")
                    .parse()
                    .expect("valid u64 seed");
                seed_override = Some(s);
            }
            "--event-filter" => {
                i += 1;
                let raw = args.get(i).expect("--event-filter requires a CSV list");
                let set: HashSet<String> = raw
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                filters.event_filter = Some(set);
            }
            "--path-filter" => {
                i += 1;
                let raw = args.get(i).expect("--path-filter requires a glob");
                filters.path_filter = Some(GlobPattern::new(raw));
            }
            "--fault-index" => {
                i += 1;
                let idx: u64 = args
                    .get(i)
                    .expect("--fault-index requires a positive integer")
                    .parse()
                    .expect("valid u64 fault index");
                filters.fault_index = Some(idx);
            }
            "--report" => {
                i += 1;
                report_path = Some(args.get(i).expect("--report requires a path").clone());
            }
            "--trace" => {
                i += 1;
                trace_path = Some(args.get(i).expect("--trace requires a path").clone());
            }
            "--json-report" => {
                json_report = true;
            }
            "--" => {
                cmd_idx = Some(i + 1);
                break;
            }
            other => {
                eprintln!("Unknown flag: {other}");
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
        docs.push(builtin_profile(prof).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            process::exit(2);
        }));
    } else if scenario_paths.is_empty() {
        docs.push(builtin_profile("enterprise-normal").unwrap());
    }

    for sp in &scenario_paths {
        let doc = EndpointScenario::from_yaml_file(Path::new(sp)).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            process::exit(2);
        });
        docs.push(doc);
    }

    let compiled = CompiledScenario::compose(&docs, seed_override).unwrap_or_else(|e| {
        eprintln!("error compiling scenarios: {e}");
        process::exit(2);
    });

    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        unsafe {
            ptrace(PTRACE_TRACEME, 0, 0, 0);
            libc::raise(SIGSTOP);
        }
        let prog = CString::new(target_args[0].as_str()).unwrap();
        let cargs: Vec<CString> = target_args
            .iter()
            .map(|s| CString::new(s.as_str()).unwrap())
            .collect();
        let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|s| s.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        unsafe {
            libc::execvp(prog.as_ptr(), ptrs.as_ptr());
        }
        eprintln!("execvp failed");
        process::exit(127);
    }

    let start_wall = Instant::now();
    let mut engine = Engine::new(compiled, filters, trace_path.as_deref());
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
            comm: read_proc_comm(child),
        },
    );

    let mut root_exit_code: i32 = 0;

    loop {
        let now = Instant::now();
        while let Some(Reverse(top)) = pending.peek() {
            if top.wake_at <= now {
                let item = pending.pop().unwrap().0;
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
                        let path = resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                        let is_write = (regs.rdx & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0;
                        Some(("File.Open", path, None, is_write))
                    }
                    SYS_OPENAT2 => {
                        let path = resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                        let open_flags = read_remote_u64(pid, regs.rdx);
                        let is_write = (open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0;
                        Some(("File.Open", path, None, is_write))
                    }
                    SYS_NEWFSTATAT | SYS_STATX | SYS_FACCESSAT | SYS_FACCESSAT2 => {
                        let path = resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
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
                        let oldp = resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
                        let newp = resolve_path(pid, Some(regs.rdx), read_remote_cstr(pid, regs.r10));
                        Some(("File.Rename", oldp, Some(newp), true))
                    }
                    SYS_UNLINK => {
                        let path = resolve_path(pid, None, read_remote_cstr(pid, regs.rdi));
                        Some(("File.Unlink", path, None, true))
                    }
                    SYS_UNLINKAT => {
                        let path = resolve_path(pid, Some(regs.rdi), read_remote_cstr(pid, regs.rsi));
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
                }
            } else {
                st.in_syscall = false;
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
                    comm: parent_comm,
                });
            } else if event == libc::PTRACE_EVENT_EXEC {
                if let Some(st) = threads.get_mut(&pid) {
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
            let _ = PTRACE_CONT;
            ptrace(PTRACE_SYSCALL, pid, 0, deliver_sig);
        }
    }

    let wall_ms = start_wall.elapsed().as_secs_f64() * 1000.0;
    engine.write_report_with_options(report_path.as_deref(), wall_ms, json_report);
    process::exit(root_exit_code);
}
