use crate::analyze::TraceFormat;
use crate::analyze::metrics::norm_zero;
use crate::trace::{TraceRecord, classify_subsystem};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

/// Reads one newline-delimited line as raw bytes and converts lossily to UTF-8
/// so invalid UTF-8 bytes in trace files never crash the parser.
pub(crate) fn read_lossy_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<String>, String> {
    buf.clear();
    let n = reader
        .read_until(b'\n', buf)
        .map_err(|e| format!("I/O error reading trace: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
}

pub fn detect_trace_format(path: &Path, first_non_empty_line: &str) -> TraceFormat {
    let trimmed = first_non_empty_line.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('{') {
        return TraceFormat::Epem;
    }
    let lower_line = trimmed.to_ascii_lowercase();
    if lower_line.contains("time of day") && lower_line.contains("operation") {
        return TraceFormat::Procmon;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        match ext.to_ascii_lowercase().as_str() {
            "jsonl" | "json" => return TraceFormat::Epem,
            "csv" => return TraceFormat::Procmon,
            "strace" => return TraceFormat::Strace,
            _ => {}
        }
    }
    if trimmed.contains('(') && (trimmed.contains(") = ") || trimmed.ends_with("<unfinished ...>"))
    {
        return TraceFormat::Strace;
    }
    TraceFormat::Epem
}

pub fn load_trace(
    path: &Path,
    format: TraceFormat,
) -> Result<(TraceFormat, Vec<TraceRecord>), String> {
    let resolved = match format {
        TraceFormat::Auto => {
            let file = File::open(path)
                .map_err(|e| format!("failed to open trace {}: {e}", path.display()))?;
            let mut reader = BufReader::new(file);
            let mut buf = Vec::new();
            let mut first = String::new();
            while let Some(line) = read_lossy_line(&mut reader, &mut buf)? {
                if !line.trim().is_empty() {
                    first = line;
                    break;
                }
            }
            detect_trace_format(path, &first)
        }
        explicit => explicit,
    };

    let records = match resolved {
        TraceFormat::Epem | TraceFormat::Auto => load_trace_jsonl(path)?,
        TraceFormat::Strace => load_trace_strace(path)?,
        TraceFormat::Procmon => load_trace_procmon(path)?,
    };
    Ok((resolved, records))
}

pub fn load_trace_jsonl(path: &Path) -> Result<Vec<TraceRecord>, String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open trace {}: {e}", path.display()))?;
    parse_jsonl_reader(BufReader::new(file)).map_err(|e| format!("{e} ({})", path.display()))
}

pub fn parse_jsonl_reader<R: BufRead>(mut reader: R) -> Result<Vec<TraceRecord>, String> {
    let mut records = Vec::new();
    let mut buf = Vec::new();
    let mut line_no = 0usize;
    while let Some(line) = read_lossy_line(&mut reader, &mut buf)? {
        line_no += 1;
        let trimmed = line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: TraceRecord = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSONL on line {line_no}: {e}"))?;
        records.push(rec);
    }
    Ok(records)
}

/// Writes normalized `TraceRecord` entries as canonical `epem` JSONL for downstream tools.
pub fn write_trace_jsonl(path: &Path, records: &[TraceRecord]) -> Result<(), String> {
    let file = File::create(path)
        .map_err(|e| format!("failed to create JSONL output {}: {e}", path.display()))?;
    let mut writer = BufWriter::new(file);
    for rec in records {
        serde_json::to_writer(&mut writer, rec)
            .map_err(|e| format!("failed to serialize trace record: {e}"))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("failed writing JSONL output {}: {e}", path.display()))?;
    }
    writer
        .flush()
        .map_err(|e| format!("failed flushing JSONL output {}: {e}", path.display()))?;
    Ok(())
}

fn parse_hms_to_ms(token: &str) -> Option<f64> {
    if let Some((hms, rest)) = token.split_once(':') {
        let h: f64 = hms.parse().ok()?;
        let (m_str, s_str) = rest.split_once(':')?;
        let m: f64 = m_str.parse().ok()?;
        let s: f64 = s_str.parse().ok()?;
        return Some((h * 3600.0 + m * 60.0 + s) * 1000.0);
    }
    if token.contains('.') && token.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let secs: f64 = token.parse().ok()?;
        return Some(secs * 1000.0);
    }
    None
}

fn parse_procmon_time_to_ms(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let time_part = parts.next()?;
    let ampm = parts.next().map(|s| s.to_ascii_uppercase());
    let (h_str, rest) = time_part.split_once(':')?;
    let (m_str, s_str) = rest.split_once(':')?;
    let mut h: f64 = h_str.parse().ok()?;
    let m: f64 = m_str.parse().ok()?;
    let s: f64 = s_str.parse().ok()?;
    match ampm.as_deref() {
        Some("AM") if (h - 12.0).abs() < 1e-9 => h = 0.0,
        Some("PM") if h < 12.0 => h += 12.0,
        _ => {}
    }
    Some((h * 3600.0 + m * 60.0 + s) * 1000.0)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes the first C-quoted string into raw bytes, properly decoding C octal (`\NNN`)
/// and hex (`\xNN`) escapes as well as standard escapes, then converting via `from_utf8_lossy`.
fn extract_first_c_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let start = bytes.iter().position(|&b| b == b'"')?;
    let mut out: Vec<u8> = Vec::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'v' => out.push(0x0b),
                b'x' => {
                    let mut val: u8 = 0;
                    let mut digits = 0;
                    while digits < 2 && i + 1 < bytes.len() {
                        if let Some(h) = hex_val(bytes[i + 1]) {
                            val = (val << 4) | h;
                            i += 1;
                            digits += 1;
                        } else {
                            break;
                        }
                    }
                    if digits > 0 {
                        out.push(val);
                    } else {
                        out.push(b'x');
                    }
                }
                c @ b'0'..=b'7' => {
                    let mut val: u16 = (c - b'0') as u16;
                    let mut digits = 1;
                    while digits < 3 && i + 1 < bytes.len() {
                        let next = bytes[i + 1];
                        if (b'0'..=b'7').contains(&next) {
                            val = (val << 3) | ((next - b'0') as u16);
                            i += 1;
                            digits += 1;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8);
                }
                other => out.push(other),
            }
        } else if b == b'"' {
            return Some(String::from_utf8_lossy(&out).into_owned());
        } else {
            out.push(b);
        }
        i += 1;
    }
    None
}

fn extract_strace_duration_ms(line: &str) -> f64 {
    let trimmed = line.trim_end();
    if let Some(open_lt) = trimmed.rfind('<') {
        if trimmed.ends_with('>') && open_lt + 1 < trimmed.len() - 1 {
            let inner = &trimmed[open_lt + 1..trimmed.len() - 1];
            if let Ok(secs) = inner.parse::<f64>() {
                if secs.is_finite() && secs >= 0.0 {
                    return norm_zero(secs * 1000.0);
                }
            }
        }
    }
    0.0
}

fn extract_strace_errno(after_eq: &str) -> Option<i32> {
    let t = after_eq.trim_start();
    let rest = t.strip_prefix("-1 ")?;
    let sym = rest.split_whitespace().next()?;
    match sym {
        "ENOENT" => Some(libc::ENOENT),
        "EACCES" => Some(libc::EACCES),
        "EBUSY" => Some(libc::EBUSY),
        "EPERM" => Some(libc::EPERM),
        "EEXIST" => Some(libc::EEXIST),
        "ENOTDIR" => Some(libc::ENOTDIR),
        "EISDIR" => Some(libc::EISDIR),
        "EMFILE" => Some(libc::EMFILE),
        "EINVAL" => Some(libc::EINVAL),
        "EAGAIN" | "EWOULDBLOCK" => Some(libc::EAGAIN),
        _ => Some(-1),
    }
}

fn strace_syscall_to_event(syscall: &str) -> Option<&'static str> {
    match syscall {
        "openat" | "openat2" | "open" => Some("File.Open"),
        "stat" | "newfstatat" | "lstat" | "statx" | "access" | "faccessat" | "faccessat2" => {
            Some("File.Stat")
        }
        "execve" | "execveat" => Some("Process.Create"),
        "readlink" | "readlinkat" => Some("File.Readlink"),
        "inotify_add_watch" => Some("Watch.Add"),
        "fcntl" | "flock" => Some("File.Lock"),
        "fsync" | "fdatasync" => Some("File.Sync"),
        _ => None,
    }
}

fn is_fcntl_lock_args(args_str: &str) -> bool {
    args_str.contains("F_SETLK")
        || args_str.contains("F_SETLKW")
        || args_str.contains("F_GETLK")
        || args_str.contains("F_OFD_")
}

fn extract_strace_return_fd(after_eq: &str) -> Option<i32> {
    let tok = after_eq
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == '<' || c == '(')
        .next()?;
    let fd = tok.parse::<i32>().ok()?;
    if fd >= 0 { Some(fd) } else { None }
}

/// Extracts the leading integer file descriptor from strace args (handling `-y` `3</path>` annotations).
fn extract_first_fd_arg(args_str: &str) -> Option<(i32, Option<String>)> {
    let first = args_str.split(',').next()?.trim();
    if let Some(lt) = first.find('<') {
        let fd = first[..lt].trim().parse::<i32>().ok()?;
        let annotated = first[lt + 1..]
            .strip_suffix('>')
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        return Some((fd, annotated));
    }
    let fd = first.parse::<i32>().ok()?;
    Some((fd, None))
}

/// Parses optional leading `[pid N]` or bare numeric `N` prefix from a strace line.
fn strip_strace_pid_prefix(s: &str) -> (i32, &str) {
    if let Some(after_bracket) = s.strip_prefix("[pid ") {
        if let Some(close_idx) = after_bracket.find(']') {
            let pid_str = after_bracket[..close_idx].trim();
            if let Ok(parsed_tid) = pid_str.parse::<i32>() {
                let rest = after_bracket[close_idx + 1..].trim_start();
                return (parsed_tid, rest);
            }
        }
    }
    if let Some(ws_idx) = s.find(char::is_whitespace) {
        let tok = &s[..ws_idx];
        if !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(parsed_tid) = tok.parse::<i32>() {
                return (parsed_tid, s[ws_idx..].trim_start());
            }
        }
    }
    (0, s)
}

pub fn load_trace_strace(path: &Path) -> Result<Vec<TraceRecord>, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open strace trace {}: {e}", path.display()))?;
    parse_strace_reader(BufReader::new(file))
}

pub fn parse_strace_reader<R: BufRead>(mut reader: R) -> Result<Vec<TraceRecord>, String> {
    let mut records: Vec<TraceRecord> = Vec::new();
    // Maps tid -> (start_t_ms, syscall_name, prefix_before_unfinished)
    let mut pending_unfinished: HashMap<i32, (f64, String, String)> = HashMap::new();
    // Per-TID (tid, fd) -> resolved path table + shared-process fallback updated on open*/close
    let mut fd_table: HashMap<(i32, i32), String> = HashMap::new();
    let mut shared_fd_table: HashMap<i32, String> = HashMap::new();
    let mut base_ts_ms: Option<f64> = None;
    let mut buf = Vec::new();

    while let Some(line) = read_lossy_line(&mut reader, &mut buf)? {
        let mut s = line.trim();
        if s.is_empty() {
            continue;
        }

        let (tid, rest_after_pid) = strip_strace_pid_prefix(s);
        s = rest_after_pid;

        let mut cur_t_ms: f64 = 0.0;
        if let Some(ws_idx) = s.find(char::is_whitespace) {
            let tok = &s[..ws_idx];
            if let Some(abs_ms) = parse_hms_to_ms(tok) {
                let base = *base_ts_ms.get_or_insert(abs_ms);
                let mut rel = abs_ms - base;
                if rel < -43_200_000.0 {
                    rel += 86_400_000.0;
                }
                cur_t_ms = norm_zero(rel.max(0.0));
                s = s[ws_idx..].trim_start();
            }
        }

        if s.starts_with("---") || s.starts_with("+++") {
            continue;
        }

        let assembled_owned: String;
        let (event_t_ms, full_call): (f64, &str) = if let Some(prefix) =
            s.strip_suffix("<unfinished ...>")
        {
            if let Some(open_paren) = prefix.find('(') {
                let pending_sc = prefix[..open_paren].trim().to_string();
                pending_unfinished.insert(tid, (cur_t_ms, pending_sc, prefix.to_string()));
            }
            continue;
        } else if let Some(after_dots) = s.strip_prefix("<... ") {
            if let Some(resumed_idx) = after_dots.find(" resumed>") {
                let resumed_sc = after_dots[..resumed_idx].trim();
                let suffix = &after_dots[resumed_idx + " resumed>".len()..];
                if let Some((start_t_ms, pending_sc, mut prefix)) = pending_unfinished.remove(&tid)
                {
                    if pending_sc != resumed_sc {
                        continue;
                    }
                    prefix.push_str(suffix);
                    assembled_owned = prefix;
                    (start_t_ms, assembled_owned.as_str())
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else {
            (cur_t_ms, s)
        };

        let Some(open_paren) = full_call.find('(') else {
            continue;
        };
        let syscall = full_call[..open_paren].trim();

        let Some(ret_split) = full_call.rfind(") = ") else {
            continue;
        };
        let args_str = &full_call[open_paren + 1..ret_split];
        let after_eq = &full_call[ret_split + 4..];

        if syscall == "close" {
            if let Some((fd, _)) = extract_first_fd_arg(args_str) {
                fd_table.remove(&(tid, fd));
                shared_fd_table.remove(&fd);
            }
            continue;
        }

        let Some(ev_name) = strace_syscall_to_event(syscall) else {
            continue;
        };

        if syscall == "fcntl" && !is_fcntl_lock_args(args_str) {
            continue;
        }

        let path = match ev_name {
            "File.Lock" | "File.Sync" => {
                let Some((fd, annotated)) = extract_first_fd_arg(args_str) else {
                    continue;
                };
                fd_table
                    .get(&(tid, fd))
                    .or_else(|| shared_fd_table.get(&fd))
                    .cloned()
                    .or(annotated)
                    .unwrap_or_else(|| format!("<fd:{fd}>"))
            }
            _ => {
                let Some(mut p) = extract_first_c_quoted(args_str) else {
                    continue;
                };
                if p.is_empty() {
                    continue;
                }
                // Resolve relative paths for *at(dirfd, relpath, ...) syscalls when dirfd is a tracked numeric FD.
                let is_at_syscall = matches!(
                    syscall,
                    "openat"
                        | "openat2"
                        | "newfstatat"
                        | "statx"
                        | "faccessat"
                        | "faccessat2"
                        | "readlinkat"
                );
                if is_at_syscall && !p.starts_with('/') {
                    if let Some((dirfd, annotated)) = extract_first_fd_arg(args_str) {
                        if let Some(dir_path) = fd_table
                            .get(&(tid, dirfd))
                            .or_else(|| shared_fd_table.get(&dirfd))
                            .cloned()
                            .or(annotated)
                        {
                            let base = dir_path.trim_end_matches('/');
                            p = if base.is_empty() {
                                format!("/{p}")
                            } else {
                                format!("{base}/{p}")
                            };
                        }
                    }
                }
                if ev_name == "File.Open" {
                    if let Some(fd) = extract_strace_return_fd(after_eq) {
                        fd_table.insert((tid, fd), p.clone());
                        shared_fd_table.insert(fd, p.clone());
                    }
                }
                p
            }
        };

        let duration_ms = extract_strace_duration_ms(after_eq);
        let errno = extract_strace_errno(after_eq);
        let subsystem = classify_subsystem(ev_name, &path);

        records.push(TraceRecord {
            t_ms: norm_zero(event_t_ms),
            tid,
            process: format!("pid:{tid}"),
            event: ev_name.to_string(),
            subsystem,
            path,
            cold: true,
            state: "strace".to_string(),
            cloud_state: None,
            injected_ms: norm_zero(duration_ms),
            duration_us: Some(norm_zero(duration_ms * 1000.0)),
            queue_wait_ms: 0.0,
            injected_errno: errno,
            matched_rules: Vec::new(),
        });
    }

    Ok(records)
}

/// Stateful RFC-4180 CSV record reader that preserves embedded newlines (`\n`/`\r\n`)
/// inside quoted fields and handles non-UTF8 bytes via lossy UTF-8 conversion.
fn read_csv_record<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<Vec<String>>, String> {
    let mut fields: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut started = false;

    loop {
        let Some(raw_line) = read_lossy_line(reader, buf)? else {
            if !started {
                return Ok(None);
            }
            fields.push(cur);
            return Ok(Some(fields));
        };

        let line = if !started {
            raw_line.trim_start_matches('\u{feff}')
        } else {
            raw_line.as_str()
        }
        .trim_end_matches(['\r', '\n']);
        if !started && line.trim().is_empty() {
            continue;
        }
        if started && in_quotes {
            cur.push('\n');
        }
        started = true;

        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if in_quotes {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        cur.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    cur.push(c);
                }
            } else {
                match c {
                    '"' if cur.is_empty() => {
                        in_quotes = true;
                    }
                    ',' => {
                        fields.push(std::mem::take(&mut cur));
                    }
                    other => cur.push(other),
                }
            }
        }

        if !in_quotes {
            fields.push(cur);
            return Ok(Some(fields));
        }
    }
}

fn procmon_op_to_event(op: &str) -> Option<&'static str> {
    match op.trim() {
        "CreateFile" => Some("File.Open"),
        "QueryBasicInformationFile"
        | "QueryStandardInformationFile"
        | "QueryNetworkOpenInformationFile"
        | "QueryAllInformationFile"
        | "QueryOpen" => Some("File.Stat"),
        "Process Create" => Some("Process.Create"),
        "ReadFile" => Some("File.Read"),
        _ => None,
    }
}

fn procmon_result_to_errno(res: &str) -> Option<i32> {
    let upper = res.trim().to_ascii_uppercase();
    if upper == "SUCCESS" || upper.is_empty() {
        return None;
    }
    if upper.contains("NOT FOUND") {
        Some(libc::ENOENT)
    } else if upper.contains("ACCESS DENIED") || upper.contains("SHARING VIOLATION") {
        Some(libc::EACCES)
    } else {
        Some(-1)
    }
}

pub fn load_trace_procmon(path: &Path) -> Result<Vec<TraceRecord>, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open Procmon CSV {}: {e}", path.display()))?;
    parse_procmon_reader(BufReader::new(file))
}

pub fn parse_procmon_reader<R: BufRead>(mut reader: R) -> Result<Vec<TraceRecord>, String> {
    let mut buf = Vec::new();
    let Some(mut headers) = read_csv_record(&mut reader, &mut buf)? else {
        return Ok(Vec::new());
    };
    if let Some(first) = headers.first_mut() {
        *first = first.trim_start_matches('\u{feff}').to_string();
    }

    let mut col_idx: HashMap<String, usize> = HashMap::new();
    for (idx, h) in headers.iter().enumerate() {
        col_idx.insert(
            h.trim_start_matches('\u{feff}').trim().to_ascii_lowercase(),
            idx,
        );
    }

    let idx_time = col_idx.get("time of day").copied();
    let idx_proc = col_idx.get("process name").copied();
    let idx_pid = col_idx.get("pid").copied();
    let idx_tid = col_idx.get("tid").copied();
    let idx_op = col_idx
        .get("operation")
        .copied()
        .ok_or_else(|| "Procmon CSV missing required 'Operation' column".to_string())?;
    let idx_path = col_idx
        .get("path")
        .copied()
        .ok_or_else(|| "Procmon CSV missing required 'Path' column".to_string())?;
    let idx_result = col_idx.get("result").copied();
    let idx_duration = col_idx.get("duration").copied();

    let mut records: Vec<TraceRecord> = Vec::new();
    let mut base_ts_ms: Option<f64> = None;

    while let Some(cols) = read_csv_record(&mut reader, &mut buf)? {
        let op = cols.get(idx_op).map(|s| s.as_str()).unwrap_or("");
        let Some(ev_name) = procmon_op_to_event(op) else {
            continue;
        };
        let path = cols.get(idx_path).map(|s| s.trim()).unwrap_or("");
        if path.is_empty() {
            continue;
        }

        let t_ms = idx_time
            .and_then(|i| cols.get(i))
            .and_then(|raw| parse_procmon_time_to_ms(raw))
            .map(|abs_ms| {
                let base = *base_ts_ms.get_or_insert(abs_ms);
                let mut rel = abs_ms - base;
                if rel < -43_200_000.0 {
                    rel += 86_400_000.0;
                }
                norm_zero(rel.max(0.0))
            })
            .unwrap_or(0.0);

        let tid: i32 = idx_tid
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i32>().ok())
            .or_else(|| {
                idx_pid
                    .and_then(|i| cols.get(i))
                    .and_then(|s| s.trim().parse::<i32>().ok())
            })
            .unwrap_or(0);

        let proc_name = idx_proc
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let errno = idx_result
            .and_then(|i| cols.get(i))
            .and_then(|s| procmon_result_to_errno(s));

        let duration_ms = idx_duration
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|secs| norm_zero(secs * 1000.0))
            .unwrap_or(0.0);

        let normalized_for_classify = path.replace('\\', "/");
        let subsystem = classify_subsystem(ev_name, &normalized_for_classify);

        records.push(TraceRecord {
            t_ms,
            tid,
            process: proc_name,
            event: ev_name.to_string(),
            subsystem,
            path: path.to_string(),
            cold: true,
            state: "procmon".to_string(),
            cloud_state: None,
            injected_ms: duration_ms,
            duration_us: Some(norm_zero(duration_ms * 1000.0)),
            queue_wait_ms: 0.0,
            injected_errno: errno,
            matched_rules: Vec::new(),
        });
    }

    Ok(records)
}
