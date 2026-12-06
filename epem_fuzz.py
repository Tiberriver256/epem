#!/usr/bin/env python3
"""Hegel-style property, seed-search, and shrinking driver for epem against live codex."""

import argparse
import asyncio
import base64
import http.server
import json
import os
import random
import shlex
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

EPEM_DIR = Path(__file__).resolve().parent
DEFAULT_EPEM_BIN = Path(
    os.environ.get(
        "EPEM_BIN",
        "/home/tiberriver256/.bb/thread-storage/thr_5askpwykpz/target_epem/release/epem",
    )
)
DEFAULT_CODEX_BIN = Path(
    os.environ.get(
        "CODEX_BIN",
        "/home/tiberriver256/.local/share/mise/installs/codex/latest/bin/codex",
    )
)
DEFAULT_REPO_ROOT = Path("/home/tiberriver256/repos/codex")


@dataclass
class TrialConfig:
    scenarios: list[str]
    seed: int
    event_filter: Optional[list[str]] = None
    path_filter: Optional[str] = None
    fault_index: Optional[int] = None


@dataclass
class TrialOutcome:
    failed: bool
    reason: str
    elapsed_ms: float
    exit_code: Optional[int]
    report: dict[str, Any] = field(default_factory=dict)
    fault_events: list[dict[str, Any]] = field(default_factory=list)
    active_events: list[str] = field(default_factory=list)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def ws_connect(host: str, port: int):
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode())
    await writer.drain()
    resp = await reader.readuntil(b"\r\n\r\n")
    if b"101" not in resp:
        raise RuntimeError(f"websocket upgrade failed: {resp!r}")
    return reader, writer


async def ws_send_text(writer, text: str):
    payload = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    writer.write(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
    await writer.drain()


async def ws_recv_json(reader, timeout: float = 20.0):
    while True:
        b1, b2 = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        opcode, masked, length = b1 & 0x0F, (b2 & 0x80) != 0, b2 & 0x7F
        if length == 126:
            length = struct.unpack(
                "!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            )[0]
        elif length == 127:
            length = struct.unpack(
                "!Q", await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
            )[0]
        mask = (
            await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
            if masked
            else None
        )
        payload = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if opcode == 1:
            return json.loads(payload.decode("utf-8"))
        if opcode == 8:
            return None


async def rpc_call(r, w, req_id: int, method: str, params: dict, timeout: float):
    await ws_send_text(
        w, json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
    )
    while True:
        msg = await ws_recv_json(r, timeout=timeout)
        if msg is None:
            raise RuntimeError(f"websocket closed before response to {method}")
        if msg.get("id") == req_id:
            return msg


def terminate_epem_child(epem_pid: int):
    """Send SIGTERM to traced child of epem so epem finishes and writes its report cleanly."""
    targets = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
            if ppid == epem_pid:
                targets.append(int(entry))
        except Exception:
            pass
    for cpid in targets:
        try:
            os.kill(cpid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def build_epem_cmd(
    epem_bin: Path,
    cfg: TrialConfig,
    target_cmd: list[str],
    report_path: Optional[Path] = None,
    trace_path: Optional[Path] = None,
    use_cgroup: bool = False,
    memory_max: str = "1G",
    cpu_quota: str = "100%",
) -> list[str]:
    cmd: list[str] = []
    if use_cgroup:
        cmd.extend(
            [
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                "-p",
                f"MemoryMax={memory_max}",
                "-p",
                f"CPUQuota={cpu_quota}",
                "--",
            ]
        )
    cmd.append(str(epem_bin))
    for sc in cfg.scenarios:
        cmd.extend(["--scenario", sc])
    cmd.extend(["--seed", str(cfg.seed)])
    if cfg.event_filter:
        cmd.extend(["--event-filter", ",".join(sorted(cfg.event_filter))])
    if cfg.path_filter:
        cmd.extend(["--path-filter", cfg.path_filter])
    if cfg.fault_index is not None:
        cmd.extend(["--fault-index", str(cfg.fault_index)])
    if report_path is not None:
        cmd.extend(["--report", str(report_path)])
    if trace_path is not None:
        cmd.extend(["--trace", str(trace_path)])
    cmd.append("--")
    cmd.extend(target_cmd)
    return cmd


def parse_trace(trace_path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    faults: list[dict[str, Any]] = []
    active: set[str] = set()
    if not trace_path.exists():
        return faults, []
    with trace_path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("injected_errno") is not None:
                faults.append(rec)
                active.add(rec["event"])
            elif rec.get("injected_ms", 0.0) > 0.0:
                active.add(rec["event"])
    return faults, sorted(active)


def seed_codex_home(home_dir: Path):
    home_dir.mkdir(parents=True, exist_ok=True)
    (home_dir / "config.toml").write_text('model = "gpt-5.2"\n')


async def run_app_server_trial(
    epem_bin: Path,
    codex_bin: Path,
    repo_root: Path,
    cfg: TrialConfig,
    timeout_sec: float,
    use_cgroup: bool,
    memory_max: str,
    cpu_quota: str,
) -> TrialOutcome:
    work = Path(tempfile.mkdtemp(prefix="epem_fuzz_as_"))
    home = work / "codex_home"
    report_path = work / "report.json"
    trace_path = work / "trace.jsonl"
    seed_codex_home(home)
    port = free_port()
    target_cmd = [str(codex_bin), "app-server", "--listen", f"ws://127.0.0.1:{port}"]
    cmd = build_epem_cmd(
        epem_bin,
        cfg,
        target_cmd,
        report_path=report_path,
        trace_path=trace_path,
        use_cgroup=use_cgroup,
        memory_max=memory_max,
        cpu_quota=cpu_quota,
    )
    env = os.environ.copy()
    env["CODEX_HOME"] = str(home)

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    failed = False
    reason = "ok"
    try:
        r = w = None
        deadline = time.perf_counter() + timeout_sec
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                err_txt = proc.stderr.read().strip() if proc.stderr else ""
                failed = True
                reason = f"early-exit rc={proc.returncode}: {err_txt[:200]}"
                break
            try:
                r, w = await ws_connect("127.0.0.1", port)
                break
            except Exception:
                await asyncio.sleep(0.05)
        if not failed and (r is None or w is None):
            failed = True
            reason = f"timeout waiting for app-server listen ({timeout_sec}s)"
        elif not failed:
            try:
                rem = max(2.0, deadline - time.perf_counter())
                resp1 = await rpc_call(
                    r,
                    w,
                    1,
                    "initialize",
                    {
                        "clientInfo": {"name": "epem-fuzz", "version": "0.1"},
                        "capabilities": {"experimentalApi": True},
                    },
                    timeout=rem,
                )
                if "error" in resp1:
                    failed = True
                    reason = f"initialize error: {resp1['error']}"
                if not failed:
                    await ws_send_text(
                        w, json.dumps({"jsonrpc": "2.0", "method": "initialized"})
                    )
                    rem = max(2.0, deadline - time.perf_counter())
                    resp2 = await rpc_call(
                        r, w, 2, "skills/list", {"cwds": [str(repo_root)]}, timeout=rem
                    )
                    if "error" in resp2:
                        failed = True
                        reason = f"skills/list error: {resp2['error']}"
                if not failed:
                    rem = max(2.0, deadline - time.perf_counter())
                    resp3 = await rpc_call(
                        r,
                        w,
                        3,
                        "config/value/write",
                        {
                            "keyPath": "model",
                            "value": "gpt-5.3",
                            "mergeStrategy": "replace",
                        },
                        timeout=rem,
                    )
                    if "error" in resp3:
                        failed = True
                        reason = f"config/value/write error: {resp3['error']}"
            except asyncio.TimeoutError:
                failed = True
                reason = f"RPC timeout ({timeout_sec}s)"
            except Exception as exc:
                failed = True
                reason = f"RPC exception: {exc}"
            finally:
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass
    finally:
        if proc.poll() is None:
            terminate_epem_child(proc.pid)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        report = json.loads(report_path.read_text()) if report_path.exists() else {}
        faults, active = parse_trace(trace_path)
        exit_code = proc.returncode
        shutil.rmtree(work, ignore_errors=True)

    return TrialOutcome(
        failed=failed,
        reason=reason,
        elapsed_ms=elapsed_ms,
        exit_code=exit_code,
        report=report,
        fault_events=faults,
        active_events=active,
    )


class _MockResponsesHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = b'{"object":"list","data":[{"id":"gpt-5.2","object":"model"}]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 0:
            self.rfile.read(n)
        payload = {
            "type": "response.completed",
            "response": {
                "id": "resp_fuzz_1",
                "status": "completed",
                "usage": {"input_tokens": 5, "output_tokens": 1, "total_tokens": 6},
                "output": [
                    {
                        "id": "msg_fuzz_1",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{"type": "output_text", "text": "ok"}],
                    }
                ],
            },
        }
        body = f"event: response.completed\ndata: {json.dumps(payload)}\n\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _MockServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_mock_responses_server():
    srv = _MockServer(("127.0.0.1", 0), _MockResponsesHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


async def run_exec_trial(
    epem_bin: Path,
    codex_bin: Path,
    repo_root: Path,
    cfg: TrialConfig,
    timeout_sec: float,
    use_cgroup: bool,
    memory_max: str,
    cpu_quota: str,
    mock_port: int,
) -> TrialOutcome:
    work = Path(tempfile.mkdtemp(prefix="epem_fuzz_exec_"))
    home = work / "codex_home"
    report_path = work / "report.json"
    trace_path = work / "trace.jsonl"
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.toml").write_text(
        f'model = "gpt-5.2"\n'
        f'model_provider = "epem_local"\n'
        f'check_for_update_on_startup = false\n'
        f'[model_providers.epem_local]\n'
        f'name = "epem_local"\n'
        f'base_url = "http://127.0.0.1:{mock_port}/v1"\n'
        f'env_key = "OPENAI_API_KEY"\n'
        f'wire_api = "responses"\n'
    )
    (home / "auth.json").write_text(json.dumps({"OPENAI_API_KEY": "sk-epem-dummy"}))

    target_cmd = [
        str(codex_bin),
        "exec",
        "--trust",
        "--json",
        "-C",
        str(repo_root),
        "--skip-git-repo-check",
        "say ok",
    ]
    cmd = build_epem_cmd(
        epem_bin,
        cfg,
        target_cmd,
        report_path=report_path,
        trace_path=trace_path,
        use_cgroup=use_cgroup,
        memory_max=memory_max,
        cpu_quota=cpu_quota,
    )
    env = os.environ.copy()
    env["CODEX_HOME"] = str(home)
    env["OPENAI_API_KEY"] = "sk-epem-dummy"

    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    failed = False
    reason = "ok"
    try:
        try:
            stdout, stderr = proc.communicate(timeout=timeout_sec)
            if proc.returncode != 0:
                failed = True
                reason = f"exec rc={proc.returncode}: {(stderr or stdout).strip()[:220]}"
        except subprocess.TimeoutExpired:
            failed = True
            reason = f"exec timeout ({timeout_sec}s)"
            terminate_epem_child(proc.pid)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    finally:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        report = json.loads(report_path.read_text()) if report_path.exists() else {}
        faults, active = parse_trace(trace_path)
        exit_code = proc.returncode
        shutil.rmtree(work, ignore_errors=True)

    return TrialOutcome(
        failed=failed,
        reason=reason,
        elapsed_ms=elapsed_ms,
        exit_code=exit_code,
        report=report,
        fault_events=faults,
        active_events=active,
    )


def generate_schedule(rng: random.Random, scenarios_dir: Path, tmp_dir: Path, idx: int) -> TrialConfig:
    rt = str(scenarios_dir / "realtime-file-inspection.yaml")
    ac = str(scenarios_dir / "app-control.yaml")
    hv = str(scenarios_dir / "enterprise-heavy.yaml")
    av = str(scenarios_dir / "av-rename-lock.yaml")

    seed = rng.randint(1, 999_999)
    choice = idx % 4
    if choice == 0:
        return TrialConfig(scenarios=[rt, ac, av], seed=seed)
    if choice == 1:
        return TrialConfig(scenarios=[hv, av], seed=seed)
    if choice == 2:
        # Dynamic cloud-degraded + aggressive burst scenario for tail-latency probing
        dyn = tmp_dir / f"dyn_cloud_burst_{idx}.yaml"
        dyn.write_text(
            f"""apiVersion: epem.dev/v1alpha1
kind: EndpointScenario
metadata:
  name: fuzz-cloud-burst-{idx}
spec:
  seed: {seed}
  queues:
    scanner:
      workers: {rng.choice([1, 2, 3])}
  latentVariables:
    cloud:
      initial: degraded
      states:
        degraded:
          delayMultiplier: 1.5
          tailProbability: 0.35
          tailExtraMs: 600.0
          transitions:
            - to: unavailable
              afterEvents: 2
        unavailable:
          delayMultiplier: 2.0
          tailProbability: 0.65
          tailExtraMs: 1200.0
  states:
    normal:
      delayMultiplier: 1.0
      rules:
        - name: fuzz-proc-cloud
          events: [Process.Create]
          delay:
            medianMs: 40.0
            p99Ms: 180.0
            queue: scanner
          cloudTail:
            variable: cloud
            probability: 0.35
            extraMs: 600.0
      transitions:
        - to: scan_burst
          eventCountInWindow:
            count: 60
            windowSec: 2.0
    scan_burst:
      delayMultiplier: 2.2
      transitions:
        - to: normal
          afterSec: 3.0
"""
        )
        return TrialConfig(scenarios=[str(dyn), av], seed=seed)
    return TrialConfig(scenarios=[ac, av], seed=seed)


async def try_with_seed_fallback(
    runner, base_cfg: TrialConfig, candidate_seeds: list[int]
) -> Optional[tuple[TrialConfig, TrialOutcome]]:
    seen: set[int] = set()
    for s in candidate_seeds:
        if s in seen:
            continue
        seen.add(s)
        cand = TrialConfig(
            scenarios=base_cfg.scenarios,
            seed=s,
            event_filter=base_cfg.event_filter,
            path_filter=base_cfg.path_filter,
            fault_index=base_cfg.fault_index,
        )
        out = await runner(cand)
        if out.failed:
            return cand, out
    return None


async def shrink_failure(
    runner,
    failing_cfg: TrialConfig,
    failing_outcome: TrialOutcome,
) -> tuple[TrialConfig, TrialOutcome, list[str]]:
    log: list[str] = []
    best_cfg = failing_cfg
    best_out = failing_outcome
    probe_seeds = [0, 1, 2, 3, 4, 5, 7, 11]

    # 1. Drop redundant scenario files one by one (allowing PRNG re-alignment via small seeds)
    if len(best_cfg.scenarios) > 1:
        changed = True
        while changed and len(best_cfg.scenarios) > 1:
            changed = False
            for idx in range(len(best_cfg.scenarios)):
                cand_scenarios = best_cfg.scenarios[:idx] + best_cfg.scenarios[idx + 1 :]
                res = await try_with_seed_fallback(
                    runner,
                    TrialConfig(
                        scenarios=cand_scenarios,
                        seed=best_cfg.seed,
                        event_filter=best_cfg.event_filter,
                        path_filter=best_cfg.path_filter,
                        fault_index=best_cfg.fault_index,
                    ),
                    [best_cfg.seed] + probe_seeds,
                )
                if res is not None:
                    cand, out = res
                    log.append(f"dropped scenario {Path(best_cfg.scenarios[idx]).name} (seed={cand.seed})")
                    best_cfg = cand
                    best_out = out
                    changed = True
                    break

    # 2. Shrink active event set via --event-filter
    cand_events = sorted(
        {f["event"] for f in best_out.fault_events} or set(best_out.active_events)
    )
    if cand_events:
        res = await try_with_seed_fallback(
            runner,
            TrialConfig(
                scenarios=best_cfg.scenarios,
                seed=best_cfg.seed,
                event_filter=cand_events,
                path_filter=best_cfg.path_filter,
                fault_index=best_cfg.fault_index,
            ),
            [best_cfg.seed] + probe_seeds,
        )
        if res is not None:
            cand, out = res
            log.append(f"restricted events to {cand_events} (seed={cand.seed})")
            best_cfg = cand
            best_out = out
            i = 0
            while len(best_cfg.event_filter or []) > 1 and i < len(best_cfg.event_filter or []):
                ev_list = list(best_cfg.event_filter or [])
                reduced = ev_list[:i] + ev_list[i + 1 :]
                res2 = await try_with_seed_fallback(
                    runner,
                    TrialConfig(
                        scenarios=best_cfg.scenarios,
                        seed=best_cfg.seed,
                        event_filter=reduced,
                        path_filter=best_cfg.path_filter,
                        fault_index=best_cfg.fault_index,
                    ),
                    [best_cfg.seed] + probe_seeds,
                )
                if res2 is not None:
                    cand2, out2 = res2
                    log.append(f"removed event {ev_list[i]} (seed={cand2.seed})")
                    best_cfg = cand2
                    best_out = out2
                else:
                    i += 1

    # 3. Shrink path scope to the exact failing filename glob if faults occurred
    if best_out.fault_events:
        seen_globs: list[str] = []
        for fe in best_out.fault_events:
            p = fe.get("path", "")
            base = os.path.basename(p)
            if base:
                glob = f"**/{base}"
                if glob not in seen_globs:
                    seen_globs.append(glob)
        for glob in seen_globs:
            res = await try_with_seed_fallback(
                runner,
                TrialConfig(
                    scenarios=best_cfg.scenarios,
                    seed=best_cfg.seed,
                    event_filter=best_cfg.event_filter,
                    path_filter=glob,
                    fault_index=best_cfg.fault_index,
                ),
                [best_cfg.seed] + probe_seeds,
            )
            if res is not None:
                cand, out = res
                log.append(f"narrowed path filter to {glob} (seed={cand.seed})")
                best_cfg = cand
                best_out = out
                break

    # 4. Isolate single fault index if multiple faults fired
    if best_out.fault_events:
        for fidx in range(1, min(len(best_out.fault_events) + 1, 6)):
            res = await try_with_seed_fallback(
                runner,
                TrialConfig(
                    scenarios=best_cfg.scenarios,
                    seed=best_cfg.seed,
                    event_filter=best_cfg.event_filter,
                    path_filter=best_cfg.path_filter,
                    fault_index=fidx,
                ),
                [best_cfg.seed] + probe_seeds,
            )
            if res is not None:
                cand, out = res
                log.append(f"isolated fault index {fidx} (seed={cand.seed})")
                best_cfg = cand
                best_out = out
                break

    # 5. Shrink seed to smallest reproducing integer
    for small_seed in [0, 1, 2, 3, 4, 5, 7, 11, 13, 17, 42]:
        if small_seed >= best_cfg.seed:
            break
        cand = TrialConfig(
            scenarios=best_cfg.scenarios,
            seed=small_seed,
            event_filter=best_cfg.event_filter,
            path_filter=best_cfg.path_filter,
            fault_index=best_cfg.fault_index,
        )
        out = await runner(cand)
        if out.failed:
            log.append(f"shrunk seed {best_cfg.seed} -> {small_seed}")
            best_cfg = cand
            best_out = out
            break

    return best_cfg, best_out, log


def format_replay_command(
    epem_bin: Path,
    codex_bin: Path,
    target: str,
    repo_root: Path,
    cfg: TrialConfig,
    use_cgroup: bool,
    memory_max: str,
    cpu_quota: str,
) -> str:
    if target == "app-server":
        tcmd = [str(codex_bin), "app-server", "--listen", "ws://127.0.0.1:0"]
    else:
        tcmd = [
            str(codex_bin),
            "exec",
            "--trust",
            "--json",
            "-C",
            str(repo_root),
            "--skip-git-repo-check",
            "say ok",
        ]
    parts = build_epem_cmd(
        epem_bin,
        cfg,
        tcmd,
        use_cgroup=use_cgroup,
        memory_max=memory_max,
        cpu_quota=cpu_quota,
    )
    return " ".join(shlex.quote(p) for p in parts)


async def async_main(args) -> int:
    epem_bin = Path(args.epem)
    codex_bin = Path(args.codex)
    repo_root = Path(args.repo)
    scenarios_dir = Path(args.scenarios_dir)

    rng = random.Random(args.base_seed)
    tmp_dir = Path(tempfile.mkdtemp(prefix="epem_fuzz_dyn_"))
    mock_srv = None
    mock_port = 0
    if args.target == "exec":
        mock_srv, mock_port = start_mock_responses_server()

    async def runner(cfg: TrialConfig) -> TrialOutcome:
        if args.target == "app-server":
            return await run_app_server_trial(
                epem_bin,
                codex_bin,
                repo_root,
                cfg,
                args.timeout_sec,
                args.cgroup,
                args.memory_max,
                args.cpu_quota,
            )
        return await run_exec_trial(
            epem_bin,
            codex_bin,
            repo_root,
            cfg,
            args.timeout_sec,
            args.cgroup,
            args.memory_max,
            args.cpu_quota,
            mock_port,
        )

    trials_summary: list[dict[str, Any]] = []
    first_failure: Optional[tuple[TrialConfig, TrialOutcome]] = None

    try:
        for i in range(args.trials):
            cfg = generate_schedule(rng, scenarios_dir, tmp_dir, i)
            out = await runner(cfg)
            trials_summary.append(
                {
                    "trial": i,
                    "seed": cfg.seed,
                    "scenarios": [Path(s).name for s in cfg.scenarios],
                    "failed": out.failed,
                    "reason": out.reason,
                    "elapsed_ms": round(out.elapsed_ms, 1),
                    "injected_errors": out.report.get("total_injected_errors", 0),
                    "injected_ms": out.report.get("total_injected_ms", 0.0),
                }
            )
            status = "FAIL" if out.failed else "PASS"
            print(
                f"[trial {i + 1}/{args.trials}] {status} seed={cfg.seed} "
                f"scenarios={[Path(s).name for s in cfg.scenarios]} "
                f"ms={out.elapsed_ms:.1f} reason={out.reason}",
                flush=True,
            )
            if out.failed and first_failure is None:
                first_failure = (cfg, out)
                if args.stop_on_first_failure:
                    break

        result: dict[str, Any] = {
            "target": args.target,
            "base_seed": args.base_seed,
            "cgroup": args.cgroup,
            "trials_run": len(trials_summary),
            "failures_found": sum(1 for t in trials_summary if t["failed"]),
            "trials": trials_summary,
        }

        if first_failure is not None:
            orig_cfg, orig_out = first_failure
            print("\nShrinking first failure...", flush=True)
            shrunk_cfg, shrunk_out, shrink_steps = await shrink_failure(
                runner, orig_cfg, orig_out
            )
            # Re-verify shrunk configuration deterministically
            verify_out = await runner(shrunk_cfg)
            replay_cmd = format_replay_command(
                epem_bin,
                codex_bin,
                args.target,
                repo_root,
                shrunk_cfg,
                args.cgroup,
                args.memory_max,
                args.cpu_quota,
            )
            result["shrunk"] = {
                "config": asdict(shrunk_cfg),
                "reason": shrunk_out.reason,
                "shrink_steps": shrink_steps,
                "replay_verified": verify_out.failed,
                "replay_verify_reason": verify_out.reason,
                "replay_command": replay_cmd,
                "fault_events": shrunk_out.fault_events[:5],
            }
            print("Shrink steps:")
            for step in shrink_steps:
                print(f"  - {step}")
            print(f"Replay verified: {verify_out.failed} ({verify_out.reason})")
            print(f"Replay command:\n  {replay_cmd}")
        else:
            print("\nNo failures found across trials.")

        if args.out_json:
            Path(args.out_json).write_text(json.dumps(result, indent=2))
            print(f"\nWrote fuzz summary to {args.out_json}")
    finally:
        if mock_srv is not None:
            mock_srv.shutdown()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return 0


def main():
    p = argparse.ArgumentParser(
        description="Hegel-style seed search and shrinking fuzz driver for epem."
    )
    p.add_argument("--epem", default=str(DEFAULT_EPEM_BIN))
    p.add_argument("--codex", default=str(DEFAULT_CODEX_BIN))
    p.add_argument("--repo", default=str(DEFAULT_REPO_ROOT))
    p.add_argument("--scenarios-dir", default=str(EPEM_DIR / "scenarios"))
    p.add_argument("--target", choices=["app-server", "exec"], default="app-server")
    p.add_argument("--trials", type=int, default=6)
    p.add_argument("--base-seed", type=int, default=47291)
    p.add_argument("--timeout-sec", type=float, default=20.0)
    p.add_argument("--cgroup", action="store_true", help="Run inside systemd-run --user --scope limits")
    p.add_argument("--memory-max", default="1G")
    p.add_argument("--cpu-quota", default="100%")
    p.add_argument("--stop-on-first-failure", action="store_true")
    p.add_argument("--out-json", default=None)
    args = p.parse_args()
    sys.exit(asyncio.run(async_main(args)))


if __name__ == "__main__":
    main()
