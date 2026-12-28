"""OS-aware traceroute diagnostic service without fabricating intermediate hops."""

from __future__ import annotations

import platform
import re
import subprocess
import time
from collections.abc import Iterator
from typing import Any

from config import Config
from services.network_info_service import get_primary_local_ip
from utils.validators import validate_host, validate_max_hops, validate_timeout_sec

_HOP_LINE_RE = re.compile(r"^\s*(\d{1,2})\s+(.*)$")
_RTT_TOKEN_RE = re.compile(r"([<]?\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_IP_BRACKET_RE = re.compile(r"\[([0-9a-fA-F:.]+)\]|\(([0-9a-fA-F:.]+)\)")
_BARE_IP_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})\b"
)


def build_traceroute_command(
    target: str,
    max_hops: int = Config.DEFAULT_MAX_HOPS,
    timeout_sec: int = Config.DEFAULT_TRACEROUTE_TIMEOUT_SEC,
    os_name: str | None = None,
) -> list[str]:
    """Build a safe OS-specific traceroute argument list."""
    detected = (os_name or platform.system()).strip()
    if detected == "Windows":
        timeout_ms = int(timeout_sec) * 1000
        return ["tracert", "-h", str(max_hops), "-w", str(timeout_ms), target]
    return ["traceroute", "-m", str(max_hops), "-w", str(timeout_sec), target]


def parse_traceroute_output(stdout: str) -> list[dict[str, Any]]:
    """Parse real Windows tracert or POSIX traceroute output into hop objects."""
    hops: list[dict[str, Any]] = []

    for line in stdout.splitlines():
        hop_match = _HOP_LINE_RE.match(line)
        if not hop_match:
            continue

        hop_num = int(hop_match.group(1))
        rest = hop_match.group(2).strip()

        rtts: list[float] = []
        for rtt_match in _RTT_TOKEN_RE.finditer(rest):
            token = rtt_match.group(1)
            if token.startswith("<"):
                val = float(token[1:])
                rtts.append(0.5 if val <= 1.0 else round(val, 3))
            else:
                rtts.append(round(float(token), 3))

        ip_addr: str | None = None
        hostname: str | None = None

        lower_rest = rest.lower()
        is_timeout = (
            "request timed out" in lower_rest
            or (not rtts and "*" in rest and _BARE_IP_RE.search(rest) is None)
        )

        if not is_timeout:
            bracket_match = _IP_BRACKET_RE.search(rest)
            if bracket_match:
                ip_addr = bracket_match.group(1) or bracket_match.group(2)
                # Extract hostname immediately preceding bracketed/parenthesized IP.
                before = rest[: bracket_match.start()].strip()
                tokens = before.split()
                if tokens:
                    candidate = tokens[-1]
                    if candidate not in ("*", "ms") and not _RTT_TOKEN_RE.fullmatch(candidate):
                        hostname = candidate
            else:
                bare_match = _BARE_IP_RE.search(rest)
                if bare_match:
                    ip_addr = bare_match.group(1)

        avg_rtt = round(sum(rtts) / len(rtts), 3) if rtts else None
        status = "timeout" if (is_timeout or (ip_addr is None and not rtts)) else "ok"

        hops.append(
            {
                "hop": hop_num,
                "ip": ip_addr,
                "hostname": hostname if hostname != ip_addr else None,
                "rtts_ms": rtts,
                "avg_rtt_ms": avg_rtt,
                "status": status,
            }
        )

    return hops


def run_traceroute(
    target: str,
    max_hops: int = Config.DEFAULT_MAX_HOPS,
    timeout_sec: int = Config.DEFAULT_TRACEROUTE_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Execute traceroute safely and return observed hops."""
    clean_target = validate_host(target)
    clean_hops = validate_max_hops(max_hops)
    clean_timeout = validate_timeout_sec(timeout_sec)
    local_ip = get_primary_local_ip()

    os_name = platform.system()
    cmd = build_traceroute_command(clean_target, clean_hops, clean_timeout, os_name=os_name)
    binary = cmd[0]
    subprocess_timeout = Config.TRACEROUTE_SUBPROCESS_TIMEOUT_SEC

    start = time.perf_counter()
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            shell=False,
            timeout=subprocess_timeout,
            check=False,
        )
    except FileNotFoundError:
        return {
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "status": "error",
            "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "hop_count": 0,
            "responding_hops": 0,
            "hops": [],
            "local_ip": local_ip,
            "error": (
                f"The system '{binary}' utility is not installed or not available in PATH."
            ),
            "raw_output": "",
        }
    except subprocess.TimeoutExpired:
        return {
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "status": "warning",
            "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "hop_count": 0,
            "responding_hops": 0,
            "hops": [],
            "local_ip": local_ip,
            "error": f"Traceroute timed out after {subprocess_timeout} seconds.",
            "raw_output": "",
        }
    except OSError as exc:
        return {
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "status": "error",
            "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
            "hop_count": 0,
            "responding_hops": 0,
            "hops": [],
            "local_ip": local_ip,
            "error": f"Failed to run {binary}: {exc.strerror or exc.__class__.__name__}.",
            "raw_output": "",
        }

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
    combined_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part).strip()
    hops = parse_traceroute_output(combined_output)
    responding = sum(1 for hop in hops if hop["status"] == "ok")

    if not hops and completed.returncode != 0:
        status = "error"
        error_msg = f"{binary} failed with exit code {completed.returncode}."
    elif responding == 0:
        status = "unreachable"
        error_msg = "No hops responded along the route."
    elif responding < len(hops):
        status = "warning"
        error_msg = None
    else:
        status = "success"
        error_msg = None

    return {
        "target": clean_target,
        "os": os_name,
        "command": " ".join(cmd),
        "status": status,
        "duration_ms": elapsed_ms,
        "hop_count": len(hops),
        "responding_hops": responding,
        "hops": hops,
        "local_ip": local_ip,
        "error": error_msg,
        "raw_output": combined_output[:6000],
    }


def stream_traceroute_hops(
    target: str,
    max_hops: int = Config.DEFAULT_MAX_HOPS,
    timeout_sec: int = Config.DEFAULT_TRACEROUTE_TIMEOUT_SEC,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield traceroute events line-by-line for Server-Sent Events streaming."""
    clean_target = validate_host(target)
    clean_hops = validate_max_hops(max_hops)
    clean_timeout = validate_timeout_sec(timeout_sec)
    local_ip = get_primary_local_ip()

    os_name = platform.system()
    cmd = build_traceroute_command(clean_target, clean_hops, clean_timeout, os_name=os_name)
    binary = cmd[0]
    subprocess_timeout = Config.TRACEROUTE_SUBPROCESS_TIMEOUT_SEC

    yield (
        "meta",
        {
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "max_hops": clean_hops,
        },
    )

    start = time.perf_counter()
    raw_lines: list[str] = []
    hops: list[dict[str, Any]] = []
    proc: subprocess.Popen[str] | None = None
    timed_out = False

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            shell=False,
            bufsize=1,
        )
    except FileNotFoundError:
        err = f"The system '{binary}' utility is not installed or not available in PATH."
        yield ("error", {"error": err})
        yield (
            "done",
            {
                "target": clean_target,
                "os": os_name,
                "command": " ".join(cmd),
                "status": "error",
                "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
                "hop_count": 0,
                "responding_hops": 0,
                "hops": [],
                "local_ip": local_ip,
                "error": err,
                "raw_output": "",
            },
        )
        return
    except OSError as exc:
        err = f"Failed to run {binary}: {exc.strerror or exc.__class__.__name__}."
        yield ("error", {"error": err})
        yield (
            "done",
            {
                "target": clean_target,
                "os": os_name,
                "command": " ".join(cmd),
                "status": "error",
                "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
                "hop_count": 0,
                "responding_hops": 0,
                "hops": [],
                "local_ip": local_ip,
                "error": err,
                "raw_output": "",
            },
        )
        return

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if (time.perf_counter() - start) > subprocess_timeout:
                timed_out = True
                break
            clean_line = line.rstrip("\r\n")
            raw_lines.append(clean_line)
            yield ("raw", {"line": clean_line})
            parsed = parse_traceroute_output(clean_line)
            for hop in parsed:
                hops.append(hop)
                yield ("hop", hop)
        if not timed_out:
            proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
    responding = sum(1 for hop in hops if hop["status"] == "ok")
    if timed_out:
        status = "warning"
        error_msg = f"Traceroute timed out after {subprocess_timeout} seconds."
    elif not hops and proc is not None and proc.returncode not in (0, None):
        status = "error"
        error_msg = f"{binary} failed with exit code {proc.returncode}."
    elif responding == 0:
        status = "unreachable"
        error_msg = "No hops responded along the route."
    elif responding < len(hops):
        status = "warning"
        error_msg = None
    else:
        status = "success"
        error_msg = None

    yield (
        "done",
        {
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "status": status,
            "duration_ms": elapsed_ms,
            "hop_count": len(hops),
            "responding_hops": responding,
            "hops": hops,
            "local_ip": local_ip,
            "error": error_msg,
            "raw_output": "\n".join(raw_lines)[:6000],
        },
    )
