"""OS-aware ICMP ping and connectivity diagnostic service."""

from __future__ import annotations

import platform
import re
import subprocess
from typing import Any

from config import Config
from services.network_info_service import get_primary_local_ip
from utils.validators import validate_host, validate_probe_count, validate_timeout_sec

# Match RTT samples across Windows and POSIX ping output.
_RTT_RE = re.compile(r"time\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
_POSIX_SEQ_RTT_RE = re.compile(
    r"icmp_seq\s*=\s*(\d+).*?time\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms",
    re.IGNORECASE,
)
_WIN_TIMEOUT_RE = re.compile(
    r"request timed out|destination (?:host|net) unreachable|transmit failed|general failure",
    re.IGNORECASE,
)
_WIN_PACKET_RE = re.compile(
    r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+),\s*Lost\s*=\s*(\d+)",
    re.IGNORECASE,
)
_POSIX_PACKET_RE = re.compile(
    r"(\d+)\s+packets\s+transmitted,\s*(\d+)\s+(?:packets\s+)?received",
    re.IGNORECASE,
)


def build_ping_command(
    target: str,
    count: int = Config.DEFAULT_PING_COUNT,
    timeout_sec: int = Config.DEFAULT_PING_TIMEOUT_SEC,
    os_name: str | None = None,
) -> list[str]:
    """Build a safe subprocess argument list for the detected operating system."""
    detected = (os_name or platform.system()).strip()
    if detected == "Windows":
        timeout_ms = int(timeout_sec) * 1000
        return ["ping", "-n", str(count), "-w", str(timeout_ms), target]
    if detected == "Darwin":
        # macOS ping expects -W timeout in milliseconds.
        timeout_ms = int(timeout_sec) * 1000
        return ["ping", "-c", str(count), "-W", str(timeout_ms), target]
    # Linux and other POSIX systems expect -W timeout in seconds.
    return ["ping", "-c", str(count), "-W", str(timeout_sec), target]


def calculate_packet_loss_pct(sent: int, lost: int) -> float:
    """Compute packet loss percentage safely, guarding against division by zero."""
    if sent <= 0:
        return 0.0
    bounded_lost = max(0, min(lost, sent))
    return round((bounded_lost / sent) * 100.0, 2)


def _parse_rtt_value(operator: str, value_text: str) -> float:
    value = float(value_text)
    if operator == "<" and value <= 1.0:
        return 0.5
    return round(value, 3)


def parse_ping_output(stdout: str, requested_count: int) -> dict[str, Any]:
    """Extract real packet counts, RTT samples, and per-probe sequence ordering."""
    rtts_ms: list[float] = []
    seq_entries: list[tuple[int, float]] = []

    for match in _POSIX_SEQ_RTT_RE.finditer(stdout):
        seq = int(match.group(1))
        rtt = _parse_rtt_value(match.group(2), match.group(3))
        seq_entries.append((seq, rtt))

    samples: list[dict[str, Any]] = []
    if seq_entries:
        # Normalize 0-based macOS icmp_seq to 1-based probe numbering.
        offset = 1 if min(seq for seq, _ in seq_entries) == 0 else 0
        seq_map = {seq + offset: rtt for seq, rtt in seq_entries}
        rtts_ms = [rtt for _, rtt in sorted(seq_entries, key=lambda pair: pair[0])]
        highest_seq = max(seq_map.keys())
        win_match = _WIN_PACKET_RE.search(stdout)
        posix_match = _POSIX_PACKET_RE.search(stdout)
        total_expected = (
            int(posix_match.group(1))
            if posix_match
            else int(win_match.group(1))
            if win_match
            else max(requested_count, highest_seq)
        )
        total_slots = max(total_expected, highest_seq)
        for idx in range(1, total_slots + 1):
            if idx in seq_map:
                samples.append({"probe": idx, "rtt_ms": seq_map[idx], "status": "ok"})
            else:
                samples.append({"probe": idx, "rtt_ms": None, "status": "timeout"})
    else:
        # Windows / fallback: preserve sequential reply and timeout line ordering.
        probe_idx = 0
        for line in stdout.splitlines():
            rtt_match = _RTT_RE.search(line)
            if rtt_match:
                probe_idx += 1
                rtt = _parse_rtt_value(rtt_match.group(1), rtt_match.group(2))
                rtts_ms.append(rtt)
                samples.append({"probe": probe_idx, "rtt_ms": rtt, "status": "ok"})
            elif _WIN_TIMEOUT_RE.search(line):
                probe_idx += 1
                samples.append({"probe": probe_idx, "rtt_ms": None, "status": "timeout"})

        if not samples:
            for match in _RTT_RE.finditer(stdout):
                rtt = _parse_rtt_value(match.group(1), match.group(2))
                rtts_ms.append(rtt)
                samples.append({"probe": len(samples) + 1, "rtt_ms": rtt, "status": "ok"})

    win_match = _WIN_PACKET_RE.search(stdout)
    posix_match = _POSIX_PACKET_RE.search(stdout)

    if win_match:
        sent = int(win_match.group(1))
        received = int(win_match.group(2))
        lost = int(win_match.group(3))
    elif posix_match:
        sent = int(posix_match.group(1))
        received = int(posix_match.group(2))
        lost = max(0, sent - received)
    else:
        sent = max(requested_count, len(samples), len(rtts_ms))
        received = len(rtts_ms)
        lost = max(0, sent - received)

    while len(samples) < sent:
        samples.append({"probe": len(samples) + 1, "rtt_ms": None, "status": "timeout"})

    packet_loss_pct = calculate_packet_loss_pct(sent, lost)
    return {
        "sent": sent,
        "received": received,
        "lost": lost,
        "packet_loss_pct": packet_loss_pct,
        "rtts_ms": rtts_ms,
        "samples": samples,
    }


def execute_ping(
    target: str,
    count: int = Config.DEFAULT_PING_COUNT,
    timeout_sec: int = Config.DEFAULT_PING_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Execute system ping safely without shell=True and return parsed telemetry."""
    clean_target = validate_host(target)
    clean_count = validate_probe_count(count)
    clean_timeout = validate_timeout_sec(timeout_sec)

    os_name = platform.system()
    cmd = build_ping_command(clean_target, clean_count, clean_timeout, os_name=os_name)
    subprocess_timeout = max(8, clean_count * (clean_timeout + 2) + 4)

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
            "ok": False,
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "error": "The system 'ping' utility is not installed or not available in PATH.",
            "sent": 0,
            "received": 0,
            "lost": 0,
            "packet_loss_pct": None,
            "rtts_ms": [],
            "raw_output": "",
            "returncode": None,
        }
    except PermissionError:
        return {
            "ok": False,
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "error": "Permission denied when executing the system 'ping' utility.",
            "sent": 0,
            "received": 0,
            "lost": 0,
            "packet_loss_pct": None,
            "rtts_ms": [],
            "raw_output": "",
            "returncode": None,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "error": f"Ping command timed out after {subprocess_timeout} seconds.",
            "sent": clean_count,
            "received": 0,
            "lost": clean_count,
            "packet_loss_pct": 100.0,
            "rtts_ms": [],
            "raw_output": "",
            "returncode": None,
        }
    except OSError as exc:
        return {
            "ok": False,
            "target": clean_target,
            "os": os_name,
            "command": " ".join(cmd),
            "error": f"Failed to execute ping: {exc.strerror or exc.__class__.__name__}.",
            "sent": 0,
            "received": 0,
            "lost": 0,
            "packet_loss_pct": None,
            "rtts_ms": [],
            "raw_output": "",
            "returncode": None,
        }

    combined_output = "\n".join(part for part in (completed.stdout, completed.stderr) if part).strip()
    parsed = parse_ping_output(combined_output, clean_count)

    return {
        "ok": True,
        "target": clean_target,
        "os": os_name,
        "command": " ".join(cmd),
        "returncode": completed.returncode,
        "raw_output": combined_output[:4000],
        "error": None,
        **parsed,
    }


def check_connectivity(
    target: str,
    count: int = 2,
    timeout_sec: int = Config.DEFAULT_PING_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Run a concise ICMP reachability check."""
    result = execute_ping(target, count=count, timeout_sec=timeout_sec)
    local_ip = get_primary_local_ip()

    if not result["ok"]:
        return {
            "target": result["target"],
            "reachable": False,
            "status": "error",
            "os": result["os"],
            "command": result["command"],
            "sent": result["sent"],
            "received": result["received"],
            "lost": result["lost"],
            "packet_loss_pct": result["packet_loss_pct"],
            "latency_ms": None,
            "rtts_ms": [],
            "samples": [],
            "local_ip": local_ip,
            "error": result["error"],
            "raw_output": result["raw_output"],
        }

    received = result["received"]
    loss_pct = result["packet_loss_pct"]
    rtts = result["rtts_ms"]
    avg_rtt = round(sum(rtts) / len(rtts), 3) if rtts else None

    if received == 0:
        status = "unreachable"
        reachable = False
    elif loss_pct > 0:
        status = "warning"
        reachable = True
    else:
        status = "success"
        reachable = True

    return {
        "target": result["target"],
        "reachable": reachable,
        "status": status,
        "os": result["os"],
        "command": result["command"],
        "sent": result["sent"],
        "received": received,
        "lost": result["lost"],
        "packet_loss_pct": loss_pct,
        "latency_ms": avg_rtt,
        "rtts_ms": rtts,
        "samples": result.get("samples", []),
        "local_ip": local_ip,
        "error": None,
        "raw_output": result["raw_output"],
    }
