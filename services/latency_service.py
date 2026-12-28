"""Latency measurement service computing real RTT statistics via statistics module."""

from __future__ import annotations

import statistics
from typing import Any

from config import Config
from services.connectivity_service import execute_ping
from services.network_info_service import get_primary_local_ip


def compute_rtt_stats(rtts_ms: list[float]) -> dict[str, float | None]:
    """Calculate real min, avg, max, median, and sample standard deviation."""
    if not rtts_ms:
        return {
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "median_ms": None,
            "std_dev_ms": None,
        }

    return {
        "min_ms": round(min(rtts_ms), 3),
        "avg_ms": round(statistics.mean(rtts_ms), 3),
        "max_ms": round(max(rtts_ms), 3),
        "median_ms": round(statistics.median(rtts_ms), 3),
        "std_dev_ms": round(statistics.stdev(rtts_ms), 3) if len(rtts_ms) >= 2 else 0.0,
    }


def measure_latency(
    target: str,
    count: int = Config.DEFAULT_PING_COUNT,
    timeout_sec: int = Config.DEFAULT_PING_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Measure RTT latency across bounded ICMP probes."""
    result = execute_ping(target, count=count, timeout_sec=timeout_sec)
    local_ip = get_primary_local_ip()

    if not result["ok"]:
        return {
            "target": result["target"],
            "status": "error",
            "os": result["os"],
            "command": result["command"],
            "sent": result["sent"],
            "received": result["received"],
            "lost": result["lost"],
            "packet_loss_pct": result["packet_loss_pct"],
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "median_ms": None,
            "std_dev_ms": None,
            "samples": [],
            "local_ip": local_ip,
            "error": result["error"],
            "raw_output": result["raw_output"],
        }

    rtts = result["rtts_ms"]
    stats = compute_rtt_stats(rtts)
    samples = result.get("samples") or [
        {"probe": idx + 1, "rtt_ms": val, "status": "ok"} for idx, val in enumerate(rtts)
    ]

    if result["received"] == 0:
        status = "unreachable"
    elif result["packet_loss_pct"] and result["packet_loss_pct"] > 0:
        status = "warning"
    else:
        status = "success"

    return {
        "target": result["target"],
        "status": status,
        "os": result["os"],
        "command": result["command"],
        "sent": result["sent"],
        "received": result["received"],
        "lost": result["lost"],
        "packet_loss_pct": result["packet_loss_pct"],
        **stats,
        "samples": samples,
        "local_ip": local_ip,
        "error": None,
        "raw_output": result["raw_output"],
    }
