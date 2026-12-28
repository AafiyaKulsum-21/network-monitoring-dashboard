"""Packet loss analysis service built on safe ICMP probe execution."""

from __future__ import annotations

from typing import Any

from config import Config
from services.connectivity_service import execute_ping
from services.latency_service import compute_rtt_stats
from services.network_info_service import get_primary_local_ip


def classify_packet_loss(packet_loss_pct: float | None, received: int, sent: int) -> str:
    """Classify observed packet loss into plain operational terms."""
    if sent <= 0 or packet_loss_pct is None:
        return "Unavailable"
    if received == 0 or packet_loss_pct >= 100.0:
        return "Total loss"
    if packet_loss_pct == 0.0:
        return "None"
    if packet_loss_pct <= 5.0:
        return "Low"
    if packet_loss_pct <= 25.0:
        return "Moderate"
    return "High"


def measure_packet_loss(
    target: str,
    count: int = 8,
    timeout_sec: int = Config.DEFAULT_PING_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Send bounded ICMP probes and report real packet delivery ratios."""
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
            "severity": "Unavailable",
            "avg_ms": None,
            "min_ms": None,
            "max_ms": None,
            "samples": [],
            "local_ip": local_ip,
            "error": result["error"],
            "raw_output": result["raw_output"],
        }

    rtts = result["rtts_ms"]
    stats = compute_rtt_stats(rtts)
    loss_pct = result["packet_loss_pct"]
    severity = classify_packet_loss(loss_pct, result["received"], result["sent"])

    if result["received"] == 0:
        status = "unreachable"
    elif loss_pct and loss_pct > 0:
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
        "packet_loss_pct": loss_pct,
        "severity": severity,
        "avg_ms": stats["avg_ms"],
        "min_ms": stats["min_ms"],
        "max_ms": stats["max_ms"],
        "samples": result.get("samples") or [
            {"probe": idx + 1, "rtt_ms": val, "status": "ok"} for idx, val in enumerate(rtts)
        ],
        "local_ip": local_ip,
        "error": None,
        "raw_output": result["raw_output"],
    }
