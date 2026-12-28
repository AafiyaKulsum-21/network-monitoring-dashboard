"""CSV report generation with formula injection prevention."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from utils.validators import sanitize_filename

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(value: Any) -> str:
    """Escape values that spreadsheet software may execute as formulas."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


def build_report_filename(prefix: str = "nexus-diagnostic-report") -> str:
    """Generate a safe timestamped CSV filename."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return sanitize_filename(f"{prefix}-{stamp}.csv")


def generate_csv_report(
    records: list[dict[str, Any]],
    *,
    exclude_sensitive: bool = False,
) -> str:
    """Serialize diagnostic history rows into sanitized CSV text."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")

    if exclude_sensitive:
        headers = [
            "id",
            "timestamp",
            "test_type",
            "destination",
            "status",
            "latency_ms",
            "packet_loss_pct",
            "duration_ms",
            "details_summary",
        ]
    else:
        headers = [
            "id",
            "timestamp",
            "test_type",
            "destination",
            "status",
            "latency_ms",
            "packet_loss_pct",
            "duration_ms",
            "local_ip",
            "details_summary",
        ]

    writer.writerow(headers)

    for record in records:
        details = record.get("details")
        if exclude_sensitive and isinstance(details, dict):
            details = {
                k: v
                for k, v in details.items()
                if k.lower() not in {"local_ip", "client_ip", "public_ip", "mac_address"}
            }
        details_text = json.dumps(details, ensure_ascii=False) if isinstance(details, dict) else ""

        row: list[Any] = [
            neutralize_csv_cell(record.get("id")),
            neutralize_csv_cell(record.get("timestamp")),
            neutralize_csv_cell(record.get("test_type")),
            neutralize_csv_cell(record.get("destination")),
            neutralize_csv_cell(record.get("status")),
            neutralize_csv_cell(record.get("latency_ms")),
            neutralize_csv_cell(record.get("packet_loss_pct")),
            neutralize_csv_cell(record.get("duration_ms")),
        ]
        if not exclude_sensitive:
            row.append(neutralize_csv_cell(record.get("local_ip")))
        row.append(neutralize_csv_cell(details_text))
        writer.writerow(row)

    return buffer.getvalue()
