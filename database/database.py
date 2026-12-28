"""SQLite persistence layer using strictly parameterized queries."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import Config

ALLOWED_SORT_COLUMNS = {
    "id": "id",
    "timestamp": "timestamp",
    "test_type": "test_type",
    "destination": "destination",
    "status": "status",
    "latency_ms": "latency_ms",
    "packet_loss_pct": "packet_loss_pct",
    "duration_ms": "duration_ms",
}

ALLOWED_TEST_TYPES = {"connectivity", "latency", "packet_loss", "dns", "traceroute", "http"}
ALLOWED_STATUSES = {"success", "warning", "error", "unreachable"}


def _resolve_db_path(db_path: Path | str | None = None) -> Path:
    return Path(db_path) if db_path is not None else Path(Config.DATABASE_PATH)


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with row factory and WAL-safe timeout."""
    target_path = _resolve_db_path(db_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | str | None = None, schema_path: Path | str | None = None) -> None:
    """Initialize database schema idempotently."""
    schema_file = Path(schema_path) if schema_path is not None else Path(Config.SCHEMA_PATH)
    schema_sql = schema_file.read_text(encoding="utf-8")
    with get_connection(db_path) as conn:
        conn.executescript(schema_sql)
        conn.commit()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    raw_details = row["details_json"] or "{}"
    try:
        details = json.loads(raw_details)
    except json.JSONDecodeError:
        details = {}

    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "test_type": row["test_type"],
        "destination": row["destination"],
        "status": row["status"],
        "latency_ms": row["latency_ms"],
        "packet_loss_pct": row["packet_loss_pct"],
        "duration_ms": row["duration_ms"],
        "local_ip": row["local_ip"],
        "details": details,
    }


def save_test_result(
    *,
    test_type: str,
    destination: str,
    status: str,
    latency_ms: float | None = None,
    packet_loss_pct: float | None = None,
    duration_ms: float | None = None,
    local_ip: str | None = None,
    details: dict[str, Any] | None = None,
    timestamp: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Insert a single diagnostic result and return the stored record."""
    if test_type not in ALLOWED_TEST_TYPES:
        raise ValueError(f"Unsupported test type: {test_type}")
    if status not in ALLOWED_STATUSES:
        raise ValueError(f"Unsupported status: {status}")

    ts = timestamp or _utc_now_iso()
    details_payload = json.dumps(details or {}, ensure_ascii=False)

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO diagnostic_history (
                timestamp,
                test_type,
                destination,
                status,
                latency_ms,
                packet_loss_pct,
                duration_ms,
                local_ip,
                details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                test_type,
                str(destination)[:512],
                status,
                round(float(latency_ms), 3) if latency_ms is not None else None,
                round(float(packet_loss_pct), 2) if packet_loss_pct is not None else None,
                round(float(duration_ms), 3) if duration_ms is not None else None,
                str(local_ip)[:128] if local_ip else None,
                details_payload,
            ),
        )
        conn.commit()
        row_id = cursor.lastrowid
        row = conn.execute(
            "SELECT * FROM diagnostic_history WHERE id = ?",
            (row_id,),
        ).fetchone()

    return _row_to_dict(row)


def _build_filter_clause(
    *,
    search: str | None = None,
    test_type: str | None = None,
    status: str | None = None,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []

    if test_type and test_type in ALLOWED_TEST_TYPES:
        clauses.append("test_type = ?")
        params.append(test_type)

    if status and status in ALLOWED_STATUSES:
        clauses.append("status = ?")
        params.append(status)

    if search:
        cleaned = search.strip()
        if cleaned:
            like = f"%{cleaned}%"
            clauses.append("(destination LIKE ? OR test_type LIKE ? OR status LIKE ? OR details_json LIKE ?)")
            params.extend([like, like, like, like])

    if not clauses:
        return "", params
    return "WHERE " + " AND ".join(clauses), params


def get_history(
    *,
    search: str | None = None,
    test_type: str | None = None,
    status: str | None = None,
    sort_by: str = "timestamp",
    order: str = "desc",
    page: int = 1,
    per_page: int = Config.DEFAULT_PAGE_SIZE,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Query paginated diagnostic history with safe filtering and sorting."""
    safe_page = max(1, int(page))
    safe_per_page = min(Config.MAX_PAGE_SIZE, max(1, int(per_page)))
    sort_col = ALLOWED_SORT_COLUMNS.get(sort_by, "timestamp")
    sort_dir = "ASC" if str(order).lower() == "asc" else "DESC"

    where_sql, params = _build_filter_clause(
        search=search,
        test_type=test_type,
        status=status,
    )
    offset = (safe_page - 1) * safe_per_page

    with get_connection(db_path) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM diagnostic_history {where_sql}",
            params,
        ).fetchone()["cnt"]

        order_clause = f"ORDER BY {sort_col} {sort_dir}, id DESC"
        rows = conn.execute(
            f"SELECT * FROM diagnostic_history {where_sql} {order_clause} LIMIT ? OFFSET ?",
            [*params, safe_per_page, offset],
        ).fetchall()

    total_pages = max(1, (total + safe_per_page - 1) // safe_per_page) if total else 1
    return {
        "items": [_row_to_dict(row) for row in rows],
        "pagination": {
            "page": safe_page,
            "per_page": safe_per_page,
            "total": total,
            "total_pages": total_pages,
            "has_prev": safe_page > 1,
            "has_next": safe_page < total_pages,
        },
        "filters": {
            "search": (search or "").strip(),
            "test_type": test_type if test_type in ALLOWED_TEST_TYPES else "",
            "status": status if status in ALLOWED_STATUSES else "",
            "sort_by": sort_col,
            "order": sort_dir.lower(),
        },
    }


def get_history_for_export(
    *,
    search: str | None = None,
    test_type: str | None = None,
    status: str | None = None,
    limit: int = 5000,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Fetch matching records ordered newest-first for CSV export."""
    where_sql, params = _build_filter_clause(
        search=search,
        test_type=test_type,
        status=status,
    )
    safe_limit = min(10000, max(1, int(limit)))

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM diagnostic_history {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
            [*params, safe_limit],
        ).fetchall()
    return [_row_to_dict(row) for row in rows]


def delete_history_item(record_id: int, db_path: Path | str | None = None) -> bool:
    """Delete a single history entry by primary key. Returns True if removed."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM diagnostic_history WHERE id = ?",
            (int(record_id),),
        )
        conn.commit()
        return cursor.rowcount > 0


def clear_history(db_path: Path | str | None = None) -> int:
    """Delete all stored diagnostic records and return the removed row count."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM diagnostic_history")
        conn.commit()
        return cursor.rowcount


def get_dashboard_metrics(
    *,
    chart_limit: int = 24,
    recent_limit: int = 8,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Build real summary metrics strictly from stored SQLite measurements."""
    with get_connection(db_path) as conn:
        total_tests = conn.execute(
            "SELECT COUNT(*) AS cnt FROM diagnostic_history"
        ).fetchone()["cnt"]

        latest_by_type: dict[str, dict[str, Any]] = {}
        for test_type in ("connectivity", "latency", "packet_loss", "dns", "traceroute", "http"):
            row = conn.execute(
                """
                SELECT * FROM diagnostic_history
                WHERE test_type = ?
                ORDER BY timestamp DESC, id DESC
                LIMIT 1
                """,
                (test_type,),
            ).fetchone()
            if row is not None:
                latest_by_type[test_type] = _row_to_dict(row)

        recent_rows = conn.execute(
            """
            SELECT * FROM diagnostic_history
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (recent_limit,),
        ).fetchall()

        series_rows = conn.execute(
            """
            SELECT * FROM diagnostic_history
            WHERE test_type IN ('latency', 'connectivity', 'packet_loss', 'http', 'dns')
              AND (latency_ms IS NOT NULL OR duration_ms IS NOT NULL OR packet_loss_pct IS NOT NULL)
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
            """,
            (chart_limit,),
        ).fetchall()

    recent_items = [_row_to_dict(r) for r in recent_rows]
    # Reverse into chronological order for time-series charting.
    series_items = [_row_to_dict(r) for r in reversed(series_rows)]

    # Derive overall connection status strictly from latest real probes.
    # Never fabricate "Connected" when no tests have been recorded.
    derived_status = _derive_connection_status(latest_by_type)

    latency_latest = latest_by_type.get("latency") or latest_by_type.get("connectivity")
    packet_loss_latest = latest_by_type.get("packet_loss") or latest_by_type.get("latency")
    dns_latest = latest_by_type.get("dns")
    http_latest = latest_by_type.get("http")

    return {
        "total_tests": total_tests,
        "derived_status": derived_status,
        "latest": {
            "latency_ms": latency_latest["latency_ms"] if latency_latest else None,
            "latency_target": latency_latest["destination"] if latency_latest else None,
            "latency_timestamp": latency_latest["timestamp"] if latency_latest else None,
            "packet_loss_pct": packet_loss_latest["packet_loss_pct"] if packet_loss_latest else None,
            "packet_loss_target": packet_loss_latest["destination"] if packet_loss_latest else None,
            "dns_status": dns_latest["status"] if dns_latest else None,
            "dns_duration_ms": dns_latest["duration_ms"] if dns_latest else None,
            "dns_domain": dns_latest["destination"] if dns_latest else None,
            "http_duration_ms": http_latest["duration_ms"] if http_latest else None,
            "http_status": http_latest["status"] if http_latest else None,
            "http_status_code": (
                http_latest["details"].get("status_code") if http_latest else None
            ),
            "http_url": http_latest["destination"] if http_latest else None,
        },
        "series": [
            {
                "id": item["id"],
                "timestamp": item["timestamp"],
                "test_type": item["test_type"],
                "destination": item["destination"],
                "status": item["status"],
                "latency_ms": item["latency_ms"],
                "duration_ms": item["duration_ms"],
                "packet_loss_pct": item["packet_loss_pct"],
            }
            for item in series_items
        ],
        "recent": recent_items,
    }


def _derive_connection_status(latest_by_type: dict[str, dict[str, Any]]) -> str:
    """Derive human-readable connectivity state from latest stored checks."""
    key_checks = [
        latest_by_type[k]
        for k in ("connectivity", "latency", "dns", "http")
        if k in latest_by_type
    ]
    if not key_checks:
        return "Unknown"

    statuses = [item["status"] for item in key_checks]
    success_count = statuses.count("success")
    warning_count = statuses.count("warning")
    fail_count = statuses.count("error") + statuses.count("unreachable")

    if fail_count == len(statuses):
        return "Unreachable"
    if success_count == len(statuses):
        return "Connected"
    if success_count > 0 or warning_count > 0:
        return "Partially available"
    return "Unknown"
