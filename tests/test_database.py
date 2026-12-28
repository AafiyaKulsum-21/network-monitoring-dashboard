"""Unit tests for SQLite schema, parameterized CRUD, filtering, sorting, and metrics."""

from __future__ import annotations

from pathlib import Path

import pytest

from database.database import (
    clear_history,
    delete_history_item,
    get_dashboard_metrics,
    get_history,
    init_db,
    save_test_result,
)


@pytest.fixture()
def temp_db(tmp_path: Path) -> Path:
    db_file = tmp_path / "test_nexus.db"
    init_db(db_path=db_file)
    # Verify idempotency.
    init_db(db_path=db_file)
    return db_file


def test_dashboard_metrics_empty_state_reports_unknown(temp_db: Path) -> None:
    metrics = get_dashboard_metrics(db_path=temp_db)
    assert metrics["total_tests"] == 0
    assert metrics["derived_status"] == "Unknown"
    assert metrics["latest"]["latency_ms"] is None
    assert metrics["series"] == []
    assert metrics["recent"] == []


def test_save_filter_sort_paginate_and_delete(temp_db: Path) -> None:
    r1 = save_test_result(
        test_type="latency",
        destination="8.8.8.8",
        status="success",
        latency_ms=15.4,
        packet_loss_pct=0.0,
        duration_ms=15.4,
        local_ip="192.168.0.10",
        timestamp="2026-12-28T10:00:00Z",
        details={"min_ms": 14.0, "max_ms": 17.0},
        db_path=temp_db,
    )
    save_test_result(
        test_type="dns",
        destination="example.com",
        status="success",
        latency_ms=22.1,
        duration_ms=22.1,
        timestamp="2026-12-28T10:01:00Z",
        details={"record_type": "A"},
        db_path=temp_db,
    )
    save_test_result(
        test_type="http",
        destination="https://example.com",
        status="error",
        duration_ms=800.0,
        timestamp="2026-12-28T10:02:00Z",
        details={"status_code": 502},
        db_path=temp_db,
    )

    page1 = get_history(page=1, per_page=2, sort_by="timestamp", order="desc", db_path=temp_db)
    assert page1["pagination"]["total"] == 3
    assert page1["pagination"]["total_pages"] == 2
    assert len(page1["items"]) == 2
    assert page1["items"][0]["destination"] == "https://example.com"

    # SQL injection attempt in sort_by falls back cleanly to allowlisted timestamp.
    safe_sort = get_history(sort_by="timestamp; DROP TABLE diagnostic_history;", order="desc", db_path=temp_db)
    assert safe_sort["filters"]["sort_by"] == "timestamp"
    assert safe_sort["pagination"]["total"] == 3

    filtered = get_history(test_type="dns", search="example", db_path=temp_db)
    assert filtered["pagination"]["total"] == 1
    assert filtered["items"][0]["test_type"] == "dns"

    # Mixed latest statuses yield "Partially available".
    metrics = get_dashboard_metrics(db_path=temp_db)
    assert metrics["derived_status"] == "Partially available"
    assert metrics["latest"]["http_status_code"] == 502

    assert delete_history_item(r1["id"], db_path=temp_db) is True
    assert delete_history_item(999999, db_path=temp_db) is False
    assert clear_history(db_path=temp_db) == 2
    assert get_history(db_path=temp_db)["pagination"]["total"] == 0


def test_derived_status_connected_and_unreachable(temp_db: Path) -> None:
    save_test_result(
        test_type="connectivity",
        destination="1.1.1.1",
        status="success",
        latency_ms=10.0,
        packet_loss_pct=0.0,
        db_path=temp_db,
    )
    assert get_dashboard_metrics(db_path=temp_db)["derived_status"] == "Connected"

    save_test_result(
        test_type="connectivity",
        destination="198.51.100.1",
        status="unreachable",
        packet_loss_pct=100.0,
        db_path=temp_db,
    )
    assert get_dashboard_metrics(db_path=temp_db)["derived_status"] == "Unreachable"


def test_save_rejects_invalid_enum_values(temp_db: Path) -> None:
    with pytest.raises(ValueError):
        save_test_result(test_type="invalid", destination="8.8.8.8", status="success", db_path=temp_db)
    with pytest.raises(ValueError):
        save_test_result(test_type="latency", destination="8.8.8.8", status="bogus", db_path=temp_db)
