"""Unit tests for input validation, SSRF protection, and CSV sanitization."""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest

from utils.report_generator import generate_csv_report, neutralize_csv_cell
from utils.validators import (
    ValidationError,
    sanitize_filename,
    validate_domain,
    validate_host,
    validate_http_url,
    validate_max_hops,
    validate_probe_count,
    validate_record_type,
    validate_timeout_sec,
)


def test_validate_host_accepts_valid_inputs() -> None:
    assert validate_host("8.8.8.8") == "8.8.8.8"
    assert validate_host("2001:4860:4860::8888") == "2001:4860:4860::8888"
    assert validate_host("Example.COM.") == "example.com"
    assert validate_host("sub-1.example.edu") == "sub-1.example.edu"


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        "8.8.8.8; ls",
        "example.com && whoami",
        "-n",
        "example.com | cat",
        "999.999.1.1",
        "bad host name",
        "a" * 255,
    ],
)
def test_validate_host_rejects_invalid_and_injection(bad_host: str) -> None:
    with pytest.raises(ValidationError):
        validate_host(bad_host)


def test_validate_domain_rejects_ip_and_urls() -> None:
    assert validate_domain("EXAMPLE.com") == "example.com"
    with pytest.raises(ValidationError):
        validate_domain("8.8.8.8")
    with pytest.raises(ValidationError):
        validate_domain("https://example.com")
    with pytest.raises(ValidationError):
        validate_domain("localhost")


def test_validate_record_type() -> None:
    assert validate_record_type("a") == "A"
    assert validate_record_type("MX") == "MX"
    with pytest.raises(ValidationError):
        validate_record_type("ANY")


def test_validate_numeric_bounds() -> None:
    assert validate_probe_count(None) == 4
    assert validate_probe_count("10") == 10
    with pytest.raises(ValidationError):
        validate_probe_count(0)
    with pytest.raises(ValidationError):
        validate_probe_count(21)
    with pytest.raises(ValidationError):
        validate_probe_count(True)

    assert validate_max_hops(15) == 15
    with pytest.raises(ValidationError):
        validate_max_hops(0)
    with pytest.raises(ValidationError):
        validate_max_hops(31)

    assert validate_timeout_sec(3) == 3
    with pytest.raises(ValidationError):
        validate_timeout_sec(99)


@pytest.mark.parametrize(
    "blocked_url",
    [
        "ftp://example.com/file",
        "file:///etc/passwd",
        "http://user:pass@example.com",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://localhost/admin",
        "http://internal.local/",
        "https://example.com:22/",
        "http://example.com\r\nInjected: 1",
    ],
)
def test_validate_http_url_blocks_ssrf_targets(blocked_url: str) -> None:
    with pytest.raises(ValidationError):
        validate_http_url(blocked_url, resolve_dns=False)


def test_validate_http_url_blocks_dns_resolving_to_loopback() -> None:
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    with patch("utils.validators.socket.getaddrinfo", return_value=fake_addr):
        with pytest.raises(ValidationError):
            validate_http_url("https://rebind.example.com", resolve_dns=True)


def test_validate_http_url_allows_public_ip_from_dns() -> None:
    fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
    with patch("utils.validators.socket.getaddrinfo", return_value=fake_addr):
        assert validate_http_url("https://example.com", resolve_dns=True) == "https://example.com"


def test_sanitize_filename_and_csv_formula_neutralization() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd.csv"
    assert sanitize_filename("my report!.csv") == "my-report-.csv"
    assert sanitize_filename("...") == "nexus-report.csv"

    assert neutralize_csv_cell("=CMD|' /C calc'!A0").startswith("'=")
    assert neutralize_csv_cell("+1+2") == "'+1+2"
    assert neutralize_csv_cell("-5") == "'-5"
    assert neutralize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert neutralize_csv_cell("example.com") == "example.com"


def test_generate_csv_report_redacts_sensitive_fields() -> None:
    rows = [
        {
            "id": 1,
            "timestamp": "2026-12-28T10:00:00Z",
            "test_type": "connectivity",
            "destination": "=malicious.example",
            "status": "success",
            "latency_ms": 14.2,
            "packet_loss_pct": 0.0,
            "duration_ms": 14.2,
            "local_ip": "192.168.1.44",
            "details": {"local_ip": "192.168.1.44", "os": "Windows"},
        }
    ]

    full_csv = generate_csv_report(rows, exclude_sensitive=False)
    assert "local_ip" in full_csv.splitlines()[0]
    assert "192.168.1.44" in full_csv
    assert "'=malicious.example" in full_csv

    safe_csv = generate_csv_report(rows, exclude_sensitive=True)
    assert "local_ip" not in safe_csv.splitlines()[0]
    assert "192.168.1.44" not in safe_csv
    assert "'=malicious.example" in safe_csv
