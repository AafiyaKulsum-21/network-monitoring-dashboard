"""Offline API, service parsing, and route integration tests."""

from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.resolver
import pytest
import requests

from app import create_app
from config import TestConfig
from services.connectivity_service import (
    build_ping_command,
    calculate_packet_loss_pct,
    parse_ping_output,
)
from services.latency_service import compute_rtt_stats
from services.traceroute_service import build_traceroute_command, parse_traceroute_output


@pytest.fixture()
def client(tmp_path: Path):
    class TempTestConfig(TestConfig):
        DATABASE_PATH = tmp_path / "api_test.db"

    app = create_app(TempTestConfig)
    with app.test_client() as test_client:
        yield test_client


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/ping-latency",
        "/dns",
        "/traceroute",
        "/http-test",
        "/network-info",
        "/history-reports",
    ],
)
def test_all_pages_render_with_security_headers(client, path: str) -> None:
    resp = client.get(path)
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_os_command_builders() -> None:
    assert build_ping_command("8.8.8.8", 4, 2, os_name="Windows") == ["ping", "-n", "4", "-w", "2000", "8.8.8.8"]
    assert build_ping_command("8.8.8.8", 4, 2, os_name="Linux") == ["ping", "-c", "4", "-W", "2", "8.8.8.8"]
    assert build_ping_command("8.8.8.8", 4, 2, os_name="Darwin") == ["ping", "-c", "4", "-W", "2000", "8.8.8.8"]

    assert build_traceroute_command("8.8.8.8", 12, 2, os_name="Windows") == ["tracert", "-h", "12", "-w", "2000", "8.8.8.8"]
    assert build_traceroute_command("8.8.8.8", 12, 2, os_name="Linux") == ["traceroute", "-m", "12", "-w", "2", "8.8.8.8"]


def test_ping_and_stats_parsing() -> None:
    win_stdout = """
    Reply from 8.8.8.8: bytes=32 time<1ms TTL=117
    Reply from 8.8.8.8: bytes=32 time=14ms TTL=117
    Packets: Sent = 4, Received = 2, Lost = 2 (50% loss),
    """
    parsed = parse_ping_output(win_stdout, 4)
    assert parsed["sent"] == 4
    assert parsed["received"] == 2
    assert parsed["lost"] == 2
    assert parsed["packet_loss_pct"] == 50.0
    assert parsed["rtts_ms"] == [0.5, 14.0]

    linux_stdout = """
    64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=11.4 ms
    64 bytes from 8.8.8.8: icmp_seq=2 ttl=57 time=15.6 ms
    2 packets transmitted, 2 received, 0% packet loss
    """
    parsed_posix = parse_ping_output(linux_stdout, 2)
    assert parsed_posix["packet_loss_pct"] == 0.0
    stats = compute_rtt_stats(parsed_posix["rtts_ms"])
    assert stats["min_ms"] == 11.4
    assert stats["max_ms"] == 15.6
    assert stats["avg_ms"] == 13.5
    assert stats["median_ms"] == 13.5
    assert stats["std_dev_ms"] is not None

    assert calculate_packet_loss_pct(0, 0) == 0.0
    assert compute_rtt_stats([])["avg_ms"] is None
    assert compute_rtt_stats([12.0])["std_dev_ms"] == 0.0


def test_traceroute_parsing_preserves_timeouts() -> None:
    win_trace = """
      1     1 ms     1 ms     1 ms  router.local [192.168.1.1]
      2     *        *        *     Request timed out.
      3    12 ms    14 ms    13 ms  dns.google [8.8.8.8]
    """
    hops = parse_traceroute_output(win_trace)
    assert len(hops) == 3
    assert hops[0]["ip"] == "192.168.1.1"
    assert hops[0]["hostname"] == "router.local"
    assert hops[1]["status"] == "timeout"
    assert hops[1]["ip"] is None
    assert hops[2]["ip"] == "8.8.8.8"
    assert hops[2]["avg_rtt_ms"] == 13.0


def test_api_connectivity_latency_and_packet_loss(client) -> None:
    mock_completed = subprocess.CompletedProcess(
        args=["ping"],
        returncode=0,
        stdout=(
            "Reply from 8.8.8.8: bytes=32 time=10ms TTL=117\n"
            "Reply from 8.8.8.8: bytes=32 time=14ms TTL=117\n"
            "Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),\n"
        ),
        stderr="",
    )

    with patch("services.connectivity_service.subprocess.run", return_value=mock_completed), patch(
        "services.connectivity_service.get_primary_local_ip", return_value="192.168.1.20"
    ), patch("services.latency_service.get_primary_local_ip", return_value="192.168.1.20"), patch(
        "services.packet_loss_service.get_primary_local_ip", return_value="192.168.1.20"
    ):
        conn = client.post("/api/diagnostics/connectivity", json={"target": "8.8.8.8", "count": 2})
        assert conn.status_code == 200
        body = conn.get_json()
        assert body["ok"] is True and body["error"] is None
        assert body["data"]["reachable"] is True

        lat = client.post("/api/diagnostics/latency", json={"target": "8.8.8.8", "count": 2})
        assert lat.status_code == 200
        assert lat.get_json()["data"]["avg_ms"] == 12.0

        loss = client.post("/api/diagnostics/packet-loss", json={"target": "8.8.8.8", "count": 2})
        assert loss.status_code == 200
        assert loss.get_json()["data"]["packet_loss_pct"] == 0.0
        assert loss.get_json()["data"]["severity"] == "None"


def test_api_missing_binary_handled_gracefully(client) -> None:
    with patch("services.connectivity_service.subprocess.run", side_effect=FileNotFoundError()):
        resp = client.post("/api/diagnostics/connectivity", json={"target": "8.8.8.8"})
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["ok"] is True
        assert payload["data"]["status"] == "error"
        assert "not installed" in payload["data"]["error"]

    with patch("services.traceroute_service.subprocess.run", side_effect=FileNotFoundError()):
        resp = client.post("/api/diagnostics/traceroute", json={"target": "8.8.8.8", "max_hops": 5})
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["ok"] is True
        assert payload["data"]["status"] == "error"


def test_api_validation_errors_return_400_contract(client) -> None:
    bad_ping = client.post("/api/diagnostics/latency", json={"target": "8.8.8.8;whoami", "count": 2})
    assert bad_ping.status_code == 400
    assert bad_ping.get_json()["ok"] is False
    assert bad_ping.get_json()["data"] is None

    bad_dns = client.post("/api/diagnostics/dns", json={"domain": "example.com", "record_type": "AXFR"})
    assert bad_dns.status_code == 400

    ssrf_http = client.post("/api/diagnostics/http", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert ssrf_http.status_code == 400
    assert ssrf_http.get_json()["ok"] is False


def test_api_dns_lookup_mocked(client) -> None:
    fake_rdata = MagicMock()
    fake_rdata.address = "93.184.216.34"
    fake_answer = MagicMock()
    fake_answer.__iter__.return_value = iter([fake_rdata])
    fake_answer.rrset.ttl = 300

    mock_resolver = MagicMock()
    mock_resolver.nameservers = ["1.1.1.1"]
    mock_resolver.resolve.return_value = fake_answer

    with patch("services.dns_service.dns.resolver.Resolver", return_value=mock_resolver):
        resp = client.post("/api/diagnostics/dns", json={"domain": "example.com", "record_type": "A"})
        assert resp.status_code == 200
        data = resp.get_json()["data"]
        assert data["record_count"] == 1
        assert data["records"][0]["value"] == "93.184.216.34"
        assert data["records"][0]["ttl"] == 300

    mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN()
    with patch("services.dns_service.dns.resolver.Resolver", return_value=mock_resolver):
        resp = client.post("/api/diagnostics/dns", json={"domain": "missing.example.invalid", "record_type": "A"})
        assert resp.status_code == 200
        assert resp.get_json()["data"]["status"] == "error"


def test_api_http_redirect_ssrf_blocked(client) -> None:
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.reason = "Found"
    redirect_resp.headers = {"Location": "http://127.0.0.1/secret"}
    redirect_resp.__enter__.return_value = redirect_resp
    redirect_resp.__exit__.return_value = False

    with patch("services.http_service.validate_http_url") as mock_val, patch(
        "services.http_service.requests.Session.request", return_value=redirect_resp
    ):
        def side_effect(url: str, resolve_dns: bool = True):
            if "127.0.0.1" in url:
                from utils.validators import ValidationError

                raise ValidationError("Loopback addresses (127.0.0.0/8, ::1) are blocked.")
            return url

        mock_val.side_effect = side_effect
        resp = client.post("/api/diagnostics/http", json={"url": "https://example.com"})
        assert resp.status_code == 400
        assert resp.get_json()["ok"] is False
        assert "Loopback" in resp.get_json()["error"]


def test_api_http_ssl_error_and_success_cap(client) -> None:
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.reason = "OK"
    ok_resp.url = "https://example.com"
    ok_resp.headers = {"content-type": "text/html", "server": "test"}
    ok_resp.iter_content.return_value = iter([b"x" * 600000])
    ok_resp.__enter__.return_value = ok_resp
    ok_resp.__exit__.return_value = False

    with patch("services.http_service.validate_http_url", side_effect=lambda u, resolve_dns=True: u), patch(
        "services.http_service.requests.Session.request", return_value=ok_resp
    ) as mock_get, patch(
        "services.http_service._inspect_tls_certificate",
        return_value={
            "tls_version": "TLSv1.3",
            "subject": "example.com",
            "issuer": "Test CA",
            "not_before": "Jan 01 00:00:00 2026 GMT",
            "not_after": "Dec 31 23:59:59 2027 GMT",
            "sans": ["example.com", "www.example.com"],
        },
    ):
        resp = client.post("/api/diagnostics/http", json={"url": "https://example.com"})
        assert resp.status_code == 200
        data = resp.get_json()["data"]
        assert data["truncated"] is True
        assert data["bytes_read"] == 512 * 1024
        assert data["tls_verified"] is True
        assert data["tls_status"] == "verified"
        assert data["tls_label"] == "Verified (HTTPS)"
        assert data["tls_cert"]["tls_version"] == "TLSv1.3"
        assert isinstance(mock_get.call_args.kwargs["verify"], str)

        head_resp = client.post("/api/diagnostics/http", json={"url": "https://example.com", "method": "HEAD"})
        assert head_resp.status_code == 200
        assert head_resp.get_json()["data"]["method"] == "HEAD"
        assert head_resp.get_json()["data"]["bytes_read"] == 0

        bad_method = client.post("/api/diagnostics/http", json={"url": "https://example.com", "method": "DELETE"})
        assert bad_method.status_code == 400

        # Optional per-request insecure TLS fallback must clearly label result as skipped.
        insecure_resp = client.post(
            "/api/diagnostics/http",
            json={"url": "https://example.com", "allow_insecure_tls": True},
        )
        assert insecure_resp.status_code == 200
        insecure_data = insecure_resp.get_json()["data"]
        assert insecure_data["tls_verified"] is False
        assert insecure_data["tls_status"] == "skipped"
        assert insecure_data["tls_label"] == "Unverified (TLS skipped)"
        assert mock_get.call_args.kwargs["verify"] is False

    # Plain HTTP URL displays "Plain HTTP".
    http_resp = MagicMock()
    http_resp.status_code = 200
    http_resp.reason = "OK"
    http_resp.url = "http://example.com"
    http_resp.headers = {}
    http_resp.iter_content.return_value = iter([b"ok"])
    http_resp.__enter__.return_value = http_resp
    http_resp.__exit__.return_value = False
    with patch("services.http_service.validate_http_url", side_effect=lambda u, resolve_dns=True: u), patch(
        "services.http_service.requests.Session.request", return_value=http_resp
    ):
        plain = client.post("/api/diagnostics/http", json={"url": "http://example.com"}).get_json()["data"]
        assert plain["tls_status"] == "plain_http"
        assert plain["tls_label"] == "Plain HTTP"

    # SSLError exposes underlying reason, troubleshooting note, and "Verification failed" label.
    ssl_exc = requests.exceptions.SSLError("certificate verify failed: self-signed certificate in certificate chain")
    with patch("services.http_service.validate_http_url", side_effect=lambda u, resolve_dns=True: u), patch(
        "services.http_service.requests.Session.request", side_effect=ssl_exc
    ):
        resp = client.post("/api/diagnostics/http", json={"url": "https://example.com"})
        assert resp.status_code == 200
        ssl_data = resp.get_json()["data"]
        assert ssl_data["tls_verified"] is False
        assert ssl_data["tls_status"] == "failed"
        assert ssl_data["tls_label"] == "Verification failed"
        assert "self-signed certificate" in ssl_data["tls_error_detail"]
        assert "certifi" in ssl_data["error"]
        assert "proxy" in ssl_data["error"]

    # Non-boolean allow_insecure_tls is rejected.
    bad_flag = client.post(
        "/api/diagnostics/http",
        json={"url": "https://example.com", "allow_insecure_tls": "true"},
    )
    assert bad_flag.status_code == 400


def test_api_network_info_public_ip_opt_in(client) -> None:
    with patch("services.network_info_service.requests.get") as mock_get:
        resp_default = client.get("/api/network/info")
        assert resp_default.status_code == 200
        assert resp_default.get_json()["data"]["public_ip"]["enabled"] is False
        mock_get.assert_not_called()

        mock_http = MagicMock()
        mock_http.json.return_value = {"ip": "203.0.113.42"}
        mock_http.raise_for_status.return_value = None
        mock_get.return_value = mock_http

        resp_opt_in = client.get("/api/network/info?include_public_ip=true")
        assert resp_opt_in.status_code == 200
        assert resp_opt_in.get_json()["data"]["public_ip"]["ip"] == "203.0.113.42"
        mock_get.assert_called_once()


def test_api_history_and_csv_export_lifecycle(client) -> None:
    mock_completed = subprocess.CompletedProcess(
        args=["ping"],
        returncode=0,
        stdout=(
            "Reply from 8.8.8.8: bytes=32 time=12ms TTL=117\n"
            "Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n"
        ),
        stderr="",
    )
    with patch("services.connectivity_service.subprocess.run", return_value=mock_completed), patch(
        "services.connectivity_service.get_primary_local_ip", return_value="10.20.30.40"
    ):
        created = client.post("/api/diagnostics/connectivity", json={"target": "8.8.8.8", "count": 1}).get_json()["data"]

    summary = client.get("/api/dashboard/summary")
    assert summary.status_code == 200
    assert summary.get_json()["data"]["total_tests"] == 1

    export_redacted = client.get("/api/reports/export?exclude_sensitive=true&filename=../../evil.csv")
    assert export_redacted.status_code == 200
    assert "text/csv" in export_redacted.content_type
    assert 'filename="evil.csv"' in export_redacted.headers.get("Content-Disposition", "")
    csv_body = export_redacted.get_data(as_text=True)
    assert "10.20.30.40" not in csv_body

    del_one = client.delete(f"/api/history?id={created['record_id']}")
    assert del_one.status_code == 200
    assert del_one.get_json()["data"]["deleted_count"] == 1

    del_missing = client.delete(f"/api/history?id={created['record_id']}")
    assert del_missing.status_code == 404

    # Full-table delete requires explicit ?confirm=true.
    del_unconfirmed = client.delete("/api/history")
    assert del_unconfirmed.status_code == 400
    assert del_unconfirmed.get_json()["ok"] is False

    del_confirmed = client.delete("/api/history?confirm=true")
    assert del_confirmed.status_code == 200
    assert del_confirmed.get_json()["ok"] is True

    # Cross-origin state-changing requests are rejected; same-origin is allowed.
    cross_origin = client.delete(
        "/api/history?confirm=true",
        headers={"Origin": "https://evil.example"},
    )
    assert cross_origin.status_code == 403
    assert cross_origin.get_json()["ok"] is False

    cross_site_fetch = client.post(
        "/api/diagnostics/connectivity",
        json={"target": "8.8.8.8"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site_fetch.status_code == 403

    same_origin = client.delete(
        "/api/history?confirm=true",
        headers={"Origin": "http://localhost"},
    )
    assert same_origin.status_code == 200

    unknown_api = client.get("/api/does-not-exist")
    assert unknown_api.status_code == 404
    assert unknown_api.get_json()["ok"] is False


def test_ping_dropped_probe_sequence_tracking() -> None:
    linux_loss = """
    64 bytes from 8.8.8.8: icmp_seq=1 ttl=57 time=10.2 ms
    64 bytes from 8.8.8.8: icmp_seq=3 ttl=57 time=12.4 ms
    3 packets transmitted, 2 received, 33% packet loss
    """
    parsed_posix = parse_ping_output(linux_loss, 3)
    assert [s["status"] for s in parsed_posix["samples"]] == ["ok", "timeout", "ok"]
    assert parsed_posix["samples"][1]["probe"] == 2
    assert parsed_posix["samples"][1]["rtt_ms"] is None

    win_loss = """
    Reply from 8.8.8.8: bytes=32 time=11ms TTL=117
    Request timed out.
    Reply from 8.8.8.8: bytes=32 time=15ms TTL=117
    Packets: Sent = 3, Received = 2, Lost = 1 (33% loss),
    """
    parsed_win = parse_ping_output(win_loss, 3)
    assert [s["status"] for s in parsed_win["samples"]] == ["ok", "timeout", "ok"]
    assert parsed_win["samples"][1]["probe"] == 2


def test_http_service_truststore_import_error_fallback() -> None:
    import builtins
    import importlib
    import services.http_service as http_mod

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "truststore":
            raise ImportError("truststore not installed")
        return real_import(name, globals, locals, fromlist, level)

    with patch.object(builtins, "__import__", side_effect=fake_import):
        reloaded = importlib.reload(http_mod)
        ok_resp = MagicMock()
        ok_resp.status_code = 200
        ok_resp.reason = "OK"
        ok_resp.url = "http://example.com"
        ok_resp.headers = {}
        ok_resp.iter_content.return_value = iter([b"hi"])
        ok_resp.__enter__.return_value = ok_resp
        ok_resp.__exit__.return_value = False
        with patch.object(reloaded, "validate_http_url", side_effect=lambda u, resolve_dns=True: u), patch.object(
            reloaded.requests.Session, "request", return_value=ok_resp
        ) as mock_req:
            result = reloaded.check_http_endpoint("http://example.com")
            assert result["status_code"] == 200
            assert isinstance(mock_req.call_args.kwargs["verify"], str)
    # Restore module cleanly after fallback test.
    importlib.reload(http_mod)


def test_network_info_service_ssl_error_handled(client) -> None:
    with patch(
        "services.network_info_service.requests.get",
        side_effect=requests.exceptions.SSLError("bad cert"),
    ):
        resp = client.get("/api/network/info?include_public_ip=true")
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["ok"] is True
        pub = payload["data"]["public_ip"]
        assert pub["enabled"] is True
        assert pub["ip"] is None
        assert "SSLError" in pub["error"]


def test_api_traceroute_stream_sse_events(client) -> None:
    bad = client.get("/api/diagnostics/traceroute/stream?target=bad;host")
    assert bad.status_code == 400
    assert bad.get_json()["ok"] is False

    fake_events = [
        ("meta", {"target": "8.8.8.8", "os": "Windows", "command": "tracert 8.8.8.8", "max_hops": 3}),
        ("raw", {"line": "  1     1 ms     1 ms     1 ms  192.168.1.1"}),
        ("hop", {"hop": 1, "ip": "192.168.1.1", "hostname": None, "rtts_ms": [1.0, 1.0, 1.0], "avg_rtt_ms": 1.0, "status": "ok"}),
        (
            "done",
            {
                "target": "8.8.8.8",
                "os": "Windows",
                "command": "tracert 8.8.8.8",
                "status": "success",
                "duration_ms": 50.0,
                "hop_count": 1,
                "responding_hops": 1,
                "hops": [{"hop": 1, "ip": "192.168.1.1", "hostname": None, "rtts_ms": [1.0], "avg_rtt_ms": 1.0, "status": "ok"}],
                "local_ip": "192.168.1.10",
                "error": None,
                "raw_output": "  1 1 ms 192.168.1.1",
            },
        ),
    ]
    with patch("app.stream_traceroute_hops", return_value=iter(fake_events)):
        resp = client.get("/api/diagnostics/traceroute/stream?target=8.8.8.8&max_hops=3")
        assert resp.status_code == 200
        assert "text/event-stream" in resp.content_type
        body = resp.get_data(as_text=True)
        assert "event: meta" in body
        assert "event: hop" in body
        assert "event: done" in body
        assert "192.168.1.1" in body
