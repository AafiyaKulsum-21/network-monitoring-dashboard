"""NEXUS — Network Monitoring and Diagnostic Dashboard Flask application."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from config import Config
from database.database import (
    clear_history,
    delete_history_item,
    get_dashboard_metrics,
    get_history,
    get_history_for_export,
    init_db,
    save_test_result,
)
from services.connectivity_service import check_connectivity
from services.dns_service import lookup_dns
from services.http_service import check_http_endpoint
from services.latency_service import measure_latency
from services.network_info_service import get_network_info, get_primary_local_ip
from services.packet_loss_service import measure_packet_loss
from services.traceroute_service import run_traceroute, stream_traceroute_hops
from utils.report_generator import build_report_filename, generate_csv_report
from utils.validators import (
    ValidationError,
    sanitize_filename,
    validate_host,
    validate_max_hops,
    validate_probe_count,
    validate_timeout_sec,
)


def api_response(
    *,
    ok: bool,
    data: dict[str, Any] | list[Any] | None = None,
    error: str | None = None,
    status_code: int = 200,
) -> tuple[Response, int]:
    """Return the unified NEXUS JSON contract."""
    payload = {
        "ok": ok,
        "data": data if ok else None,
        "error": None if ok else (error or "An unexpected error occurred."),
    }
    return jsonify(payload), status_code


def _read_json_body() -> dict[str, Any]:
    if not request.is_json:
        raw = request.get_json(silent=True)
        return raw if isinstance(raw, dict) else {}
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise ValidationError("Request body must be a JSON object.")
    return body


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def create_app(config_class: type[Config] = Config) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    def db_path() -> Path:
        return Path(app.config["DATABASE_PATH"])

    init_db(db_path=db_path(), schema_path=Path(app.config["SCHEMA_PATH"]))

    @app.before_request
    def reject_cross_origin_mutations() -> Any:
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site == "cross-site":
            return api_response(
                ok=False,
                error="Cross-origin requests are not allowed.",
                status_code=403,
            )
        origin = (request.headers.get("Origin") or "").strip()
        if origin:
            if origin.lower() == "null":
                return api_response(
                    ok=False,
                    error="Cross-origin requests are not allowed.",
                    status_code=403,
                )
            parsed = urlparse(origin)
            if (parsed.scheme.lower(), parsed.netloc.lower()) != (
                request.scheme.lower(),
                request.host.lower(),
            ):
                return api_response(
                    ok=False,
                    error="Cross-origin requests are not allowed.",
                    status_code=403,
                )
        return None

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
                "font-src 'self' https://fonts.gstatic.com data:; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none';"
            ),
        )
        return response

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": app.config["APP_NAME"],
            "app_version": app.config["APP_VERSION"],
            "default_connectivity_target": app.config["DEFAULT_CONNECTIVITY_TARGET"],
            "default_dns_domain": app.config["DEFAULT_DNS_DOMAIN"],
            "default_http_url": app.config["DEFAULT_HTTP_URL"],
            "allowed_dns_types": app.config["ALLOWED_DNS_RECORD_TYPES"],
            "min_ping_count": app.config["MIN_PING_COUNT"],
            "max_ping_count": app.config["MAX_PING_COUNT"],
            "default_ping_count": app.config["DEFAULT_PING_COUNT"],
            "min_max_hops": app.config["MIN_MAX_HOPS"],
            "max_max_hops": app.config["MAX_MAX_HOPS"],
            "default_max_hops": app.config["DEFAULT_MAX_HOPS"],
        }

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------
    @app.errorhandler(400)
    def handle_400(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return api_response(ok=False, error="Bad request.", status_code=400)
        return render_template("dashboard.html", active_page="dashboard"), 400

    @app.errorhandler(404)
    def handle_404(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return api_response(ok=False, error="Endpoint not found.", status_code=404)
        return render_template("dashboard.html", active_page="dashboard"), 404

    @app.errorhandler(405)
    def handle_405(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return api_response(ok=False, error="Method not allowed.", status_code=405)
        return render_template("dashboard.html", active_page="dashboard"), 405

    @app.errorhandler(413)
    def handle_413(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return api_response(ok=False, error="Request payload is too large.", status_code=413)
        return "Request payload is too large.", 413

    @app.errorhandler(500)
    def handle_500(_err: Any) -> Any:
        if request.path.startswith("/api/"):
            return api_response(ok=False, error="Internal server error.", status_code=500)
        return render_template("dashboard.html", active_page="dashboard"), 500

    # ------------------------------------------------------------------
    # Page routes (8 streamlined sections; academic companion has 2 views)
    # ------------------------------------------------------------------
    @app.route("/")
    def page_dashboard() -> str:
        return render_template("dashboard.html", active_page="dashboard")

    @app.route("/ping-latency")
    def page_ping_latency() -> str:
        return render_template("ping_latency.html", active_page="ping_latency")

    @app.route("/dns")
    def page_dns() -> str:
        return render_template("dns.html", active_page="dns")

    @app.route("/traceroute")
    def page_traceroute() -> str:
        return render_template("traceroute.html", active_page="traceroute")

    @app.route("/http-test")
    def page_http_test() -> str:
        return render_template("http_test.html", active_page="http_test")

    @app.route("/network-info")
    def page_network_info() -> str:
        return render_template("network_info.html", active_page="network_info")

    @app.route("/history-reports")
    def page_history_reports() -> str:
        return render_template("history_reports.html", active_page="history_reports")

    # ------------------------------------------------------------------
    # API routes — Unified { ok, data, error } contract
    # ------------------------------------------------------------------
    @app.get("/api/dashboard/summary")
    def api_dashboard_summary() -> tuple[Response, int]:
        try:
            metrics = get_dashboard_metrics(db_path=db_path())
            metrics["local_ip"] = get_primary_local_ip()
            metrics["defaults"] = {
                "connectivity_target": app.config["DEFAULT_CONNECTIVITY_TARGET"],
                "dns_domain": app.config["DEFAULT_DNS_DOMAIN"],
                "http_url": app.config["DEFAULT_HTTP_URL"],
            }
            return api_response(ok=True, data=metrics)
        except Exception:
            return api_response(ok=False, error="Failed to load dashboard summary.", status_code=500)

    @app.post("/api/diagnostics/connectivity")
    def api_connectivity() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            target = body.get("target", "")
            count = validate_probe_count(body.get("count"), default=2)
            timeout_sec = validate_timeout_sec(
                body.get("timeout_sec"),
                default=app.config["DEFAULT_PING_TIMEOUT_SEC"],
            )
            result = check_connectivity(target, count=count, timeout_sec=timeout_sec)

            record = save_test_result(
                test_type="connectivity",
                destination=result["target"],
                status=result["status"],
                latency_ms=result["latency_ms"],
                packet_loss_pct=result["packet_loss_pct"],
                duration_ms=result["latency_ms"],
                local_ip=result["local_ip"],
                details={
                    "reachable": result["reachable"],
                    "sent": result["sent"],
                    "received": result["received"],
                    "lost": result["lost"],
                    "os": result["os"],
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Connectivity check failed unexpectedly.", status_code=500)

    @app.post("/api/diagnostics/latency")
    def api_latency() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            target = body.get("target", "")
            count = validate_probe_count(body.get("count"), default=app.config["DEFAULT_PING_COUNT"])
            timeout_sec = validate_timeout_sec(
                body.get("timeout_sec"),
                default=app.config["DEFAULT_PING_TIMEOUT_SEC"],
            )
            result = measure_latency(target, count=count, timeout_sec=timeout_sec)

            record = save_test_result(
                test_type="latency",
                destination=result["target"],
                status=result["status"],
                latency_ms=result["avg_ms"],
                packet_loss_pct=result["packet_loss_pct"],
                duration_ms=result["avg_ms"],
                local_ip=result["local_ip"],
                details={
                    "min_ms": result["min_ms"],
                    "avg_ms": result["avg_ms"],
                    "max_ms": result["max_ms"],
                    "median_ms": result["median_ms"],
                    "std_dev_ms": result["std_dev_ms"],
                    "sent": result["sent"],
                    "received": result["received"],
                    "lost": result["lost"],
                    "os": result["os"],
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Latency test failed unexpectedly.", status_code=500)

    @app.post("/api/diagnostics/packet-loss")
    def api_packet_loss() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            target = body.get("target", "")
            count = validate_probe_count(body.get("count"), default=8)
            timeout_sec = validate_timeout_sec(
                body.get("timeout_sec"),
                default=app.config["DEFAULT_PING_TIMEOUT_SEC"],
            )
            result = measure_packet_loss(target, count=count, timeout_sec=timeout_sec)

            record = save_test_result(
                test_type="packet_loss",
                destination=result["target"],
                status=result["status"],
                latency_ms=result["avg_ms"],
                packet_loss_pct=result["packet_loss_pct"],
                duration_ms=result["avg_ms"],
                local_ip=result["local_ip"],
                details={
                    "sent": result["sent"],
                    "received": result["received"],
                    "lost": result["lost"],
                    "severity": result["severity"],
                    "os": result["os"],
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Packet loss test failed unexpectedly.", status_code=500)

    @app.post("/api/diagnostics/dns")
    def api_dns() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            domain = body.get("domain", "")
            record_type = body.get("record_type", "A")
            result = lookup_dns(
                domain,
                record_type=record_type,
                timeout_sec=app.config["DEFAULT_DNS_TIMEOUT_SEC"],
            )

            record = save_test_result(
                test_type="dns",
                destination=result["domain"],
                status=result["status"],
                latency_ms=result["duration_ms"],
                duration_ms=result["duration_ms"],
                local_ip=result["local_ip"],
                details={
                    "record_type": result["record_type"],
                    "record_count": result["record_count"],
                    "records": result["records"][:12],
                    "nameservers": result["nameservers"],
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="DNS lookup failed unexpectedly.", status_code=500)

    @app.post("/api/diagnostics/traceroute")
    def api_traceroute() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            target = body.get("target", "")
            max_hops = validate_max_hops(
                body.get("max_hops"),
                default=app.config["DEFAULT_MAX_HOPS"],
            )
            timeout_sec = validate_timeout_sec(
                body.get("timeout_sec"),
                default=app.config["DEFAULT_TRACEROUTE_TIMEOUT_SEC"],
            )
            result = run_traceroute(target, max_hops=max_hops, timeout_sec=timeout_sec)

            record = save_test_result(
                test_type="traceroute",
                destination=result["target"],
                status=result["status"],
                duration_ms=result["duration_ms"],
                local_ip=result["local_ip"],
                details={
                    "hop_count": result["hop_count"],
                    "responding_hops": result["responding_hops"],
                    "max_hops": max_hops,
                    "os": result["os"],
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Traceroute failed unexpectedly.", status_code=500)

    @app.get("/api/diagnostics/traceroute/stream")
    def api_traceroute_stream() -> Any:
        try:
            target = validate_host(request.args.get("target", ""))
            max_hops = validate_max_hops(
                request.args.get("max_hops"),
                default=app.config["DEFAULT_MAX_HOPS"],
            )
            timeout_sec = validate_timeout_sec(
                request.args.get("timeout_sec"),
                default=app.config["DEFAULT_TRACEROUTE_TIMEOUT_SEC"],
            )
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)

        def generate():
            for event_name, payload in stream_traceroute_hops(
                target,
                max_hops=max_hops,
                timeout_sec=timeout_sec,
            ):
                if event_name == "done":
                    record = save_test_result(
                        test_type="traceroute",
                        destination=payload["target"],
                        status=payload["status"],
                        duration_ms=payload["duration_ms"],
                        local_ip=payload["local_ip"],
                        details={
                            "hop_count": payload["hop_count"],
                            "responding_hops": payload["responding_hops"],
                            "max_hops": max_hops,
                            "os": payload["os"],
                            "error": payload["error"],
                        },
                        db_path=db_path(),
                    )
                    payload["record_id"] = record["id"]
                    payload["timestamp"] = record["timestamp"]
                yield f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/diagnostics/http")
    def api_http() -> tuple[Response, int]:
        try:
            body = _read_json_body()
            url = body.get("url", "")
            method = body.get("method", "GET")
            raw_insecure = body.get("allow_insecure_tls", False)
            if not isinstance(raw_insecure, bool):
                raise ValidationError("allow_insecure_tls must be a boolean value.")
            result = check_http_endpoint(
                url,
                method=method,
                timeout_sec=app.config["DEFAULT_HTTP_TIMEOUT_SEC"],
                max_redirects=app.config["MAX_HTTP_REDIRECTS"],
                max_bytes=app.config["MAX_HTTP_RESPONSE_BYTES"],
                allow_insecure_tls=raw_insecure,
            )

            record = save_test_result(
                test_type="http",
                destination=result["final_url"],
                status=result["status"],
                latency_ms=result["duration_ms"],
                duration_ms=result["duration_ms"],
                local_ip=result["local_ip"],
                details={
                    "requested_url": result["url"],
                    "method": result.get("method", "GET"),
                    "status_code": result["status_code"],
                    "reason": result["reason"],
                    "bytes_read": result["bytes_read"],
                    "truncated": result["truncated"],
                    "tls_verified": result["tls_verified"],
                    "tls_status": result["tls_status"],
                    "tls_label": result["tls_label"],
                    "allow_insecure_tls": result["allow_insecure_tls"],
                    "tls_error_detail": result["tls_error_detail"],
                    "tls_cert": result.get("tls_cert"),
                    "redirect_count": len(result["redirects"]),
                    "error": result["error"],
                },
                db_path=db_path(),
            )
            result["record_id"] = record["id"]
            result["timestamp"] = record["timestamp"]
            return api_response(ok=True, data=result)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="HTTP diagnostic failed unexpectedly.", status_code=500)

    @app.get("/api/network/info")
    def api_network_info() -> tuple[Response, int]:
        try:
            include_public_ip = _parse_bool(request.args.get("include_public_ip"), default=False)
            info = get_network_info(include_public_ip=include_public_ip)
            return api_response(ok=True, data=info)
        except Exception:
            return api_response(ok=False, error="Failed to inspect local network interfaces.", status_code=500)

    @app.get("/api/history")
    def api_get_history() -> tuple[Response, int]:
        try:
            page_raw = request.args.get("page", "1")
            per_page_raw = request.args.get("per_page", str(app.config["DEFAULT_PAGE_SIZE"]))
            try:
                page = int(page_raw)
                per_page = int(per_page_raw)
            except ValueError as exc:
                raise ValidationError("Pagination parameters must be whole numbers.") from exc

            data = get_history(
                search=request.args.get("search"),
                test_type=request.args.get("test_type"),
                status=request.args.get("status"),
                sort_by=request.args.get("sort_by", "timestamp"),
                order=request.args.get("order", "desc"),
                page=page,
                per_page=per_page,
                db_path=db_path(),
            )
            return api_response(ok=True, data=data)
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Failed to retrieve diagnostic history.", status_code=500)

    @app.delete("/api/history")
    def api_delete_history() -> tuple[Response, int]:
        try:
            id_param = request.args.get("id")
            if id_param is not None:
                try:
                    record_id = int(id_param)
                    if record_id <= 0:
                        raise ValueError
                except ValueError as exc:
                    raise ValidationError("History record ID must be a positive integer.") from exc

                deleted = delete_history_item(record_id, db_path=db_path())
                if not deleted:
                    return api_response(ok=False, error="History record not found.", status_code=404)
                return api_response(ok=True, data={"deleted_id": record_id, "deleted_count": 1})

            if not _parse_bool(request.args.get("confirm"), default=False):
                return api_response(
                    ok=False,
                    error="Pass ?confirm=true to clear all stored history records.",
                    status_code=400,
                )

            deleted_count = clear_history(db_path=db_path())
            return api_response(ok=True, data={"deleted_id": None, "deleted_count": deleted_count})
        except ValidationError as exc:
            return api_response(ok=False, error=str(exc), status_code=400)
        except Exception:
            return api_response(ok=False, error="Failed to delete history records.", status_code=500)

    @app.get("/api/reports/export")
    def api_export_report() -> Any:
        try:
            exclude_sensitive = _parse_bool(request.args.get("exclude_sensitive"), default=False)
            records = get_history_for_export(
                search=request.args.get("search"),
                test_type=request.args.get("test_type"),
                status=request.args.get("status"),
                db_path=db_path(),
            )
            csv_text = generate_csv_report(records, exclude_sensitive=exclude_sensitive)
            requested_name = request.args.get("filename")
            filename = (
                sanitize_filename(requested_name)
                if requested_name
                else build_report_filename()
            )
            return Response(
                csv_text,
                status=200,
                mimetype="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}"',
                    "Cache-Control": "no-store",
                },
            )
        except Exception:
            return api_response(ok=False, error="Failed to generate CSV report.", status_code=500)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=False)
