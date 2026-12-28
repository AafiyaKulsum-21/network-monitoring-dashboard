"""Safe HTTP diagnostic service with SSRF protection, TLS verification, and size caps."""

from __future__ import annotations

import platform
import re
import socket
import ssl
import time
import warnings
from typing import Any
from urllib.parse import urljoin, urlparse

import certifi
import requests
from urllib3.exceptions import InsecureRequestWarning

try:
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

from config import Config
from services.network_info_service import get_primary_local_ip
from utils.validators import ValidationError, validate_http_url

_SUMMARY_HEADER_KEYS = (
    "content-type",
    "content-length",
    "server",
    "cache-control",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "location",
    "date",
    "content-encoding",
)

_REDIRECT_CODES = {301, 302, 303, 307, 308}
_ALLOWED_HTTP_METHODS = {"GET", "HEAD"}
_SSL_VERIFY_REASON_RE = re.compile(r"\[SSL:[^\]]+\][^)'\"]*|certificate verify failed[^)'\"]*|hostname mismatch[^)'\"]*", re.IGNORECASE)
_SSL_TROUBLESHOOTING_HINT = (
    "If this persists on valid sites like https://example.com, run "
    "'pip install --upgrade certifi', check your system date/time, or check "
    "antivirus/college proxy HTTPS inspection settings."
)


def _extract_headers_summary(headers: Any) -> dict[str, str]:
    summary: dict[str, str] = {}
    for key in _SUMMARY_HEADER_KEYS:
        if key in headers:
            summary[key] = str(headers[key])[:300]
    return summary


def _extract_ssl_error_reason(exc: BaseException) -> str:
    """Walk chained exceptions to expose the exact underlying TLS failure reason."""
    candidates: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        candidates.append(current)
        next_exc = current.__cause__ or current.__context__
        if next_exc is None and current.args:
            reason_arg = getattr(current.args[0], "reason", None)
            if isinstance(reason_arg, BaseException):
                next_exc = reason_arg
        current = next_exc

    for err in reversed(candidates):
        if isinstance(err, ssl.SSLError):
            detail = str(err).strip()
            if detail:
                return detail[:280]

    raw_text = str(exc).strip()
    match = _SSL_VERIFY_REASON_RE.search(raw_text)
    if match:
        return match.group(0).strip()[:280]
    return (raw_text or exc.__class__.__name__)[:280]


def _tls_metadata(
    url: str,
    *,
    allow_insecure_tls: bool,
    outcome: str,
) -> dict[str, Any]:
    """Return consistent TLS verification flags and human-readable display labels."""
    is_https = url.lower().startswith("https://")
    if not is_https:
        return {
            "tls_verified": False,
            "tls_status": "plain_http",
            "tls_label": "Plain HTTP",
        }
    if allow_insecure_tls:
        return {
            "tls_verified": False,
            "tls_status": "skipped",
            "tls_label": "Unverified (TLS skipped)",
        }
    if outcome == "verified":
        return {
            "tls_verified": True,
            "tls_status": "verified",
            "tls_label": "Verified (HTTPS)",
        }
    if outcome == "failed":
        return {
            "tls_verified": False,
            "tls_status": "failed",
            "tls_label": "Verification failed",
        }
    return {
        "tls_verified": False,
        "tls_status": "not_completed",
        "tls_label": "Not completed (HTTPS)",
    }


def _format_cert_name(rdn_seq: Any) -> str | None:
    if not rdn_seq:
        return None
    fields: dict[str, str] = {}
    for rdn in rdn_seq:
        for key, value in rdn:
            fields[key] = value
    cn = fields.get("commonName")
    org = fields.get("organizationName")
    if cn and org and cn != org:
        return f"{cn} ({org})"
    return cn or org or None


def _inspect_tls_certificate(url: str, *, timeout_sec: float = 4.0) -> dict[str, Any] | None:
    """Fetch read-only TLS certificate metadata using the active SSL trust context."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    port = parsed.port or 443
    try:
        context = ssl.create_default_context()
        with socket.create_connection((parsed.hostname, port), timeout=min(timeout_sec, 4.0)) as raw_sock:
            with context.wrap_socket(raw_sock, server_hostname=parsed.hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                sans = [
                    val
                    for kind, val in cert.get("subjectAltName", ())
                    if kind == "DNS"
                ][:8]
                return {
                    "tls_version": tls_sock.version(),
                    "subject": _format_cert_name(cert.get("subject")),
                    "issuer": _format_cert_name(cert.get("issuer")),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "sans": sans,
                }
    except (OSError, ssl.SSLError):
        return None


def check_http_endpoint(
    raw_url: str,
    *,
    method: str = "GET",
    timeout_sec: float = Config.DEFAULT_HTTP_TIMEOUT_SEC,
    max_redirects: int = Config.MAX_HTTP_REDIRECTS,
    max_bytes: int = Config.MAX_HTTP_RESPONSE_BYTES,
    allow_insecure_tls: bool = False,
) -> dict[str, Any]:
    """Perform a safe HTTP GET/HEAD diagnostic with redirect-by-redirect SSRF validation."""
    clean_method = str(method or "GET").strip().upper()
    if clean_method not in _ALLOWED_HTTP_METHODS:
        raise ValidationError("HTTP method must be GET or HEAD.")

    # Note: TOCTOU DNS-rebinding window exists between validate_http_url() resolving
    # the hostname and requests performing its own DNS resolution during connect.
    current_url = validate_http_url(raw_url, resolve_dns=True)
    local_ip = get_primary_local_ip()
    redirects: list[dict[str, Any]] = []
    os_name = platform.system()
    # Keep certificate verification strictly enabled using certifi's CA bundle by default.
    ca_bundle = certifi.where()
    verify_target: bool | str = False if allow_insecure_tls else ca_bundle

    start = time.perf_counter()
    redirect_ms = 0.0
    session = requests.Session()
    session.headers.update({"User-Agent": Config.HTTP_USER_AGENT})

    try:
        for _ in range(max_redirects + 1):
            hop_start = time.perf_counter()
            with warnings.catch_warnings():
                if allow_insecure_tls:
                    warnings.simplefilter("ignore", InsecureRequestWarning)
                with session.request(
                    clean_method,
                    current_url,
                    timeout=timeout_sec,
                    verify=verify_target,
                    allow_redirects=False,
                    stream=True,
                ) as response:
                    status_code = response.status_code
                    if status_code in _REDIRECT_CODES and response.headers.get("Location"):
                        next_target = urljoin(current_url, response.headers["Location"])
                        if len(redirects) >= max_redirects:
                            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
                            tls_info = _tls_metadata(
                                current_url,
                                allow_insecure_tls=allow_insecure_tls,
                                outcome="verified",
                            )
                            return {
                                "url": raw_url,
                                "final_url": current_url,
                                "method": clean_method,
                                "status": "warning",
                                "status_code": status_code,
                                "reason": response.reason or "",
                                "duration_ms": elapsed_ms,
                                "redirect_ms": round(redirect_ms, 3),
                                "header_ms": round((time.perf_counter() - hop_start) * 1000.0, 3),
                                "bytes_read": 0,
                                "truncated": False,
                                "allow_insecure_tls": allow_insecure_tls,
                                "ca_bundle": None if allow_insecure_tls else ca_bundle,
                                "tls_error_detail": None,
                                "troubleshooting_hint": None,
                                "tls_cert": None,
                                **tls_info,
                                "redirects": redirects,
                                "headers_summary": _extract_headers_summary(response.headers),
                                "local_ip": local_ip,
                                "error": f"Redirect limit ({max_redirects}) exceeded.",
                            }

                        # Re-validate every redirect destination to block redirect-based SSRF.
                        validated_next = validate_http_url(next_target, resolve_dns=True)
                        redirect_ms += (time.perf_counter() - hop_start) * 1000.0
                        redirects.append({"from": current_url, "to": validated_next, "status_code": status_code})
                        current_url = validated_next
                        continue

                    header_ms = round((time.perf_counter() - hop_start) * 1000.0, 3)
                    bytes_read = 0
                    truncated = False
                    if clean_method != "HEAD":
                        for chunk in response.iter_content(chunk_size=16384):
                            if not chunk:
                                continue
                            bytes_read += len(chunk)
                            if bytes_read >= max_bytes:
                                bytes_read = max_bytes
                                truncated = True
                                break

                    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
                    headers_summary = _extract_headers_summary(response.headers)
                    final_url = response.url or current_url
                    tls_info = _tls_metadata(
                        final_url,
                        allow_insecure_tls=allow_insecure_tls,
                        outcome="verified",
                    )
                    tls_cert = (
                        _inspect_tls_certificate(final_url, timeout_sec=timeout_sec)
                        if tls_info["tls_status"] == "verified"
                        else None
                    )

                    if 200 <= status_code < 400:
                        overall_status = "success"
                    elif 400 <= status_code < 500:
                        overall_status = "warning"
                    else:
                        overall_status = "error"

                    return {
                        "url": raw_url,
                        "final_url": final_url,
                        "method": clean_method,
                        "status": overall_status,
                        "status_code": status_code,
                        "reason": response.reason or "",
                        "duration_ms": elapsed_ms,
                        "redirect_ms": round(redirect_ms, 3),
                        "header_ms": header_ms,
                        "bytes_read": bytes_read,
                        "truncated": truncated,
                        "allow_insecure_tls": allow_insecure_tls,
                        "ca_bundle": None if allow_insecure_tls else ca_bundle,
                        "tls_error_detail": None,
                        "troubleshooting_hint": None,
                        "tls_cert": tls_cert,
                        **tls_info,
                        "redirects": redirects,
                        "headers_summary": headers_summary,
                        "local_ip": local_ip,
                        "error": None,
                    }
    except ValidationError:
        raise
    except requests.exceptions.SSLError as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        ssl_reason = _extract_ssl_error_reason(exc)
        tls_info = _tls_metadata(
            current_url,
            allow_insecure_tls=False,
            outcome="failed",
        )
        return {
            "url": raw_url,
            "final_url": current_url,
            "status": "error",
            "status_code": None,
            "reason": "",
            "duration_ms": elapsed_ms,
            "bytes_read": 0,
            "truncated": False,
            "allow_insecure_tls": allow_insecure_tls,
            "ca_bundle": None if allow_insecure_tls else ca_bundle,
            "tls_error_detail": ssl_reason,
            "troubleshooting_hint": _SSL_TROUBLESHOOTING_HINT,
            **tls_info,
            "redirects": redirects,
            "headers_summary": {},
            "local_ip": local_ip,
            "error": (
                f"TLS certificate verification failed ({os_name}): {ssl_reason}. "
                f"{_SSL_TROUBLESHOOTING_HINT}"
            ),
        }
    except requests.exceptions.Timeout:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        tls_info = _tls_metadata(
            current_url,
            allow_insecure_tls=allow_insecure_tls,
            outcome="not_completed",
        )
        return {
            "url": raw_url,
            "final_url": current_url,
            "status": "unreachable",
            "status_code": None,
            "reason": "",
            "duration_ms": elapsed_ms,
            "bytes_read": 0,
            "truncated": False,
            "allow_insecure_tls": allow_insecure_tls,
            "ca_bundle": None if allow_insecure_tls else ca_bundle,
            "tls_error_detail": None,
            "troubleshooting_hint": None,
            **tls_info,
            "redirects": redirects,
            "headers_summary": {},
            "local_ip": local_ip,
            "error": f"HTTP request timed out after {timeout_sec:.1f} seconds.",
        }
    except requests.exceptions.ConnectionError:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        tls_info = _tls_metadata(
            current_url,
            allow_insecure_tls=allow_insecure_tls,
            outcome="not_completed",
        )
        return {
            "url": raw_url,
            "final_url": current_url,
            "status": "unreachable",
            "status_code": None,
            "reason": "",
            "duration_ms": elapsed_ms,
            "bytes_read": 0,
            "truncated": False,
            "allow_insecure_tls": allow_insecure_tls,
            "ca_bundle": None if allow_insecure_tls else ca_bundle,
            "tls_error_detail": None,
            "troubleshooting_hint": None,
            **tls_info,
            "redirects": redirects,
            "headers_summary": {},
            "local_ip": local_ip,
            "error": "Could not establish a connection to the target server.",
        }
    except requests.exceptions.RequestException as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        tls_info = _tls_metadata(
            current_url,
            allow_insecure_tls=allow_insecure_tls,
            outcome="not_completed",
        )
        return {
            "url": raw_url,
            "final_url": current_url,
            "status": "error",
            "status_code": None,
            "reason": "",
            "duration_ms": elapsed_ms,
            "bytes_read": 0,
            "truncated": False,
            "allow_insecure_tls": allow_insecure_tls,
            "ca_bundle": None if allow_insecure_tls else ca_bundle,
            "tls_error_detail": None,
            "troubleshooting_hint": None,
            **tls_info,
            "redirects": redirects,
            "headers_summary": {},
            "local_ip": local_ip,
            "error": f"HTTP diagnostic error: {exc.__class__.__name__}.",
        }
    finally:
        session.close()

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
    tls_info = _tls_metadata(
        current_url,
        allow_insecure_tls=allow_insecure_tls,
        outcome="not_completed",
    )
    return {
        "url": raw_url,
        "final_url": current_url,
        "status": "error",
        "status_code": None,
        "reason": "",
        "duration_ms": elapsed_ms,
        "bytes_read": 0,
        "truncated": False,
        "allow_insecure_tls": allow_insecure_tls,
        "ca_bundle": None if allow_insecure_tls else ca_bundle,
        "tls_error_detail": None,
        "troubleshooting_hint": None,
        **tls_info,
        "redirects": redirects,
        "headers_summary": {},
        "local_ip": local_ip,
        "error": "Unexpected redirect handling error.",
    }
