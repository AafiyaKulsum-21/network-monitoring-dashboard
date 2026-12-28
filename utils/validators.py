"""Strict input validation and SSRF protection helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

from config import Config

# Control characters and shell metacharacters forbidden in host/domain inputs.
_FORBIDDEN_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f;|&`$()<>\\\"'{}\[\]!*?]")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_BLOCKED_HOSTNAME_SUFFIXES = (".localhost", ".local", ".internal")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class ValidationError(ValueError):
    """Raised when user-supplied diagnostic parameters fail validation."""


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_host(raw_host: object, field_name: str = "target") -> str:
    """Validate an IPv4/IPv6 address or RFC 1123 hostname."""
    if not isinstance(raw_host, str):
        raise ValidationError(f"Enter a valid {field_name} hostname or IP address.")

    host = raw_host.strip()
    if not host:
        raise ValidationError(f"The {field_name} field cannot be empty.")

    if len(host) > 253:
        raise ValidationError(f"The {field_name} exceeds the maximum length of 253 characters.")

    if host.startswith("-") or _FORBIDDEN_CHARS_RE.search(host):
        raise ValidationError(f"The {field_name} contains invalid characters.")

    # Strip trailing root dot only for hostname validation.
    candidate = host[:-1] if host.endswith(".") else host
    if not candidate:
        raise ValidationError(f"Enter a valid {field_name} hostname or IP address.")

    if _is_valid_ip(candidate):
        return str(ipaddress.ip_address(candidate))

    if candidate.lower() == "localhost":
        return "localhost"

    labels = candidate.split(".")
    # Purely numeric last label is not a valid DNS TLD (rejects malformed IPs like 999.999.1.1).
    if len(labels) >= 2 and all(label.isdigit() for label in labels):
        raise ValidationError(f"Enter a valid IPv4 address or hostname for {field_name}.")

    for label in labels:
        if not label or not _HOSTNAME_LABEL_RE.match(label):
            raise ValidationError(
                f"The {field_name} must be a valid hostname or IP address."
            )

    return candidate.lower()


def validate_domain(raw_domain: object) -> str:
    """Validate a DNS domain name (rejects raw IP addresses and schemes)."""
    if not isinstance(raw_domain, str):
        raise ValidationError("Enter a valid domain name.")

    domain = raw_domain.strip()
    if not domain:
        raise ValidationError("Domain name cannot be empty.")

    if "://" in domain or "/" in domain:
        raise ValidationError("Enter a domain name only, without http:// or paths.")

    validated = validate_host(domain, field_name="domain")
    if _is_valid_ip(validated):
        raise ValidationError("Enter a domain name (such as example.com), not an IP address.")

    if validated == "localhost":
        raise ValidationError("Enter a public DNS domain name for lookup.")

    return validated


def validate_record_type(raw_type: object) -> str:
    """Validate requested DNS record type against the supported allowlist."""
    if not isinstance(raw_type, str):
        raise ValidationError("Select a valid DNS record type.")

    record_type = raw_type.strip().upper()
    if record_type not in Config.ALLOWED_DNS_RECORD_TYPES:
        allowed = ", ".join(Config.ALLOWED_DNS_RECORD_TYPES)
        raise ValidationError(f"Unsupported DNS record type. Allowed types: {allowed}.")
    return record_type


def validate_bounded_int(
    raw_value: object,
    *,
    field_name: str,
    minimum: int,
    maximum: int,
    default: int,
) -> int:
    """Parse and clamp/validate an integer parameter strictly within bounds."""
    if raw_value is None or raw_value == "":
        return default

    if isinstance(raw_value, bool):
        raise ValidationError(f"{field_name} must be a whole number.")

    try:
        value = int(str(raw_value).strip())
    except (ValueError, TypeError) as exc:
        raise ValidationError(f"{field_name} must be a whole number.") from exc

    if value < minimum or value > maximum:
        raise ValidationError(f"{field_name} must be between {minimum} and {maximum}.")
    return value


def validate_probe_count(raw_count: object, default: int = Config.DEFAULT_PING_COUNT) -> int:
    """Validate ICMP probe count within safe configured bounds."""
    return validate_bounded_int(
        raw_count,
        field_name="Probe count",
        minimum=Config.MIN_PING_COUNT,
        maximum=Config.MAX_PING_COUNT,
        default=default,
    )


def validate_max_hops(raw_hops: object, default: int = Config.DEFAULT_MAX_HOPS) -> int:
    """Validate traceroute hop limit within safe configured bounds."""
    return validate_bounded_int(
        raw_hops,
        field_name="Max hops",
        minimum=Config.MIN_MAX_HOPS,
        maximum=Config.MAX_MAX_HOPS,
        default=default,
    )


def validate_timeout_sec(
    raw_timeout: object,
    default: int = Config.DEFAULT_PING_TIMEOUT_SEC,
) -> int:
    """Validate per-probe timeout in seconds."""
    return validate_bounded_int(
        raw_timeout,
        field_name="Timeout",
        minimum=Config.MIN_TIMEOUT_SEC,
        maximum=Config.MAX_TIMEOUT_SEC,
        default=default,
    )


def is_blocked_ssrf_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool = Config.ALLOW_PRIVATE_HTTP_TARGETS,
) -> tuple[bool, str | None]:
    """Check whether a resolved IP address is disallowed for outbound HTTP checks."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1).
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return True, "Loopback addresses (127.0.0.0/8, ::1) are blocked."
    if ip_obj.is_link_local:
        return True, "Link-local and metadata addresses (169.254.0.0/16, fe80::/10) are blocked."
    if ip_obj.is_unspecified:
        return True, "Unspecified addresses (0.0.0.0, ::) are blocked."
    if ip_obj.is_multicast:
        return True, "Multicast addresses are blocked."
    if ip_obj.is_reserved:
        return True, "Reserved IP ranges are blocked."
    if ip_obj.is_private and not allow_private:
        return True, "Private/internal network addresses are blocked by default."
    return False, None


def validate_http_url(
    raw_url: object,
    *,
    resolve_dns: bool = True,
    allow_private: bool = Config.ALLOW_PRIVATE_HTTP_TARGETS,
) -> str:
    """Validate an HTTP/HTTPS URL and enforce SSRF protection rules."""
    if not isinstance(raw_url, str):
        raise ValidationError("Enter a valid HTTP or HTTPS URL.")

    url = raw_url.strip()
    if not url:
        raise ValidationError("URL cannot be empty.")

    if len(url) > 2048:
        raise ValidationError("URL exceeds the maximum length of 2048 characters.")

    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise ValidationError("URL contains invalid control characters.")

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs are allowed.")

    if parsed.username or parsed.password:
        raise ValidationError("URLs containing embedded credentials are not allowed.")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("URL must include a valid hostname.")

    # Validate port if explicitly supplied.
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise ValidationError("URL port must be between 1 and 65535.")

    lower_host = hostname.lower().rstrip(".")
    if lower_host == "localhost" or any(
        lower_host.endswith(suffix) for suffix in _BLOCKED_HOSTNAME_SUFFIXES
    ):
        raise ValidationError("Localhost and internal hostnames are blocked for HTTP checks.")

    # Also reject malformed/illegal host characters.
    validated_host = validate_host(lower_host, field_name="URL host")

    # Direct IP literal check.
    if _is_valid_ip(validated_host):
        ip_obj = ipaddress.ip_address(validated_host)
        blocked, reason = is_blocked_ssrf_ip(ip_obj, allow_private=allow_private)
        if blocked:
            raise ValidationError(reason or "Target IP address is blocked.")
        if port is not None and port not in (80, 443, 8080, 8443):
            raise ValidationError("Only standard HTTP/HTTPS ports (80, 443, 8080, 8443) are allowed.")
        return url

    if port is not None and port not in (80, 443, 8080, 8443):
        raise ValidationError("Only standard HTTP/HTTPS ports (80, 443, 8080, 8443) are allowed.")

    if resolve_dns:
        check_host_ssrf_resolution(validated_host, port or (443 if parsed.scheme == "https" else 80), allow_private=allow_private)

    return url


def check_host_ssrf_resolution(
    hostname: str,
    port: int,
    *,
    allow_private: bool = Config.ALLOW_PRIVATE_HTTP_TARGETS,
) -> list[str]:
    """Resolve hostname and ensure no resolved IP falls in blocked SSRF ranges."""
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValidationError(f"Could not resolve hostname '{hostname}'.") from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        ip_text = entry[4][0]
        if ip_text not in resolved_ips:
            resolved_ips.append(ip_text)
        ip_obj = ipaddress.ip_address(ip_text)
        blocked, reason = is_blocked_ssrf_ip(ip_obj, allow_private=allow_private)
        if blocked:
            raise ValidationError(
                f"Hostname '{hostname}' resolved to a blocked address ({reason})"
            )

    if not resolved_ips:
        raise ValidationError(f"No IP addresses resolved for '{hostname}'.")

    return resolved_ips


def sanitize_filename(raw_name: str, default: str = "nexus-report.csv") -> str:
    """Sanitize a filename for Content-Disposition download headers."""
    name = raw_name.strip().replace("\\", "/").split("/")[-1]
    cleaned = _SAFE_FILENAME_RE.sub("-", name).strip("-.")
    if not cleaned:
        return default
    if not cleaned.lower().endswith(".csv"):
        cleaned = f"{cleaned}.csv"
    return cleaned[:120]
