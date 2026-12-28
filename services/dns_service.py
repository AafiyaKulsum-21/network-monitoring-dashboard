"""Real DNS lookup service powered by dnspython with strict timeouts."""

from __future__ import annotations

import time
from typing import Any

import dns.exception
import dns.resolver

from config import Config
from services.network_info_service import get_primary_local_ip
from utils.validators import validate_domain, validate_record_type


def _format_record(record_type: str, rdata: Any) -> dict[str, Any]:
    if record_type == "MX":
        return {
            "value": str(rdata.exchange).rstrip("."),
            "priority": int(rdata.preference),
        }
    if record_type == "TXT":
        parts = []
        for chunk in getattr(rdata, "strings", ()):
            parts.append(chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else str(chunk))
        return {"value": "".join(parts), "priority": None}
    if record_type in ("NS", "CNAME"):
        return {"value": str(rdata.target).rstrip("."), "priority": None}
    return {"value": str(rdata.address), "priority": None}


def lookup_dns(
    domain: str,
    record_type: str = "A",
    timeout_sec: float = Config.DEFAULT_DNS_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Resolve real DNS records for a domain and measure lookup duration."""
    clean_domain = validate_domain(domain)
    clean_type = validate_record_type(record_type)
    local_ip = get_primary_local_ip()

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout_sec
    resolver.lifetime = timeout_sec

    start = time.perf_counter()
    try:
        answer = resolver.resolve(clean_domain, clean_type, lifetime=timeout_sec)
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

        ttl = int(answer.rrset.ttl) if answer.rrset is not None else None
        records = []
        for rdata in answer:
            formatted = _format_record(clean_type, rdata)
            records.append(
                {
                    "name": clean_domain,
                    "type": clean_type,
                    "ttl": ttl,
                    "value": formatted["value"],
                    "priority": formatted["priority"],
                }
            )

        nameservers = [str(ns) for ns in resolver.nameservers[:4]]
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "success",
            "duration_ms": elapsed_ms,
            "record_count": len(records),
            "records": records,
            "nameservers": nameservers,
            "local_ip": local_ip,
            "error": None,
        }
    except dns.resolver.NXDOMAIN:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "error",
            "duration_ms": elapsed_ms,
            "record_count": 0,
            "records": [],
            "nameservers": [str(ns) for ns in resolver.nameservers[:4]],
            "local_ip": local_ip,
            "error": f"Domain '{clean_domain}' does not exist (NXDOMAIN).",
        }
    except dns.resolver.NoAnswer:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "warning",
            "duration_ms": elapsed_ms,
            "record_count": 0,
            "records": [],
            "nameservers": [str(ns) for ns in resolver.nameservers[:4]],
            "local_ip": local_ip,
            "error": f"No {clean_type} records found for '{clean_domain}'.",
        }
    except dns.resolver.NoNameservers:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "error",
            "duration_ms": elapsed_ms,
            "record_count": 0,
            "records": [],
            "nameservers": [str(ns) for ns in resolver.nameservers[:4]],
            "local_ip": local_ip,
            "error": "No reachable nameservers responded for this query.",
        }
    except dns.exception.Timeout:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "unreachable",
            "duration_ms": elapsed_ms,
            "record_count": 0,
            "records": [],
            "nameservers": [str(ns) for ns in resolver.nameservers[:4]],
            "local_ip": local_ip,
            "error": f"DNS query timed out after {timeout_sec:.1f} seconds.",
        }
    except dns.exception.DNSException as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        return {
            "domain": clean_domain,
            "record_type": clean_type,
            "status": "error",
            "duration_ms": elapsed_ms,
            "record_count": 0,
            "records": [],
            "nameservers": [str(ns) for ns in resolver.nameservers[:4]],
            "local_ip": local_ip,
            "error": f"DNS lookup failed: {exc.__class__.__name__}.",
        }
