"""Local network interface inspection using psutil and optional public IP lookup."""

from __future__ import annotations

import platform
import socket
from typing import Any

import certifi
import psutil
import requests

from config import Config


def get_primary_local_ip() -> str | None:
    """Determine the primary outbound local IPv4 address without sending packets."""
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        if sock is not None:
            sock.close()

    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip:
            return hostname_ip
    except OSError:
        pass

    return None


def _lookup_public_ip() -> dict[str, Any]:
    """Perform an explicit public IP lookup only when the user enables the toggle."""
    try:
        response = requests.get(
            Config.PUBLIC_IP_LOOKUP_URL,
            timeout=Config.PUBLIC_IP_TIMEOUT_SEC,
            verify=certifi.where(),
            headers={"User-Agent": Config.HTTP_USER_AGENT},
        )
        response.raise_for_status()
        payload = response.json()
        public_ip = str(payload.get("ip", "")).strip() or None
        return {
            "enabled": True,
            "ip": public_ip,
            "source": "api.ipify.org",
            "error": None if public_ip else "Lookup returned an empty IP address.",
        }
    except requests.RequestException as exc:
        return {
            "enabled": True,
            "ip": None,
            "source": "api.ipify.org",
            "error": f"Public IP lookup failed: {exc.__class__.__name__}.",
        }
    except ValueError:
        return {
            "enabled": True,
            "ip": None,
            "source": "api.ipify.org",
            "error": "Public IP service returned malformed JSON.",
        }


def get_network_info(*, include_public_ip: bool = False) -> dict[str, Any]:
    """Collect local hostname, OS, primary IP, and active interface stats."""
    hostname = socket.gethostname()
    fqdn = socket.getfqdn()
    primary_ip = get_primary_local_ip()

    addrs_map = psutil.net_if_addrs()
    stats_map = psutil.net_if_stats()
    io_map = psutil.net_io_counters(pernic=True) or {}

    interfaces: list[dict[str, Any]] = []
    local_ips: list[str] = []

    for name, addr_list in sorted(addrs_map.items()):
        stat = stats_map.get(name)
        io_counter = io_map.get(name)

        ipv4_list: list[dict[str, str | None]] = []
        ipv6_list: list[dict[str, str | None]] = []

        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4_list.append({"address": addr.address, "netmask": addr.netmask})
                if addr.address and not addr.address.startswith("127.") and addr.address not in local_ips:
                    local_ips.append(addr.address)
            elif addr.family == socket.AF_INET6:
                clean_ipv6 = addr.address.split("%")[0]
                ipv6_list.append({"address": clean_ipv6, "netmask": addr.netmask})

        is_up = bool(stat.isup) if stat is not None else False
        speed_mbps = int(stat.speed) if stat is not None and stat.speed else None
        mtu = int(stat.mtu) if stat is not None and stat.mtu else None

        interfaces.append(
            {
                "name": name,
                "is_up": is_up,
                "speed_mbps": speed_mbps,
                "mtu": mtu,
                "ipv4": ipv4_list,
                "ipv6": ipv6_list,
                "bytes_sent": int(io_counter.bytes_sent) if io_counter else None,
                "bytes_recv": int(io_counter.bytes_recv) if io_counter else None,
                "packets_sent": int(io_counter.packets_sent) if io_counter else None,
                "packets_recv": int(io_counter.packets_recv) if io_counter else None,
            }
        )

    # Sort active interfaces first, then by name.
    interfaces.sort(key=lambda item: (not item["is_up"], item["name"].lower()))

    public_ip_info = (
        _lookup_public_ip()
        if include_public_ip
        else {"enabled": False, "ip": None, "source": None, "error": None}
    )

    return {
        "hostname": hostname,
        "fqdn": fqdn,
        "os": platform.system(),
        "os_release": platform.release(),
        "primary_local_ip": primary_ip,
        "local_ips": local_ips,
        "active_interface_count": sum(1 for iface in interfaces if iface["is_up"]),
        "total_interface_count": len(interfaces),
        "interfaces": interfaces,
        "public_ip": public_ip_info,
    }
