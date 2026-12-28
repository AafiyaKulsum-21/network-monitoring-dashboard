"""Application configuration for NEXUS Network Monitoring and Diagnostic Dashboard."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Default configuration with safe bounds and local-only binding."""

    APP_NAME = "NEXUS"
    APP_SUBTITLE = "Network Monitoring and Diagnostic Dashboard"
    APP_VERSION = "1.0.0"

    # Server defaults: strictly local and non-debug by default.
    HOST = os.environ.get("NEXUS_HOST", "127.0.0.1")
    PORT = int(os.environ.get("NEXUS_PORT", "5000"))
    DEBUG = False

    # SQLite storage path.
    DATABASE_DIR = BASE_DIR / "database"
    DATABASE_PATH = Path(
        os.environ.get("NEXUS_DATABASE_PATH", str(DATABASE_DIR / "nexus.db"))
    )
    SCHEMA_PATH = DATABASE_DIR / "schema.sql"

    # Security limits and secret key.
    SECRET_KEY = os.environ.get("NEXUS_SECRET_KEY") or secrets.token_hex(32)
    MAX_CONTENT_LENGTH = 64 * 1024  # 64 KB request payload cap

    # Diagnostic safety bounds.
    MIN_PING_COUNT = 1
    MAX_PING_COUNT = 20
    DEFAULT_PING_COUNT = 4

    MIN_TIMEOUT_SEC = 1
    MAX_TIMEOUT_SEC = 10
    DEFAULT_PING_TIMEOUT_SEC = 2

    MIN_MAX_HOPS = 1
    MAX_MAX_HOPS = 30
    DEFAULT_MAX_HOPS = 15
    DEFAULT_TRACEROUTE_TIMEOUT_SEC = 2
    TRACEROUTE_SUBPROCESS_TIMEOUT_SEC = 45

    DEFAULT_DNS_TIMEOUT_SEC = 4.0
    ALLOWED_DNS_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")

    # HTTP diagnostic safety settings.
    DEFAULT_HTTP_TIMEOUT_SEC = 8.0
    MAX_HTTP_REDIRECTS = 5
    MAX_HTTP_RESPONSE_BYTES = 512 * 1024  # 512 KB cap
    ALLOW_PRIVATE_HTTP_TARGETS = False
    HTTP_USER_AGENT = "NEXUS-Network-Diagnostic/1.0"

    # Optional explicit public IP lookup (never called unless user requests it).
    PUBLIC_IP_LOOKUP_URL = "https://api.ipify.org?format=json"
    PUBLIC_IP_TIMEOUT_SEC = 4.0

    # History pagination defaults.
    DEFAULT_PAGE_SIZE = 20
    MAX_PAGE_SIZE = 100

    # Default diagnostic targets for the Overview full diagnostic action.
    DEFAULT_CONNECTIVITY_TARGET = "8.8.8.8"
    DEFAULT_DNS_DOMAIN = "example.com"
    DEFAULT_HTTP_URL = "https://example.com"


class TestConfig(Config):
    """Configuration overrides for automated offline tests."""

    TESTING = True
    DEBUG = False
