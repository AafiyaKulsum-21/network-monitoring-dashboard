-- NEXUS Network Monitoring and Diagnostic Dashboard
-- SQLite schema for storing diagnostic test results.

CREATE TABLE IF NOT EXISTS diagnostic_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    test_type TEXT NOT NULL CHECK (
        test_type IN ('connectivity', 'latency', 'packet_loss', 'dns', 'traceroute', 'http')
    ),
    destination TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('success', 'warning', 'error', 'unreachable')
    ),
    latency_ms REAL,
    packet_loss_pct REAL,
    duration_ms REAL,
    local_ip TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_diagnostic_history_timestamp
    ON diagnostic_history (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_diagnostic_history_type
    ON diagnostic_history (test_type);

CREATE INDEX IF NOT EXISTS idx_diagnostic_history_status
    ON diagnostic_history (status);

CREATE INDEX IF NOT EXISTS idx_diagnostic_history_destination
    ON diagnostic_history (destination);
