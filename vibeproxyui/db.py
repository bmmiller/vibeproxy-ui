"""SQLite storage for VibeProxyUI."""
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("VIBEPROXYUI_DB", os.path.join(os.path.dirname(__file__), "..", "data", "vibeproxyui.db"))

_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT 'local',          -- 'local' runs commands on this machine, otherwise SSH
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_user TEXT NOT NULL DEFAULT 'root',
    ssh_key_path TEXT NOT NULL DEFAULT '',
    ssh_password TEXT NOT NULL DEFAULT '',
    use_sudo INTEGER NOT NULL DEFAULT 0,
    stats_url TEXT NOT NULL DEFAULT '',          -- e.g. http://10.0.0.5:8404/stats
    stats_user TEXT NOT NULL DEFAULT '',
    stats_password TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT 'haproxy',
    docker_container TEXT NOT NULL DEFAULT '',   -- set = manage HAProxy as a Docker container
    config_path TEXT NOT NULL DEFAULT '/etc/haproxy/haproxy.cfg',
    status_cmd TEXT NOT NULL DEFAULT '',         -- blank = systemctl is-active <service>
    start_cmd TEXT NOT NULL DEFAULT '',          -- blank = systemctl start <service>
    stop_cmd TEXT NOT NULL DEFAULT '',
    restart_cmd TEXT NOT NULL DEFAULT '',
    reload_cmd TEXT NOT NULL DEFAULT '',
    validate_cmd TEXT NOT NULL DEFAULT '',       -- blank = haproxy -c -f {config}
    metrics_enabled INTEGER NOT NULL DEFAULT 1,
    checker_enabled INTEGER NOT NULL DEFAULT 1,
    autostart_enabled INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
    ts INTEGER NOT NULL,
    server_id INTEGER NOT NULL,
    proxy TEXT NOT NULL,
    svname TEXT NOT NULL,
    status TEXT,
    scur INTEGER, smax INTEGER, stot INTEGER,
    rate INTEGER, req_rate INTEGER,
    bin INTEGER, bout INTEGER,
    hrsp_2xx INTEGER, hrsp_4xx INTEGER, hrsp_5xx INTEGER,
    econ INTEGER, eresp INTEGER,
    rtime INTEGER, qcur INTEGER
);
CREATE INDEX IF NOT EXISTS idx_metrics_srv_ts ON metrics(server_id, ts);

CREATE TABLE IF NOT EXISTS backend_state (
    server_id INTEGER NOT NULL,
    proxy TEXT NOT NULL,
    svname TEXT NOT NULL,
    status TEXT NOT NULL,
    changed_at REAL NOT NULL,
    PRIMARY KEY (server_id, proxy, svname)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    server_id INTEGER,
    source TEXT NOT NULL,        -- checker | autostart | action | config | system
    level TEXT NOT NULL,         -- info | warning | critical
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,              -- certbot cert-name, also <name>.pem in the HAProxy cert dir
    domains TEXT NOT NULL,                  -- comma separated
    email TEXT NOT NULL DEFAULT '',
    server_id INTEGER NOT NULL,             -- HAProxy instance to deploy to
    cert_dir TEXT NOT NULL DEFAULT '',      -- blank = <config dir>/certs
    challenge TEXT NOT NULL DEFAULT 'http', -- http | dns-cloudflare
    dns_token TEXT NOT NULL DEFAULT '',
    acme_server TEXT NOT NULL DEFAULT 'letsencrypt',  -- key of certs.ACME_SERVERS or a directory URL
    eab_kid TEXT NOT NULL DEFAULT '',
    eab_hmac_key TEXT NOT NULL DEFAULT '',
    key_type TEXT NOT NULL DEFAULT 'ecdsa',
    auto_renew INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'new',     -- new | running | valid | error
    issuer TEXT NOT NULL DEFAULT '',
    expires_at REAL,
    last_attempt REAL,
    last_error TEXT NOT NULL DEFAULT '',
    deployed_fingerprint TEXT NOT NULL DEFAULT '',
    deployed_at REAL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pw_hash TEXT NOT NULL
);
"""

DEFAULT_SETTINGS = {
    "metrics_interval": "15",          # seconds between stats scrapes
    "metrics_retention_days": "7",
    "checker_interval": "10",
    "autostart_interval": "20",
    "autostart_max_attempts": "3",     # consecutive failed restarts before giving up
    "autostart_cooldown": "300",       # seconds to wait after giving up before trying again
    "alert_slack_webhook": "",
    "alert_telegram_token": "",
    "alert_telegram_chat_id": "",
    "alert_webhook_url": "",           # generic JSON POST
    "alert_smtp_host": "",
    "alert_smtp_port": "587",
    "alert_smtp_user": "",
    "alert_smtp_password": "",
    "alert_smtp_from": "",
    "alert_smtp_to": "",
    "prometheus_token": "",            # optional bearer token for /metrics
    "svc_metrics": "1",
    "svc_checker": "1",
    "svc_autostart": "1",
    "svc_acme": "1",
    "acme_interval": "3600",          # how often to look for certificates due for renewal
    "acme_renew_days": "30",
    "acme_default_email": "",
}


def _connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


_conn = None


def conn():
    global _conn
    if _conn is None:
        _conn = _connect()
    return _conn


@contextmanager
def tx():
    with _lock:
        c = conn()
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise


def init():
    with tx() as c:
        c.executescript(SCHEMA)
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))


def query(sql, args=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def one(sql, args=()):
    rows = query(sql, args)
    return rows[0] if rows else None


def execute(sql, args=()):
    with tx() as c:
        cur = c.execute(sql, args)
        return cur.lastrowid


def get_settings():
    return {r["key"]: r["value"] for r in query("SELECT key, value FROM settings")}


def setting(key, cast=str):
    row = one("SELECT value FROM settings WHERE key=?", (key,))
    val = row["value"] if row else DEFAULT_SETTINGS.get(key, "")
    try:
        return cast(val)
    except (TypeError, ValueError):
        return cast(DEFAULT_SETTINGS.get(key, "0"))


def log_event(server_id, source, level, message):
    execute(
        "INSERT INTO events(ts, server_id, source, level, message) VALUES (?, ?, ?, ?, ?)",
        (time.time(), server_id, source, level, message),
    )
