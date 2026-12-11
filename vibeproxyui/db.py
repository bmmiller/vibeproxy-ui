"""PostgreSQL storage for VibeProxyUI.

Configure with DATABASE_URL (postgresql://user:pass@host:5432/db) or the libpq PG* environment variables.
SQL in the app uses `?` placeholders; they are translated to psycopg's `%s` here.
"""
import logging
import os
import time
from contextlib import contextmanager

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

log = logging.getLogger("vibeproxyui.db")

# Either a URL, or (when empty) the standard libpq variables PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE.
DATABASE_URL = os.environ.get("DATABASE_URL", "")
# Files that aren't database rows (certbot account + certificates, ACME challenge files).
DATA_DIR = os.environ.get("VIBEPROXYUI_DATA_DIR", os.path.join(os.path.dirname(__file__), "..", "data"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT 'local',          -- 'local' runs commands on this machine, otherwise SSH
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_user TEXT NOT NULL DEFAULT 'root',
    ssh_key_path TEXT NOT NULL DEFAULT '',
    ssh_password TEXT NOT NULL DEFAULT '',
    use_sudo INTEGER NOT NULL DEFAULT 0,
    stats_url TEXT NOT NULL DEFAULT '',          -- e.g. http://10.0.0.5:8404/stats or socket:host:9999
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
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics (
    ts BIGINT NOT NULL,
    server_id BIGINT NOT NULL,
    proxy TEXT NOT NULL,
    svname TEXT NOT NULL,
    status TEXT,
    scur BIGINT, smax BIGINT, stot BIGINT,
    rate BIGINT, req_rate BIGINT,
    bin BIGINT, bout BIGINT,
    hrsp_2xx BIGINT, hrsp_4xx BIGINT, hrsp_5xx BIGINT,
    econ BIGINT, eresp BIGINT,
    rtime BIGINT, qcur BIGINT
);
CREATE INDEX IF NOT EXISTS idx_metrics_srv_ts ON metrics(server_id, ts);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics(ts);

CREATE TABLE IF NOT EXISTS backend_state (
    server_id BIGINT NOT NULL,
    proxy TEXT NOT NULL,
    svname TEXT NOT NULL,
    status TEXT NOT NULL,
    changed_at DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (server_id, proxy, svname)
);

CREATE TABLE IF NOT EXISTS events (
    id BIGSERIAL PRIMARY KEY,
    ts DOUBLE PRECISION NOT NULL,
    server_id BIGINT,
    source TEXT NOT NULL,        -- checker | autostart | action | config | acme | system
    level TEXT NOT NULL,         -- info | warning | critical
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

CREATE TABLE IF NOT EXISTS certificates (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,              -- certbot cert-name, also <name>.pem in the HAProxy cert dir
    domains TEXT NOT NULL,                  -- comma separated
    email TEXT NOT NULL DEFAULT '',
    server_id BIGINT NOT NULL,              -- HAProxy instance to deploy to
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
    expires_at DOUBLE PRECISION,
    last_attempt DOUBLE PRECISION,
    last_error TEXT NOT NULL DEFAULT '',
    deployed_fingerprint TEXT NOT NULL DEFAULT '',
    deployed_at DOUBLE PRECISION,
    last_log TEXT NOT NULL DEFAULT '',      -- full output of the last issue / renew run
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_changes (
    id BIGSERIAL PRIMARY KEY,
    server_id BIGINT NOT NULL,
    ts DOUBLE PRECISION NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,                   -- editor | backend server | server state | certificate
    summary TEXT NOT NULL,
    ok INTEGER NOT NULL DEFAULT 1,
    diff TEXT NOT NULL DEFAULT '',          -- unified diff of haproxy.cfg; '' = file not changed
    commands TEXT NOT NULL DEFAULT '[]',    -- JSON list of runtime / shell commands, in order
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_config_changes_srv ON config_changes(server_id, id);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pw_hash TEXT NOT NULL
);
"""

# Columns added after a table first shipped (CREATE TABLE IF NOT EXISTS won't add them to an existing table).
MIGRATIONS = [
    "ALTER TABLE certificates ADD COLUMN IF NOT EXISTS last_log TEXT NOT NULL DEFAULT ''",
]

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


def _sql(sql):
    return sql.replace("?", "%s")


_pool = None


def pool():
    global _pool
    if _pool is None:
        _pool = ConnectionPool(DATABASE_URL, min_size=1, max_size=int(os.environ.get("VIBEPROXYUI_DB_POOL", "10")),
                               kwargs={"row_factory": dict_row}, open=True, timeout=30)
    return _pool


class _Tx:
    """Connection wrapper used inside `with tx() as c:` that accepts `?` placeholders."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, args=()):
        return self.conn.execute(_sql(sql), args)

    def executemany(self, sql, rows):
        with self.conn.cursor() as cur:
            cur.executemany(_sql(sql), rows)


@contextmanager
def tx():
    """One transaction: commits on success, rolls back on error."""
    with pool().connection() as conn:
        with conn.transaction():
            yield _Tx(conn)


def wait_until_ready(timeout=90):
    """Postgres may still be starting when the app starts."""
    deadline = time.time() + timeout
    while True:
        try:
            with pool().connection(timeout=5) as conn:
                conn.execute("SELECT 1")
            return
        except Exception as e:
            if time.time() > deadline:
                raise
            log.info("waiting for database: %s", e)
            time.sleep(2)


def init():
    wait_until_ready()
    with tx() as c:
        c.execute("SELECT pg_advisory_xact_lock(724001)")  # only one instance migrates at a time
        c.conn.execute(SCHEMA)
        for stmt in MIGRATIONS:
            c.conn.execute(stmt)
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING", (k, v))


def query(sql, args=()):
    with pool().connection() as conn:
        return [dict(r) for r in conn.execute(_sql(sql), args).fetchall()]


def one(sql, args=()):
    rows = query(sql, args)
    return rows[0] if rows else None


def execute(sql, args=()):
    with tx() as c:
        c.execute(sql, args)


def insert(table, data):
    """INSERT a dict into table and return the new id."""
    cols = ", ".join(data)
    marks = ", ".join("?" * len(data))
    with tx() as c:
        return c.execute(f"INSERT INTO {table}({cols}) VALUES ({marks}) RETURNING id", tuple(data.values())).fetchone()["id"]


def upsert_setting(c, key, value):
    c.execute("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
              (key, str(value)))


def upsert_backend_state(server_id, proxy, svname, status, changed_at):
    execute("INSERT INTO backend_state(server_id, proxy, svname, status, changed_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (server_id, proxy, svname) DO UPDATE SET status = EXCLUDED.status, changed_at = EXCLUDED.changed_at",
            (server_id, proxy, svname, status, changed_at))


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
    execute("INSERT INTO events(ts, server_id, source, level, message) VALUES (?, ?, ?, ?, ?)",
            (time.time(), server_id, source, level, message))
