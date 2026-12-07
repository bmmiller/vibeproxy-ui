"""Background services: metrics collector, backend checker, auto start watchdog."""
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import alerts, certs, db, haproxy, remote

log = logging.getLogger("vibeproxyui.services")

# Latest stats snapshot per server id: {"ts":..., "rows":[...], "error": str|None}
LATEST = {}
LATEST_LOCK = threading.Lock()

# Service health, shown in the UI.
STATE = {
    name: {"enabled": True, "last_run": None, "last_duration": None, "last_error": None, "runs": 0}
    for name in ("metrics", "checker", "autostart", "acme")
}

_stop = threading.Event()
_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="pd-worker")


def servers_with(flag):
    return db.query(f"SELECT * FROM servers WHERE {flag}=1")


def _store_latest(server_id, rows=None, error=None):
    with LATEST_LOCK:
        LATEST[server_id] = {"ts": time.time(), "rows": rows or [], "error": error}


def fetch(server):
    try:
        rows = haproxy.fetch_stats(server)
        _store_latest(server["id"], rows=rows)
        return rows, None
    except haproxy.StatsError as e:
        _store_latest(server["id"], error=str(e))
        return None, str(e)


# ---------------------------------------------------------------- metrics ----

_last_prune = 0.0


def metrics_tick():
    global _last_prune
    ts = int(time.time())

    def one(server):
        rows, err = fetch(server)
        if rows is None:
            return
        with db.tx() as c:
            c.executemany(
                "INSERT INTO metrics(ts, server_id, proxy, svname, status, scur, smax, stot, rate, req_rate,"
                " bin, bout, hrsp_2xx, hrsp_4xx, hrsp_5xx, econ, eresp, rtime, qcur)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(ts, server["id"], r["proxy"], r["svname"], r["status"], r["scur"], r["smax"], r["stot"],
                  r["rate"], r["req_rate"], r["bin"], r["bout"], r["hrsp_2xx"], r["hrsp_4xx"],
                  r["hrsp_5xx"], r["econ"], r["eresp"], r["rtime"], r["qcur"]) for r in rows],
            )

    list(_pool.map(one, servers_with("metrics_enabled")))

    if time.time() - _last_prune > 3600:
        days = db.setting("metrics_retention_days", float)
        db.execute("DELETE FROM metrics WHERE ts < ?", (int(time.time() - days * 86400),))
        db.execute("DELETE FROM events WHERE ts < ?", (time.time() - max(days, 30) * 86400,))
        _last_prune = time.time()


# ---------------------------------------------------------------- checker ----

def normalize_status(status):
    s = (status or "").upper().strip()
    if not s:
        return "UNKNOWN"
    if "MAINT" in s:
        return "MAINT"
    word = s.split()[0]
    # "UP 1/3" = up but failing checks, "DOWN 1/2" = down but recovering: keep the main state
    if word in ("UP", "DOWN", "DRAIN", "NOLB", "OPEN", "FULL", "STOP"):
        return word
    if s == "NO CHECK":
        return "NOCHECK"
    return word


def checker_tick():
    def one(server):
        rows, err = fetch(server)
        key_unreach = ("__stats__", "__reachable__")
        prev = db.one("SELECT status FROM backend_state WHERE server_id=? AND proxy=? AND svname=?",
                      (server["id"], *key_unreach))
        now_state = "DOWN" if rows is None else "UP"
        if prev is None or prev["status"] != now_state:
            db.execute("INSERT OR REPLACE INTO backend_state VALUES (?,?,?,?,?)",
                       (server["id"], *key_unreach, now_state, time.time()))
            if prev is not None:
                if now_state == "DOWN":
                    msg = f"{server['name']}: stats source unreachable ({err})"
                    db.log_event(server["id"], "checker", "critical", msg)
                    alerts.send("critical", "HAProxy stats unreachable", msg, server["name"])
                else:
                    msg = f"{server['name']}: stats source reachable again"
                    db.log_event(server["id"], "checker", "info", msg)
                    alerts.send("recovered", "HAProxy stats recovered", msg, server["name"])
        if rows is None:
            return

        known = {(r["proxy"], r["svname"]): r for r in db.query(
            "SELECT proxy, svname, status, changed_at FROM backend_state WHERE server_id=?", (server["id"],))}
        for r in rows:
            if r["svname"] == "FRONTEND":
                continue
            st = normalize_status(r["status"])
            key = (r["proxy"], r["svname"])
            old = known.get(key)
            if old and old["status"] == st:
                continue
            db.execute("INSERT OR REPLACE INTO backend_state VALUES (?,?,?,?,?)",
                       (server["id"], r["proxy"], r["svname"], st, time.time()))
            if old is None:
                continue  # first time we see it: remember, don't alert
            what = "Backend" if r["svname"] == "BACKEND" else "Server"
            name = r["proxy"] if r["svname"] == "BACKEND" else f"{r['proxy']}/{r['svname']}"
            msg = f"{server['name']}: {what} {name} changed {old['status']} → {st}"
            if r.get("check_status"):
                msg += f" (check: {r['check_status']})"
            if st == "DOWN":
                level = "critical"
            elif st in ("UP", "OPEN") and old["status"] == "DOWN":
                level = "recovered"
            elif st in ("MAINT", "DRAIN", "NOLB"):
                level = "warning"
            else:
                level = "info"
            db.log_event(server["id"], "checker", "critical" if level == "critical" else
                         ("warning" if level == "warning" else "info"), msg)
            alerts.send(level, f"{what} {st}", msg, server["name"])

    list(_pool.map(one, servers_with("checker_enabled")))


# -------------------------------------------------------------- autostart ----

STARTED_AT = time.time()
AUTOSTART_GRACE = float(__import__("os").environ.get("VIBEPROXYUI_AUTOSTART_GRACE", "60"))
_autostart = {}  # server_id -> {"attempts": int, "gave_up_at": float|None, "down_since": float|None}


def service_is_running(server):
    res = remote.run(server, remote.service_cmd(server, "status"), timeout=20)
    out = (res.out or "").strip().lower()
    running = res.ok and out not in ("inactive", "failed", "unknown", "dead", "exited", "created",
                                      "paused", "restarting", "removing", "false")
    return running, res


def autostart_tick():
    if time.time() - STARTED_AT < AUTOSTART_GRACE:
        return  # let docker compose / systemd finish starting HAProxy first
    max_attempts = db.setting("autostart_max_attempts", int)
    cooldown = db.setting("autostart_cooldown", float)

    def one(server):
        st = _autostart.setdefault(server["id"], {"attempts": 0, "gave_up_at": None, "down_since": None})
        running, res = service_is_running(server)
        if running:
            if st["down_since"] is not None:
                msg = f"{server['name']}: {server['service_name']} is running again"
                db.log_event(server["id"], "autostart", "info", msg)
                alerts.send("recovered", "Service recovered", msg, server["name"])
            st.update(attempts=0, gave_up_at=None, down_since=None)
            return

        if st["down_since"] is None:
            st["down_since"] = time.time()
            detail = (res.out or res.err or "").strip()[:200]
            msg = f"{server['name']}: {server['service_name']} is not running ({detail or 'exit ' + str(res.code)})"
            db.log_event(server["id"], "autostart", "critical", msg)
            alerts.send("critical", "Service down", msg, server["name"])

        if st["gave_up_at"] is not None:
            if time.time() - st["gave_up_at"] < cooldown:
                return
            st.update(attempts=0, gave_up_at=None)

        st["attempts"] += 1
        start = remote.run(server, remote.service_cmd(server, "start"), timeout=60)
        time.sleep(3)
        ok, _ = service_is_running(server)
        if ok:
            msg = f"{server['name']}: auto start brought {server['service_name']} back (attempt {st['attempts']})"
            db.log_event(server["id"], "autostart", "info", msg)
            alerts.send("recovered", "Service auto-started", msg, server["name"])
            st.update(attempts=0, gave_up_at=None, down_since=None)
            return
        err = (start.err or start.out or "").strip()[:300]
        msg = f"{server['name']}: auto start attempt {st['attempts']}/{max_attempts} failed: {err or 'exit ' + str(start.code)}"
        db.log_event(server["id"], "autostart", "warning", msg)
        if st["attempts"] >= max_attempts:
            st["gave_up_at"] = time.time()
            msg = (f"{server['name']}: giving up after {max_attempts} failed starts; "
                   f"will retry in {int(cooldown)}s. Manual action needed.")
            db.log_event(server["id"], "autostart", "critical", msg)
            alerts.send("critical", "Auto start gave up", msg, server["name"])

    list(_pool.map(one, servers_with("autostart_enabled")))


def autostart_status(server_id):
    return _autostart.get(server_id)


# --------------------------------------------------------------- runner ----

LOOPS = {
    "metrics": (metrics_tick, "metrics_interval"),
    "checker": (checker_tick, "checker_interval"),
    "autostart": (autostart_tick, "autostart_interval"),
    "acme": (certs.renew_tick, "acme_interval"),
}


def _loop(name):
    tick, interval_key = LOOPS[name]
    while not _stop.is_set():
        started = time.time()
        if db.setting(f"svc_{name}", str) != "0":
            STATE[name]["enabled"] = True
            try:
                tick()
                STATE[name]["last_error"] = None
            except Exception as e:  # keep the loop alive no matter what
                log.exception("%s tick failed", name)
                STATE[name]["last_error"] = f"{type(e).__name__}: {e}"
            STATE[name]["last_run"] = time.time()
            STATE[name]["last_duration"] = round(time.time() - started, 3)
            STATE[name]["runs"] += 1
        else:
            STATE[name]["enabled"] = False
        interval = max(2.0, db.setting(interval_key, float))
        _stop.wait(max(0.5, interval - (time.time() - started)))


def start_all():
    _stop.clear()
    for name in LOOPS:
        threading.Thread(target=_loop, args=(name,), name=f"pd-{name}", daemon=True).start()
    log.info("background services started")


def stop_all():
    _stop.set()
