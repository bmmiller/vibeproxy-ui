"""Change log: what each change made from the UI did to haproxy.cfg and which Runtime API commands it sent."""
import difflib
import json
import time

from . import db

KEEP_PER_SERVER = 500


def diff(old, new, name="haproxy.cfg"):
    """Unified diff of two config texts ('' when they're the same)."""
    if old is None or new is None or old == new:
        return ""
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        f"{name} (before)", f"{name} (after)", n=3))


def record(server_id, user, source, summary, ok=True, old=None, new=None, commands=None, note=""):
    """Store one change and return it as the API shows it.

    commands: [{"kind": "runtime"|"shell", "cmd": str, "ok": bool, "out": str}] in the order they ran.
    """
    row = {"server_id": server_id, "ts": time.time(), "username": user or "", "source": source,
           "summary": summary, "ok": 1 if ok else 0, "diff": diff(old, new), "commands": json.dumps(commands or []),
           "note": note or ""}
    row["id"] = db.insert("config_changes", row)
    db.execute("DELETE FROM config_changes WHERE server_id=? AND id NOT IN "
               "(SELECT id FROM config_changes WHERE server_id=? ORDER BY id DESC LIMIT ?)",
               (server_id, server_id, KEEP_PER_SERVER))
    return _public(row)


def recent(server_id, limit=50):
    return [_public(r) for r in db.query(
        "SELECT * FROM config_changes WHERE server_id=? ORDER BY id DESC LIMIT ?", (server_id, limit))]


def _public(r):
    out = dict(r)
    out["ok"] = bool(out["ok"])
    out["commands"] = json.loads(out["commands"] or "[]")
    return out

