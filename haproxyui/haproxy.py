"""Read HAProxy statistics (HTTP stats page or runtime API socket)."""
import csv
import io
import re
import shlex
import socket

import httpx

from . import remote

INT_FIELDS = ["scur", "smax", "stot", "rate", "req_rate", "bin", "bout",
              "hrsp_2xx", "hrsp_4xx", "hrsp_5xx", "econ", "eresp", "rtime", "qcur",
              "chkfail", "downtime", "weight", "act", "bck", "lastchg", "slim"]


class StatsError(Exception):
    pass


def _is_socket(server):
    return (server.get("stats_url") or "").startswith("socket:")


def _socket_path(server):
    return server["stats_url"][len("socket:"):].strip()


def runtime_cmd(server, command):
    """Send a command to the HAProxy runtime API socket (socket: stats URLs only).
    The command may carry a multi-line payload (`cmd <<\n...`); it is ended with a blank line."""
    if not _is_socket(server):
        raise StatsError("Runtime commands need a 'socket:/path/to/admin.sock' stats source")
    path = _socket_path(server)
    if remote._is_local(server):
        return _direct(path, command)
    target = path if path.startswith("/") else "TCP:" + path
    return remote.run(server, f"socat stdio {shlex.quote(target)}", timeout=15, stdin_data=command + "\n")


def _direct(path, command, timeout=10):
    """Runtime API over a unix socket path or host:port, from this machine."""
    try:
        if path.startswith("/"):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            addr = path
        else:
            host, _, port = path.rpartition(":")
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            addr = (host or "127.0.0.1", int(port))
        s.settimeout(timeout)
        with s:
            s.connect(addr)
            s.sendall(command.encode() + b"\n")
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
        return remote.CommandResult(0, b"".join(chunks).decode(errors="replace"), "")
    except Exception as e:
        return remote.CommandResult(255, "", f"{type(e).__name__}: {e}")


def parse_csv(text):
    text = text.lstrip()
    if text.startswith("# "):
        text = text[2:]
    rows = []
    for r in csv.DictReader(io.StringIO(text)):
        if not r.get("pxname"):
            continue
        row = {"proxy": r.get("pxname"), "svname": r.get("svname"), "status": (r.get("status") or "").strip(),
               "check_status": r.get("check_status") or "", "type": r.get("type") or "",
               "addr": r.get("addr") or ""}
        for f in INT_FIELDS:
            v = r.get(f)
            try:
                row[f] = int(v) if v not in (None, "") else None
            except ValueError:
                row[f] = None
        rows.append(row)
    return rows


def fetch_stats(server, timeout=8.0):
    """Return a list of dicts, one per frontend/backend/server row."""
    url = (server.get("stats_url") or "").strip()
    if not url:
        raise StatsError("No stats source configured")
    if _is_socket(server):
        res = runtime_cmd(server, "show stat")
        if not res.ok:
            raise StatsError(res.err.strip() or f"socat exited {res.code}")
        return parse_csv(res.out)
    if not url.rstrip("/").endswith(";csv"):
        url = url.rstrip("/") + ";csv"
    auth = None
    if server.get("stats_user"):
        auth = (server["stats_user"], server.get("stats_password") or "")
    try:
        r = httpx.get(url, auth=auth, timeout=timeout, verify=False)
    except httpx.HTTPError as e:
        raise StatsError(f"{type(e).__name__}: {e}") from e
    if r.status_code != 200:
        raise StatsError(f"HTTP {r.status_code} from stats page")
    return parse_csv(r.text)


def summarize(rows):
    """Small roll-up used by the dashboard cards."""
    servers = [r for r in rows if r["svname"] not in ("FRONTEND", "BACKEND")]
    up = sum(1 for r in servers if r["status"].startswith("UP") or r["status"] == "OPEN" or r["status"] == "no check")
    down = sum(1 for r in servers if r["status"].startswith("DOWN"))
    maint = sum(1 for r in servers if "MAINT" in r["status"] or r["status"] == "DRAIN")
    fronts = [r for r in rows if r["svname"] == "FRONTEND"]
    return {
        "frontends": len(fronts),
        "backends": sum(1 for r in rows if r["svname"] == "BACKEND"),
        "servers_total": len(servers),
        "servers_up": up,
        "servers_down": down,
        "servers_maint": maint,
        "sessions": sum(r["scur"] or 0 for r in fronts),
        "req_rate": sum(r["req_rate"] or 0 for r in fronts),
    }


SESS_RE = re.compile(r"^(0x[0-9a-f]+):\s+(.*)$")


def parse_sessions(text, limit=2000):
    """Client connections from `show sess`: [{id, src, fe, be, srv, age}], at most `limit`."""
    out = []
    for line in text.splitlines():
        m = SESS_RE.match(line.strip())
        if not m:
            continue
        kv = dict(w.split("=", 1) for w in m.group(2).split() if "=" in w and not w.startswith(("rq[", "rp[")))
        if not kv.get("src") or kv.get("src") == "unix":
            continue
        out.append({"id": m.group(1), "src": kv.get("src", ""), "fe": kv.get("fe", ""), "be": kv.get("be", ""),
                    "srv": kv.get("srv", ""), "age": kv.get("age", "")})
        if len(out) >= limit:
            break
    return out


def fetch_sessions(server):
    """Client connections through the runtime API, or [] when there's no runtime socket."""
    if not _is_socket(server):
        return []
    res = runtime_cmd(server, "show sess")
    return parse_sessions(res.out) if res.ok else []
