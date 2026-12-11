"""Changes applied live through the HAProxy Runtime API, mirrored into haproxy.cfg so they survive restarts.

- Server state (drain / maint / weight / address) is dumped to HAProxy's `server-state-file` after runtime
  changes and before every reload, restart or stop, so a reload no longer resets it.
- Certificates are swapped in memory with `set ssl cert` + `commit ssl cert` (no reload).
- Backend servers are added, edited and removed with `add server` / `set server` / `del server`, and the
  same change is written to haproxy.cfg (validated first).
"""
import ipaddress
import posixpath
import re
import shlex
import threading
import time
from contextlib import contextmanager

from . import haproxy, remote

NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
SECTION_RE = re.compile(r"^(global|defaults|frontend|backend|listen|resolvers|peers|userlist|mailers|program|"
                        r"http-errors|ring|cache|crt-store|traces|log-forward|acme|fcgi-app)\b")


class LiveError(Exception):
    pass


def has_runtime(server):
    return (server.get("stats_url") or "").startswith("socket:")


_track = threading.local()


@contextmanager
def tracking():
    """Collect every runtime command sent in this thread, for the change log. Payloads are never kept."""
    _track.cmds = []
    try:
        yield _track.cmds
    finally:
        _track.cmds = None


def note_cmd(command, ok, out):
    cmds = getattr(_track, "cmds", None)
    if cmds is None:
        return
    first, _, payload = command.partition("\n")
    cmds.append({"kind": "runtime", "cmd": first.strip() + (" <payload not shown>" if payload.strip() else ""),
                 "ok": ok, "out": "" if first.startswith("show ") else (out or "").strip()[:300],
                 "read_only": first.startswith("show ")})


def rt(server, command, expect=None):
    """Run a runtime command. Success = empty output, or output matching `expect` (regex)."""
    res = haproxy.runtime_cmd(server, command)
    out = (res.out or "").strip()
    if not res.ok:
        note_cmd(command, False, res.err)
        return False, res.err.strip() or f"exit {res.code}"
    ok = bool(re.search(expect, out, re.I)) if expect else out == ""
    note_cmd(command, ok, out)
    return ok, out


# ------------------------------------------------------------ server state ----

def state_file_path(server, cfg_text=None):
    """Where HAProxy loads server state from at startup (global `server-state-file`), or None."""
    if cfg_text is None:
        r = remote.read_file(server, server["config_path"])
        if not r.ok:
            return None
        cfg_text = r.out
    m = re.search(r"^\s*server-state-file\s+(\S+)", cfg_text, re.M)
    if not m:
        return None
    path = m.group(1)
    if not path.startswith("/"):
        base = re.search(r"^\s*server-state-base\s+(\S+)", cfg_text, re.M)
        path = posixpath.join(base.group(1) if base else posixpath.dirname(server["config_path"]), path)
    return path


def save_server_state(server, cfg_text=None):
    """Dump `show servers state` to the state file. Returns (ok, message)."""
    if not has_runtime(server):
        return False, "server state not saved: needs a socket: stats source (runtime API)"
    path = state_file_path(server, cfg_text)
    if not path:
        return False, ("server state not saved: add `server-state-file <path>` to global and "
                       "`load-server-state-from-file global` to defaults in haproxy.cfg")
    res = haproxy.runtime_cmd(server, "show servers state")
    out = res.out or ""
    note_cmd("show servers state", res.ok, "")
    if not res.ok or not out.lstrip().startswith("1"):
        return False, f"server state not saved: {(res.err or out).strip()[:200]}"
    tmp = path + ".tmp"
    w = remote.write_file(server, tmp, out if out.endswith("\n") else out + "\n")
    if not w.ok:
        return False, f"server state not saved: {w.err.strip()}"
    mv = remote.run(server, f"chmod 644 {shlex.quote(tmp)}; mv {shlex.quote(tmp)} {shlex.quote(path)}")
    if not mv.ok:
        return False, f"server state not saved: {mv.err.strip()}"
    return True, f"server state saved to {path}"


def service_with_state(server, action, timeout=60):
    """Reload / restart / stop HAProxy, saving server state first so drain/maint/weight survive."""
    state_ok, state_msg = (True, "")
    if action in ("reload", "restart", "stop") and has_runtime(server):
        state_ok, state_msg = save_server_state(server)
    res = remote.run(server, remote.service_cmd(server, action), timeout)
    return res, state_msg


# ----------------------------------------------------------- certificates ----

def update_cert_live(server, path, pem, cert_dir, crt_lists=()):
    """Hot-swap (or hot-add) a certificate. Returns (ok, message). The file on disk must already be written.
    crt_lists: [(generated crt-list, line)] a new certificate was added to on disk; it is added to them live too."""
    if not has_runtime(server):
        return False, "no runtime API (stats source is not socket:)"
    ok, out = rt(server, "show ssl cert", expect=r"filename")
    if not ok:
        return False, f"show ssl cert failed: {out[:200]}"
    loaded = path in [l.strip().lstrip("*").strip() for l in out.splitlines()]
    crt_list = None
    if not loaded:
        ok, lists = rt(server, "show ssl crt-list", expect=r".")
        candidates = [l.strip() for l in lists.splitlines() if l.strip() and not l.startswith("#")]
        crt_list = next((c for c in candidates if c.rstrip("/") == cert_dir.rstrip("/")), None)
        crt_lists = [(f, line) for f, line in crt_lists if f in candidates]
        if not crt_list and not crt_lists:
            return False, f"{cert_dir} is not a crt-list or certificate directory used by a bind"
        ok, out = rt(server, f"new ssl cert {path}", expect=r"New empty certificate store")
        if not ok:
            return False, f"new ssl cert: {out[:200]}"
    ok, out = rt(server, f"set ssl cert {path} <<\n{pem.strip()}\n", expect=r"Transaction (created|updated)")
    if not ok:
        rt(server, f"abort ssl cert {path}", expect=r".")
        return False, f"set ssl cert: {out[:200]}"
    ok, out = rt(server, f"commit ssl cert {path}", expect=r"Success")
    if not ok:
        rt(server, f"abort ssl cert {path}", expect=r".")
        return False, f"commit ssl cert: {out[:200]}"
    if crt_list or crt_lists:
        if crt_list:
            ok, out = rt(server, f"add ssl crt-list {crt_list} {path}", expect=r"Success")
            if not ok:
                return False, f"add ssl crt-list: {out[:200]}"
        for f, line in crt_lists:
            ok, out = rt(server, f"add ssl crt-list {f} <<\n{line}\n", expect=r"Success")
            if not ok:
                return False, f"add ssl crt-list {f}: {out[:200]}"
        where = ", ".join(([crt_list] if crt_list else []) + [f for f, _ in crt_lists])
        return True, f"added live to {where} via runtime API (no reload)"
    return True, "updated live via runtime API (no reload)"


# ------------------------------------------------------- config editing ----

def _sections(lines):
    """[(kind, name, start, end)] where lines[start] is the header and end is exclusive."""
    heads = []
    for i, line in enumerate(lines):
        if line[:1] not in (" ", "\t", "#", "") and SECTION_RE.match(line):
            parts = line.split()
            heads.append((parts[0], parts[1] if len(parts) > 1 else "", i))
    out = []
    for n, (kind, name, start) in enumerate(heads):
        end = heads[n + 1][2] if n + 1 < len(heads) else len(lines)
        out.append((kind, name, start, end))
    return out


def _find_backend(lines, backend):
    for kind, name, start, end in _sections(lines):
        if kind in ("backend", "listen") and name == backend:
            return start, end
    raise LiveError(f"backend '{backend}' not found in haproxy.cfg")


def _server_lines(lines, start, end):
    return [i for i in range(start + 1, end) if lines[i].split()[:1] == ["server"]]


def _find_server(lines, start, end, name):
    for i in _server_lines(lines, start, end):
        if len(lines[i].split()) > 1 and lines[i].split()[1] == name:
            return i
    return None


def _split_comment(line):
    code, hash_, comment = line.partition("#")
    return code.rstrip(), (hash_ + comment) if hash_ else ""


def edit_config(cfg, op, backend, name, address=None, weight=None, check=False):
    """Return the new config text for op = add | update | delete."""
    lines = cfg.split("\n")
    start, end = _find_backend(lines, backend)
    idx = _find_server(lines, start, end, name)
    if op == "add":
        if idx is not None:
            raise LiveError(f"server '{name}' already exists in {backend}")
        existing = _server_lines(lines, start, end)
        ref = lines[existing[-1]] if existing else (lines[start + 1] if start + 1 < end else "    x")
        indent = ref[:len(ref) - len(ref.lstrip())] or "    "
        new = f"{indent}server {name} {address}" + (" check" if check else "") + (f" weight {weight}" if weight is not None else "")
        at = existing[-1] + 1 if existing else end
        if not existing:
            while at - 1 > start and not lines[at - 1].strip():
                at -= 1
        lines.insert(at, new)
    elif op == "update":
        if idx is None:
            raise LiveError(f"server '{name}' is not in haproxy.cfg (servers added at runtime elsewhere can't be edited)")
        code, comment = _split_comment(lines[idx])
        indent = code[:len(code) - len(code.lstrip())]
        tokens = code.split()
        if address:
            tokens[2] = address
        if weight is not None:
            if "weight" in tokens[3:]:
                tokens[tokens.index("weight", 3) + 1] = str(weight)
            else:
                tokens += ["weight", str(weight)]
        lines[idx] = indent + " ".join(tokens) + (f" {comment}" if comment else "")
    elif op == "delete":
        if idx is None:
            raise LiveError(f"server '{name}' not found in {backend}")
        del lines[idx]
    else:
        raise LiveError("op must be add, update or delete")
    return "\n".join(lines)


# ---------------------------------------------------- backend servers ----

def _resolve(server, host):
    """IP for a hostname, resolved where HAProxy runs (same DNS view)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    r = remote.run(server, f"getent ahostsv4 {shlex.quote(host)} || getent hosts {shlex.quote(host)}", timeout=10)
    ip = (r.out.split() or [""])[0]
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise LiveError(f"could not resolve {host} on {server['name']}")


def _validate_and_stage(server, new_cfg):
    """Upload new config to a temp file and validate it. Returns tmp path or raises."""
    tmp = f"{server['config_path']}.vibeproxyui.tmp"
    w = remote.write_file(server, tmp, new_cfg if new_cfg.endswith("\n") else new_cfg + "\n")
    if not w.ok:
        raise LiveError(f"upload failed: {w.err.strip()}")
    v = remote.run(server, remote.service_cmd(dict(server, config_path=tmp), "validate"), 30)
    if not v.ok:
        remote.run(server, f"rm -f {shlex.quote(tmp)}")
        raise LiveError("HAProxy rejected the updated config: " + (v.err or v.out).strip()[-600:])
    return tmp


def _install(server, tmp):
    path = server["config_path"]
    backup = f"{path}.{time.strftime('%Y%m%d-%H%M%S')}.bak"
    r = remote.run(server, f"cp -p {shlex.quote(path)} {shlex.quote(backup)} 2>/dev/null; mv {shlex.quote(tmp)} {shlex.quote(path)}")
    if not r.ok:
        raise LiveError(f"applied live, but installing haproxy.cfg failed: {r.err.strip()}")
    return backup


def change_backend_server(server, op, backend, name, host=None, port=None, weight=None, check=False):
    """Apply an add / update / delete live and persist it to haproxy.cfg.

    Returns (steps, old_cfg, new_cfg). Raises LiveError (with .steps) if nothing was changed."""
    if not has_runtime(server):
        raise LiveError("Live edits need a socket: stats source (runtime API with level admin)")
    if not NAME_RE.match(backend or "") or not NAME_RE.match(name or ""):
        raise LiveError("invalid backend or server name")
    if host is not None and host != "" and not HOST_RE.match(host):
        raise LiveError("invalid address")
    if port is not None and not (1 <= int(port) <= 65535):
        raise LiveError("invalid port")
    if weight is not None and not (0 <= int(weight) <= 256):
        raise LiveError("weight must be 0-256")
    if op == "add" and not (host and port):
        raise LiveError("address and port are required")

    cfg = remote.read_file(server, server["config_path"])
    if not cfg.ok:
        raise LiveError(f"could not read haproxy.cfg: {cfg.err.strip()}")
    address = f"{host}:{int(port)}" if host and port else None
    new_cfg = edit_config(cfg.out, op, backend, name, address=address,
                          weight=int(weight) if weight is not None else None, check=check)
    steps = []
    tmp = _validate_and_stage(server, new_cfg)
    steps.append({"step": "validate", "ok": True, "detail": "updated haproxy.cfg passes haproxy -c"})
    target = f"{backend}/{name}"

    def run(cmd, expect=None):
        ok, out = rt(server, cmd, expect)
        steps.append({"step": "runtime", "ok": ok, "detail": f"{cmd}" + (f" → {out}" if out else "")})
        if not ok:
            remote.run(server, f"rm -f {shlex.quote(tmp)}")
            raise LiveError(f"`{cmd}` failed: {out or 'error'}  (haproxy.cfg left unchanged)", )
        return out

    try:
        if op == "add":
            ip = _resolve(server, host)
            extra = (f" weight {int(weight)}" if weight is not None else "") + (" check" if check else "")
            run(f"add server {target} {ip}:{int(port)}{extra}", expect=r"New server registered")
            if check:
                run(f"enable health {target}")
            run(f"enable server {target}")
        elif op == "update":
            if weight is not None:
                run(f"set server {target} weight {int(weight)}")
            if address:
                ip = _resolve(server, host)
                run(f"set server {target} addr {ip} port {int(port)}", expect=r"changed|no need to change")
        elif op == "delete":
            run(f"set server {target} state maint")
            run(f"shutdown sessions server {target}")
            run(f"del server {target}", expect=r"Server deleted")
    except LiveError as e:
        e.steps = steps
        raise

    backup = _install(server, tmp)
    steps.append({"step": "persist", "ok": True, "detail": f"haproxy.cfg updated (backup {backup})"})
    ok, msg = save_server_state(server, new_cfg)
    steps.append({"step": "state", "ok": ok, "detail": msg})
    return steps, cfg.out, new_cfg
