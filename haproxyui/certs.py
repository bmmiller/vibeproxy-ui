"""Let's Encrypt / ACME certificates via certbot, deployed as HAProxy PEM bundles.

HTTP-01: HAProxy forwards /.well-known/acme-challenge/ to HAProxyUI, which serves the
         files certbot writes into ACME_WEBROOT.
DNS-01:  Cloudflare API token (needed for wildcard certificates).
"""
import datetime
import hashlib
import logging
import os
import posixpath
import re
import shlex
import subprocess
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import alerts, changes, db, live, remote

log = logging.getLogger("haproxyui.certs")

DATA_DIR = os.path.abspath(db.DATA_DIR)
LE_DIR = os.environ.get("HAPROXYUI_LE_DIR", os.path.join(DATA_DIR, "letsencrypt"))
ACME_WEBROOT = os.environ.get("HAPROXYUI_ACME_WEBROOT", os.path.join(DATA_DIR, "acme-webroot"))
CERTBOT = os.environ.get("HAPROXYUI_CERTBOT", "certbot")

ACME_SERVERS = {
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "zerossl": "https://acme.zerossl.com/v2/DV90",
    "buypass": "https://api.buypass.com/acme/directory",
    "google": "https://dv.acme-v02.api.pki.goog/directory",
}

DOMAIN_RE = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$|^[a-z0-9.-]+$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")

_locks = {}


def _lock(cert_id):
    return _locks.setdefault(cert_id, threading.Lock())


def is_running(cert_id):
    return _lock(cert_id).locked()


# ---- live log of the current / last issue run, per certificate (read by the Certificates page) ----

_logs = {}
_logs_lock = threading.Lock()
LOG_MAX_LINES = 5000


def _log_start(cert_id, user):
    with _logs_lock:
        prev = _logs.get(cert_id, {})
        _logs[cert_id] = {"run": prev.get("run", 0) + 1, "lines": [], "running": True, "ok": None,
                          "user": user, "started": time.time(), "ended": None}


def _log(cert_id, text):
    with _logs_lock:
        entry = _logs.get(cert_id)
        if entry is None:
            return
        for line in str(text).rstrip("\n").split("\n"):
            entry["lines"].append(line)
        if len(entry["lines"]) > LOG_MAX_LINES:
            del entry["lines"][:len(entry["lines"]) - LOG_MAX_LINES]


def _log_end(cert_id, ok):
    with _logs_lock:
        entry = _logs.get(cert_id)
        if entry is None:
            return ""
        entry.update(running=False, ok=ok, ended=time.time())
        text = "\n".join(entry["lines"])
    db.execute("UPDATE certificates SET last_log=? WHERE id=?", (text[-200000:], cert_id))
    return text


def live_log(cert_id, since=0):
    """Lines of the current run from `since` on. After a restart, the stored log of the last run."""
    with _logs_lock:
        entry = _logs.get(cert_id)
        if entry is not None:
            lines = entry["lines"]
            since = since if 0 <= since <= len(lines) else 0
            return {k: v for k, v in entry.items() if k != "lines"} | {"lines": lines[since:], "next": len(lines),
                                                                         "stored": False}
    row = db.one("SELECT last_log, last_attempt, status FROM certificates WHERE id=?", (cert_id,))
    lines = (row["last_log"].split("\n") if row and row["last_log"] else [])
    return {"run": 0, "running": False, "ok": None if not row else row["status"] == "valid", "user": "",
            "started": row["last_attempt"] if row else None, "ended": None,
            "lines": lines[since:] if 0 <= since <= len(lines) else lines, "next": len(lines), "stored": True}


def _run_certbot(cert_id, cmd, timeout=600):
    """Run certbot, streaming its output into the live log. Returns (ok, output)."""
    # unbuffered: lines reach the log as certbot prints them; no Python deprecation noise from its libraries
    env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONWARNINGS="ignore")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1, env=env)
    except FileNotFoundError:
        msg = f"'{CERTBOT}' not found. Run HAProxyUI from the Docker image or `pip install certbot`."
        _log(cert_id, msg)
        return False, msg
    timed_out = threading.Event()

    def kill():
        timed_out.set()
        p.kill()

    timer = threading.Timer(timeout, kill)
    timer.start()
    out = []
    try:
        for line in p.stdout:
            out.append(line)
            _log(cert_id, line)
        p.wait()
    finally:
        timer.cancel()
    if timed_out.is_set():
        msg = f"certbot timed out after {timeout // 60} minutes"
        _log(cert_id, msg)
        return False, "".join(out) + "\n" + msg
    return p.returncode == 0, "".join(out).strip()


def default_cert_dir(server):
    return posixpath.join(posixpath.dirname(server.get("config_path") or "/usr/local/etc/haproxy/haproxy.cfg"), "certs")


def validate_domains(domains):
    out = []
    for d in domains:
        d = d.strip().lower()
        if not d:
            continue
        if not DOMAIN_RE.match(d) or ".." in d:
            raise ValueError(f"Invalid domain: {d}")
        out.append(d)
    if not out:
        raise ValueError("At least one domain is required")
    return out


# ------------------------------------------------------------- certbot ----

def _certbot_cmd(cert, force=False):
    domains = [d for d in cert["domains"].split(",") if d]
    server_url = ACME_SERVERS.get(cert["acme_server"], cert["acme_server"])
    cmd = [CERTBOT, "certonly", "--non-interactive", "--agree-tos",
           "--config-dir", LE_DIR, "--work-dir", os.path.join(LE_DIR, "work"),
           "--logs-dir", os.path.join(LE_DIR, "logs"),
           "--cert-name", cert["name"], "--server", server_url,
           "--key-type", cert.get("key_type") or "ecdsa", "--expand"]
    cmd += ["-m", cert["email"]] if cert.get("email") else ["--register-unsafely-without-email"]
    cmd += ["--force-renewal"] if force else ["--keep-until-expiring"]
    if cert.get("eab_kid"):
        cmd += ["--eab-kid", cert["eab_kid"], "--eab-hmac-key", cert.get("eab_hmac_key") or ""]
    if cert["challenge"] == "dns-cloudflare":
        cred = os.path.join(LE_DIR, f"cloudflare-{cert['id']}.ini")
        os.makedirs(LE_DIR, exist_ok=True)
        with open(cred, "w") as f:
            f.write(f"dns_cloudflare_api_token = {cert.get('dns_token') or ''}\n")
        os.chmod(cred, 0o600)
        cmd += ["--dns-cloudflare", "--dns-cloudflare-credentials", cred,
                "--dns-cloudflare-propagation-seconds", "30"]
    else:
        os.makedirs(ACME_WEBROOT, exist_ok=True)
        cmd += ["--webroot", "-w", ACME_WEBROOT]
    for d in domains:
        cmd += ["-d", d]
    return cmd


def _redact(cmd):
    out, skip = [], False
    for part in cmd:
        if skip:
            out.append("***"); skip = False; continue
        out.append(part)
        if part in ("--eab-hmac-key",):
            skip = True
    return " ".join(shlex.quote(p) for p in out)


def _live(cert):
    base = os.path.join(LE_DIR, "live", cert["name"])
    return os.path.join(base, "fullchain.pem"), os.path.join(base, "privkey.pem")


def cert_info(pem_bytes):
    c = x509.load_pem_x509_certificate(pem_bytes)
    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "not_after": c.not_valid_after_utc.timestamp(),
        "not_before": c.not_valid_before_utc.timestamp(),
        "issuer": c.issuer.rfc4514_string(),
        "sans": sans,
        "fingerprint": c.fingerprint(hashes.SHA256()).hex(),
    }


# -------------------------------------------------------------- deploy ----

def deploy(cert, reload=True, user="acme"):
    """Write fullchain+key as one PEM into the HAProxy cert directory, load it live (or reload HAProxy),
    and record what was done in the change log."""
    with live.tracking() as cmds:
        ok, msg = _deploy(cert, reload)
        if cert.get("server_id") and db.one("SELECT id FROM servers WHERE id=?", (cert["server_id"],)):
            changes.record(cert["server_id"], user, "certificate", f"install certificate {cert['name']}", ok,
                           commands=list(cmds), note=msg + ". haproxy.cfg not changed; certificate contents not shown.")
    return ok, msg


def _deploy(cert, reload=True):
    server = db.one("SELECT * FROM servers WHERE id=?", (cert["server_id"],))
    if not server:
        return False, "Target server no longer exists"
    full, key = _live(cert)
    if not (os.path.exists(full) and os.path.exists(key)):
        return False, "No issued certificate on disk yet"
    with open(full, "rb") as f:
        chain = f.read()
    with open(key, "rb") as f:
        keydata = f.read()
    bundle = chain.decode().rstrip("\n") + "\n" + keydata.decode()
    cert_dir = cert.get("cert_dir") or default_cert_dir(server)
    target = posixpath.join(cert_dir, f"{cert['name']}.pem")
    r = remote.run(server, f"mkdir -p {shlex.quote(cert_dir)}")
    if not r.ok:
        return False, f"mkdir failed: {r.err.strip()}"
    r = remote.write_file(server, target + ".tmp", bundle)
    if not r.ok:
        return False, f"write failed: {r.err.strip()}"
    tmp_q, target_q = shlex.quote(target + ".tmp"), shlex.quote(target)
    r = remote.run(server, f"chmod 640 {tmp_q}")
    ctr = (server.get("docker_container") or "").strip()
    if ctr:
        # The official image runs HAProxy as user 'haproxy', which can't read a root-owned 0640 key.
        own = remote.run(server, f"docker exec -u 0 {shlex.quote(ctr)} chown haproxy:haproxy {tmp_q}")
        if not own.ok:
            remote.run(server, f"chmod 644 {tmp_q}")
    previous = posixpath.join(posixpath.dirname(cert_dir.rstrip("/")), f".{cert['name']}.pem.prev")
    remote.run(server, f"[ -f {target_q} ] && cp -p {target_q} {shlex.quote(previous)}")
    r = remote.run(server, f"mv {tmp_q} {target_q}")
    if not r.ok:
        return False, f"install failed: {r.err.strip()}"
    added = add_to_crt_lists(server, target, cert_dir)
    live_msg = ""
    if reload and live.has_runtime(server):
        live_ok, live_msg = live.update_cert_live(server, target, bundle, cert_dir, added)
        if live_ok:
            info = cert_info(chain)
            db.execute("UPDATE certificates SET deployed_fingerprint=?, deployed_at=?, expires_at=? WHERE id=?",
                       (info["fingerprint"], time.time(), info["not_after"], cert["id"]))
            return True, f"deployed to {server['name']}:{target}; {live_msg}"
        log.info("live certificate update not possible (%s); falling back to reload", live_msg)
    if reload:
        v = remote.run(server, remote.service_cmd(server, "validate"), 30)
        if not v.ok:
            # roll back so the next reload/restart (or a crash + auto start) isn't broken by this file
            remote.run(server, f"if [ -f {shlex.quote(previous)} ]; then mv {shlex.quote(previous)} {target_q}; else rm -f {target_q}; fi")
            return False, f"HAProxy rejected the new certificate, rolled back: {(v.err or v.out).strip()[-600:]}"
    info = cert_info(chain)
    db.execute("UPDATE certificates SET deployed_fingerprint=?, deployed_at=?, expires_at=? WHERE id=?",
               (info["fingerprint"], time.time(), info["not_after"], cert["id"]))
    if reload:
        r, _ = live.service_with_state(server, "reload")
        if not r.ok:
            return False, f"certificate written to {target} but reload failed: {(r.err or r.out).strip()}"
        return True, f"deployed to {server['name']}:{target}; reloaded HAProxy" + (f" (live update skipped: {live_msg})" if live_msg else "")
    return True, f"deployed to {server['name']}:{target}"


def add_to_crt_lists(server, target, cert_dir):
    """Add a certificate newly written into cert_dir to the crt-lists HAProxyUI generated from that folder
    (their `# haproxyui-folder:` lines), so HAProxy keeps loading it after a reload. Returns [(crt-list, line)]."""
    d = posixpath.join(posixpath.dirname(server.get("config_path") or ""), "crt-lists")
    res = remote.run(server, f"ls {shlex.quote(d)} 2>/dev/null")
    added = []
    for name in res.out.split() if res.ok else []:
        if not name.endswith(".crtlist"):
            continue
        fp = posixpath.join(d, name)
        cur = remote.read_file(server, fp)
        if not cur.ok or not cur.out.startswith(("# haproxyui crt-list", "# vibeproxyui crt-list")):   # also pre-rename
            continue
        lines = cur.out.splitlines()
        if any(l.split()[:1] == [target] for l in lines):
            continue
        new = []
        for l in lines:
            mark = next((m for m in ("# haproxyui-folder:", "# vibeproxyui-folder:") if l.startswith(m)), None)
            if mark:
                rest = l[len(mark):].strip()
                folder, _, tail = rest.partition(" ")
                if folder.rstrip("/") == cert_dir.rstrip("/"):
                    new.append(target + (" " + tail if tail else ""))
        if new and remote.write_file(server, fp, "\n".join(lines + new) + "\n").ok:
            added += [(fp, l) for l in new]
    return added


# --------------------------------------------------------------- issue ----

def issue(cert_id, force=False, user="system"):
    """Obtain or renew a certificate, then deploy it if it changed. Returns dict with ok + output."""
    with _lock(cert_id):
        _log_start(cert_id, user)
        return _issue_logged(cert_id, force, user)


def start_issue(cert_id, force=False, user="system"):
    """Run issue() in the background. False if a run for this certificate is already going."""
    lock = _lock(cert_id)
    if not lock.acquire(blocking=False):
        return False
    _log_start(cert_id, user)  # before returning, so the page's first log poll sees this run

    def run():
        try:
            _issue_logged(cert_id, force, user)
        finally:
            lock.release()

    threading.Thread(target=run, daemon=True, name=f"certbot-{cert_id}").start()
    return True


def _issue_logged(cert_id, force, user):
    try:
        result = _issue(cert_id, force, user)
    except Exception as e:  # never leave the log (or the certificate) stuck on "running"
        log.exception("issue failed")
        _log(cert_id, f"Internal error: {type(e).__name__}: {e}")
        db.execute("UPDATE certificates SET status='error', last_error=? WHERE id=?", (str(e)[:4000], cert_id))
        result = {"ok": False, "output": str(e)}
    _log_end(cert_id, result["ok"])
    return result


def _issue(cert_id, force, user):
    cert = db.one("SELECT * FROM certificates WHERE id=?", (cert_id,))
    if not cert:
        _log(cert_id, "Certificate not found")
        return {"ok": False, "output": "Certificate not found"}
    db.execute("UPDATE certificates SET status='running', last_attempt=? WHERE id=?", (time.time(), cert_id))
    cmd = _certbot_cmd(cert, force=force)
    _log(cert_id, f"{'Renewing' if force else 'Requesting'} '{cert['name']}' ({cert['domains'].replace(',', ', ')}) "
                  f"for {user}")
    _log(cert_id, f"$ {_redact(cmd)}")
    ok, output = _run_certbot(cert_id, cmd)
    output = f"$ {_redact(cmd)}\n{output}"

    if not ok:
        _log(cert_id, "\ncertbot failed. Nothing was changed in HAProxy.")
        db.execute("UPDATE certificates SET status='error', last_error=? WHERE id=?", (output[-4000:], cert_id))
        msg = f"Certificate '{cert['name']}' ({cert['domains']}) failed to issue/renew"
        db.log_event(cert["server_id"], "acme", "critical", msg)
        alerts.send("critical", "Certificate renewal failed", msg + "\n" + output[-800:])
        return {"ok": False, "output": output}

    full, _ = _live(cert)
    with open(full, "rb") as f:
        info = cert_info(f.read())
    changed = info["fingerprint"] != (cert.get("deployed_fingerprint") or "")
    db.execute("UPDATE certificates SET status='valid', last_error='', expires_at=?, issuer=? WHERE id=?",
               (info["not_after"], info["issuer"], cert_id))
    expires = datetime.datetime.fromtimestamp(info["not_after"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    _log(cert_id, f"\ncertbot finished. Certificate valid until {expires}, issued by {info['issuer']}.")
    if changed:
        server = db.one("SELECT name FROM servers WHERE id=?", (cert["server_id"],))
        _log(cert_id, f"Installing it in HAProxy on {server['name'] if server else 'the target server'}…")
        dok, detail = deploy(cert, user=user)
        _log(cert_id, f"{'Installed' if dok else 'Install FAILED'}: {detail}")
        output += f"\n\n{'Deployed' if dok else 'Deploy FAILED'}: {detail}"
        if not dok:
            db.execute("UPDATE certificates SET status='error', last_error=? WHERE id=?", (detail, cert_id))
            db.log_event(cert["server_id"], "acme", "critical", f"Certificate '{cert['name']}': {detail}")
            alerts.send("critical", "Certificate deploy failed", f"{cert['name']}: {detail}")
            return {"ok": False, "output": output}
        days = int((info["not_after"] - time.time()) / 86400)
        msg = f"Certificate '{cert['name']}' ({cert['domains']}) issued by {user}; valid {days} more days; {detail}"
        db.log_event(cert["server_id"], "acme", "info", msg)
        alerts.send("recovered", "Certificate renewed", msg)
    else:
        _log(cert_id, "Certificate not due for renewal; nothing to install.")
        output += "\n\nCertificate not due for renewal; nothing to deploy."
    return {"ok": True, "output": output}


def renew_tick():
    """Daily-ish: let certbot renew anything within 30 days of expiry (certbot decides)."""
    renew_days = db.setting("acme_renew_days", float)
    for cert in db.query("SELECT * FROM certificates WHERE auto_renew=1"):
        due = not cert["expires_at"] or cert["expires_at"] - time.time() < renew_days * 86400
        # Retry failures at most every 6 hours so we don't hammer the ACME rate limits.
        if cert["status"] == "error" and cert["last_attempt"] and time.time() - cert["last_attempt"] < 6 * 3600:
            continue
        if due:
            log.info("renewing certificate %s", cert["name"])
            issue(cert["id"], force=bool(cert["expires_at"]), user="auto-renew")


# ---------------------------------------------------- fallback cert ----

def ensure_default_cert(cert_dir):
    """HAProxy refuses `bind ... ssl crt <dir>` with an empty dir: keep a self-signed fallback there."""
    if not cert_dir:
        return
    os.makedirs(cert_dir, exist_ok=True)
    if any(f.endswith(".pem") for f in os.listdir(cert_dir)):
        return
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "haproxyui-default")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("haproxyui-default")]), critical=False)
         .sign(key, hashes.SHA256()))
    pem = c.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    # "00-" sorts first, so HAProxy uses it as the default certificate for unknown SNI.
    path = os.path.join(cert_dir, "00-default.pem")
    with open(path, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o644)
    log.info("created self-signed fallback certificate %s", path)


def challenge_path(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,256}", token):
        return None
    p = os.path.join(ACME_WEBROOT, ".well-known", "acme-challenge", token)
    return p if os.path.isfile(p) else None


def token_fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:12] if value else ""


# ------------------------------------------------- certificates for the section editor ----

def _cert_summary(pem):
    """CommonName, SANs and expiry of the first certificate in a PEM bundle (the key in it is ignored)."""
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        return None
    try:
        c = x509.load_pem_x509_certificate(m.group(0).encode())
    except ValueError:
        return None
    cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    return {"cn": str(cn[0].value) if cn else "", "san": list(san),
            "not_after": c.not_valid_after_utc.timestamp()}


def scan_installed(server, crt_paths):
    """Certificates HAProxy can load, for the section editor's certificate picker.

    crt_paths: the crt files / folders the config already uses. Returns (folders, certinfo):
    folders [{path, files: [{path, cn, san, not_after}]}] and certinfo {path as haproxy.cfg names it: info}.
    A folder that isn't readable at the path haproxy.cfg uses but has the same name as HAProxyUI's
    certificate folder (the container and this app mount it at different paths) is read from there."""
    home = default_cert_dir(server).rstrip("/")
    folders = [home + "/"] + [p for p in crt_paths if p.endswith("/")]
    files = [p for p in crt_paths if not p.endswith("/")]
    folders = list(dict.fromkeys(folders))

    def alias(d):
        d = d.rstrip("/")
        return home if d != home and posixpath.basename(d) == posixpath.basename(home) else None

    reads = {d.rstrip("/") for d in folders} | {posixpath.dirname(f) for f in files}
    reads |= {alias(d) for d in reads if alias(d)}
    globs = " ".join(shlex.quote(d) + "/*.pem" for d in sorted(reads)) + " " + " ".join(shlex.quote(f) for f in files)
    res = remote.run(server, f'for f in {globs}; do [ -f "$f" ] && {{ echo "==> $f"; cat "$f"; }}; done 2>/dev/null', timeout=30)
    found = {}
    for chunk in res.out.split("==> ")[1:]:
        path, _, pem = chunk.partition("\n")
        info = _cert_summary(pem)
        if info:
            found[path.strip()] = info

    def files_in(d):
        d = d.rstrip("/")
        out = {k: v for k, v in found.items() if posixpath.dirname(k) == d}
        if not out and alias(d):
            out = {d + "/" + posixpath.basename(k): v for k, v in found.items() if posixpath.dirname(k) == alias(d)}
        return out

    certinfo, out = {}, []
    for d in folders:
        if d == home + "/" and any(alias(x) for x in folders):
            continue   # haproxy.cfg names this folder by another path, listed below
        fs = files_in(d)
        certinfo.update(fs)
        if d != home + "/" or fs or d in crt_paths:
            out.append({"path": d, "files": [dict(v, path=k) for k, v in sorted(fs.items())]})
    for f in files:
        info = found.get(f) or files_in(posixpath.dirname(f) + "/").get(f)
        if info:
            certinfo[f] = info
    return out, certinfo
