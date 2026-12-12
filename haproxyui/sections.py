"""Structured view of haproxy.cfg frontends, backends and shared frontends, for the form editor.

parse() turns each `frontend` / `backend` section into fields (binds, ACLs, actions, servers, …). Lines the
form doesn't model are kept as "other" lines. apply() writes an edited section back into the config,
touching only lines whose value changed: unchanged lines, comments, blank lines and the rest of the file
stay byte for byte as they were.

Shared frontends (as in pfSense) let several sites use one frontend's IP:port. Each one is a marked block
of ACLs and actions inside its primary frontend:

    frontend web
        bind *:443 ssl crt /usr/local/etc/haproxy/certs/
        # shared-frontend: organizr Organizr on the LAN
        acl organizr hdr(host) -i organizr.example.com
        use_backend organizr_pool if organizr
        # end shared-frontend: organizr
        default_backend app

Certificates are picked per frontend and per shared frontend, as in pfSense's SSL offloading. A frontend's
SSL binds load its own certificates plus those of its shared frontends (`crt` for each). A shared frontend
records its certificates as `# haproxyui-certificate: <path>` lines in its block. "Add ACL for certificate
CommonName / Subject Alternative Names" generates `acl aclcrt_<name> …` lines matching the certificate's host
names (recorded as `# haproxyui-certificate-acl: cn san`) and ANDs aclcrt_<name> into that site's actions.

pfSense's per-site SNI filter, OCSP and certificate SSL options need a crt-list file: once any site of a frontend
uses them, its SSL binds load `crt-list <config dir>/crt-lists/<frontend>-<hash>.crtlist` instead of `crt`
options. The file is generated from the sites' certificates (folders expanded into their files) and written
next to haproxy.cfg when the config is saved; `# haproxyui-folder:` lines in it let a certificate deployed into
such a folder later be appended. The settings are recorded as `# haproxyui-certificate-sni:` /
`-ocsp:` / `-ssl-options:` lines, and the frontend's own certificates as `# haproxyui-certificate:` lines.

An ACL's "Not" (pfSense) is recorded as `# haproxyui-acl-not: <names>` and written as !name wherever that
site's actions use the ACL.
"""
import hashlib
import posixpath
import re

from .live import LiveError, SECTION_RE

KINDS = ("frontend", "backend", "shared")
NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
SHARED_START = re.compile(r"^#\s*shared-frontend:\s*(\S+)\s*(.*?)\s*$")
SHARED_END = re.compile(r"^#\s*end shared-frontend:\s*(\S+)\s*$")

# Scalar fields: key -> (directive words, value type).
#   flag = the bare directive, word = one word, rest = rest of the line, optrest = flag with optional arguments
#   meta = a "# haproxyui-…:" comment line that records a form setting HAProxy has no directive for
_COMMON = {
    "description": (["description"], "rest"),
    "disabled": (["disabled"], "flag"),
    "mode": (["mode"], "word"),
}
CERT_ACL_META = "# haproxyui-certificate-acl:"
CERT_META = "# haproxyui-certificate:"
CERT_SNI_META = "# haproxyui-certificate-sni:"
CERT_OCSP_META = "# haproxyui-certificate-ocsp:"
CERT_SSL_META = "# haproxyui-certificate-ssl-options:"
ACL_NOT_META = "# haproxyui-acl-not:"
CERT_ACL_PREFIX = "aclcrt_"
HOST_FETCH = "req.hdr(host),field(1,:)"
CRTLIST_MARK = "# haproxyui crt-list"
# Before the rename to HAProxyUI these comments said "vibeproxyui": still read, rewritten when the section is saved.
LEGACY_META = "# vibeproxyui-"


def _legacy(text):
    return "# haproxyui-" + text[len(LEGACY_META):] if text.startswith(LEGACY_META) else text
FOLDER_MARK = "# haproxyui-folder:"
_SITE = {
    "cert_acl": ([CERT_ACL_META], "meta"),
    "cert_sni": ([CERT_SNI_META], "meta"),
    "cert_ocsp": ([CERT_OCSP_META], "meta"),
    "cert_ssl": ([CERT_SSL_META], "meta"),
    "acl_not": ([ACL_NOT_META], "meta"),
}
SCALARS = {
    "frontend": dict(_COMMON, **_SITE, **{
        "maxconn": (["maxconn"], "word"),
        "timeout_client": (["timeout", "client"], "word"),
        "timeout_http_request": (["timeout", "http-request"], "word"),
        "forwardfor": (["option", "forwardfor"], "flag"),
        "httplog": (["option", "httplog"], "flag"),
        "http_server_close": (["option", "http-server-close"], "flag"),
        "default_backend": (["default_backend"], "word"),
    }),
    "backend": dict(_COMMON, **{
        "balance": (["balance"], "rest"),
        "httpchk": (["option", "httpchk"], "optrest"),   # None = off, "" = on with defaults, "GET /health" = on
        "ssl_hello_chk": (["option", "ssl-hello-chk"], "flag"),
        "log_checks": (["option", "log-health-checks"], "flag"),
        "default_server": (["default-server"], "rest"),
        "forwardfor": (["option", "forwardfor"], "flag"),
        "cookie": (["cookie"], "rest"),
        "stick_table": (["stick-table"], "rest"),
        "stick_on": (["stick", "on"], "rest"),
        "retries": (["retries"], "word"),
        "timeout_connect": (["timeout", "connect"], "word"),
        "timeout_server": (["timeout", "server"], "word"),
        "timeout_check": (["timeout", "check"], "word"),
        "acl_not": ([ACL_NOT_META], "meta"),
    }),
    "shared": dict(_SITE),
}
LISTS = {"frontend": ["bind", "certificate", "certacl", "acl", "action", "errorfile"], "backend": ["acl", "action", "errorfile", "server"],
         "shared": ["certificate", "certacl", "acl", "action"]}

# Where a new line goes when its section has none of that kind yet.
ORDER = {
    "frontend": ["description", "disabled", "mode", "bind", "cert_acl", "cert_sni", "cert_ocsp", "cert_ssl", "certificate",
                 "maxconn", "timeout_client", "timeout_http_request", "forwardfor", "httplog", "http_server_close",
                 "errorfile", "certacl", "acl_not", "acl", "action", "default_backend"],
    "backend": ["description", "disabled", "mode", "balance", "httpchk", "ssl_hello_chk", "log_checks", "forwardfor",
                "cookie", "stick_table", "stick_on", "retries", "timeout_connect", "timeout_server", "timeout_check",
                "errorfile", "acl_not", "acl", "action", "default_server", "server"],
    "shared": ["cert_acl", "cert_sni", "cert_ocsp", "cert_ssl", "certificate", "certacl", "acl_not", "acl", "action"],
}

ACTION_HEADS = ("http-request", "http-response", "http-after-response")
TCP_HEADS = {"tcp-request": ("connection", "content", "session"), "tcp-response": ("content",)}
# Action types the form edits (pfSense's list). "<head> lua" stands for `<head> lua.<script>`: the script name is
# the first parameter.
ACTION_RE = re.compile(r"(http-request|http-response|http-after-response) [a-z0-9-]+"
                       r"|tcp-request (connection|content|session) [a-z0-9-]+|tcp-response content [a-z0-9-]+")
FRONTEND_ONLY = ("use_backend", "tcp-request connection ", "tcp-request session ")
BACKEND_ONLY = ("tcp-response ",)


# ------------------------------------------------------------------ lines ----

def _split_comment(line):
    """(code, comment). A comment starts at a # preceded by whitespace."""
    m = re.search(r"(^|\s)#", line)
    if not m:
        return line.rstrip(), ""
    i = m.start() + len(m.group(1))
    return line[:i].rstrip(), line[i:]


def _plain(code):
    """True if a line can be split into words safely (no quoting or escapes)."""
    return not any(c in code for c in "\"'\\")


def _s(v):
    return str(v if v is not None else "").strip()


def _indent_of(lines, positions):
    for i in positions:
        line = lines[i]
        if line.strip() and line[:1] in (" ", "\t"):
            return line[:len(line) - len(line.lstrip())]
    return "    "


def _spans(lines):
    """[(kind, name, start, body_end)] for every section. body_end is past the last indented line;
    lines after it (blank lines, column-0 comments) belong to the gap before the next section."""
    heads = []
    for i, line in enumerate(lines):
        if line[:1] not in (" ", "\t", "#", "") and SECTION_RE.match(line):
            parts = _split_comment(line)[0].split()
            heads.append((parts[0], parts[1] if len(parts) > 1 else "", i))
    out = []
    for n, (kind, name, start) in enumerate(heads):
        end = heads[n + 1][2] if n + 1 < len(heads) else len(lines)
        body_end = start + 1
        for i in range(start + 1, end):
            if lines[i].strip() and lines[i][:1] in (" ", "\t"):
                body_end = i + 1
        out.append((kind, name, start, body_end))
    return out


def _blocks(lines, start, body_end):
    """Shared-frontend blocks in a frontend body: [(name, description, start marker, end marker)]."""
    out, open_ = [], None
    for i in range(start + 1, body_end):
        text = lines[i].strip()
        m = SHARED_START.match(text)
        if m and open_ is None:
            open_ = (m.group(1), m.group(2), i)
            continue
        m = SHARED_END.match(text)
        if m and open_ and m.group(1) == open_[0]:
            out.append((open_[0], open_[1], open_[2], i))
            open_ = None
    return out


# ---------------------------------------------------------------- parsing ----

def _parse_bind(words):
    addr, opts = words[1], words[2:]
    m = re.match(r"^(.*):(\d+(?:-\d+)?)$", addr)
    item = {"address": m.group(1) if m else addr, "port": m.group(2) if m else "", "ssl": False, "crts": [], "crt_list": "",
            "options": ""}
    rest, i = [], 0
    while i < len(opts):
        if opts[i] == "ssl" and not item["ssl"]:
            item["ssl"] = True
        elif opts[i] == "crt" and i + 1 < len(opts):
            item["crts"].append(opts[i + 1])
            i += 1
        elif opts[i] == "crt-list" and i + 1 < len(opts) and not item["crt_list"]:
            item["crt_list"] = opts[i + 1]
            i += 1
        else:
            rest.append(opts[i])
        i += 1
    item["options"] = " ".join(rest)
    return item


def _parse_server(words):
    addr, opts = words[2], words[3:]
    m = re.match(r"^(.*):(\d+)$", addr)
    item = {"name": words[1], "address": m.group(1) if m else addr, "port": m.group(2) if m else "", "mode": "active",
            "ssl": False, "check": False, "check_ssl": False, "weight": "", "options": ""}
    rest, i = [], 0
    while i < len(opts):
        w = opts[i]
        if w in ("check", "ssl") and not item[w]:
            item[w] = True
        elif w == "check-ssl" and not item["check_ssl"]:
            item["check_ssl"] = True
        elif w in ("backup", "disabled") and item["mode"] == "active":
            item["mode"] = w
        elif w == "weight" and not item["weight"] and i + 1 < len(opts):
            item["weight"] = opts[i + 1]
            i += 1
        else:
            rest.append(w)
        i += 1
    item["options"] = " ".join(rest)
    return item


def _split_condition(words):
    """(params words, condition) where condition is "" (always), "a b" (if a b) or "unless a b"."""
    for i, w in enumerate(words):
        if w in ("if", "unless") and i + 1 < len(words):
            cond = " ".join(words[i + 1:])
            return words[:i], cond if w == "if" else "unless " + cond
    return words, ""


def _parse_action(kind, words):
    if words[0] == "use_backend" and kind != "backend" and len(words) >= 2:
        params, cond = _split_condition(words[1:])
        if len(params) == 1:
            return {"type": "use_backend", "params": params[0], "condition": cond}
    n = 2 if words[0] in ACTION_HEADS else 3 if words[1:2] and words[1] in TCP_HEADS.get(words[0], ()) else 0
    if n and len(words) >= n:
        head, verb = " ".join(words[:n - 1]), words[n - 1]
        params, cond = _split_condition(words[n:])
        if verb.startswith("lua.") and len(verb) > 4:   # http-request lua.<script> args
            verb, params = "lua", [verb[4:]] + params
        return {"type": f"{head} {verb}", "params": " ".join(params), "condition": cond}
    if words[0] == "redirect" and len(words) >= 3:
        params, cond = _split_condition(words[1:])
        return {"type": "redirect", "params": " ".join(params), "condition": cond}
    return None


def _classify(kind, line):
    """(key, value) for a line the form models, or None for an "other" line."""
    text = _legacy(line.strip())
    for key, (head, typ) in SCALARS[kind].items():
        if typ == "meta" and text.startswith(head[0]):
            return key, text[len(head[0]):].strip()
    if text.startswith(CERT_META) and kind in ("frontend", "shared") and text[len(CERT_META):].strip():
        return "certificate", {"path": text[len(CERT_META):].strip()}
    code, _ = _split_comment(line)
    if not code.strip():
        return None
    words = code.split()
    if not _plain(code) and words[0] != "description":
        return None
    if kind == "frontend" and words[0] == "bind" and len(words) >= 2:
        return "bind", _parse_bind(words)
    if kind == "backend" and words[0] == "server" and len(words) >= 3:
        return "server", _parse_server(words)
    if words[0] == "acl" and len(words) >= 3:
        key = "certacl" if words[1].startswith(CERT_ACL_PREFIX) and kind != "backend" else "acl"
        return key, {"name": words[1], "expr": " ".join(words[2:])}
    if words[0] == "errorfile" and len(words) == 3 and kind != "shared":
        return "errorfile", {"code": words[1], "file": words[2]}
    action = _parse_action(kind, words)
    if action:
        return "action", action
    for key, (head, typ) in SCALARS[kind].items():
        n = len(head)
        if words[:n] != head:
            continue
        rest = code.strip()[len(" ".join(head)):].strip()
        if typ == "flag" and len(words) == n:
            return key, True
        if typ == "word" and len(words) == n + 1:
            return key, words[n]
        if typ == "rest" and rest:
            return key, rest
        if typ == "optrest":
            return key, rest
    return None


def _classified(kind, lines, positions):
    """{position: (key, value) or None}. Only the first line of a scalar counts; repeats are "other"."""
    cls, seen = {}, set()
    for i in positions:
        c = _classify(kind, lines[i]) if lines[i].strip() else None
        if c and c[0] in LISTS[kind]:
            c[1]["comment"] = "" if c[0] == "certificate" else _split_comment(lines[i])[1]   # the whole line is a comment
            cls[i] = c
        elif c and c[0] not in seen:
            seen.add(c[0])
            cls[i] = c
        else:
            cls[i] = None
    return cls


def _empty_model(kind):
    model = {"kind": kind}
    for key, (_, typ) in SCALARS[kind].items():
        model[key] = False if typ == "flag" else None if typ == "optrest" else ""
    for key in LISTS[kind]:
        model[key] = []
    model["other"] = ""
    return model


def _model_from(kind, lines, positions, indent):
    model = _empty_model(kind)
    other = []
    for i, c in _classified(kind, lines, positions).items():
        if c and c[0] in LISTS[kind]:
            model[c[0]].append(c[1])
        elif c:
            model[c[0]] = c[1]
        elif lines[i].strip():
            line = lines[i]
            other.append(line[len(indent):] if line.startswith(indent) else line.strip())
    model["other"] = "\n".join(other)
    return model


def _own_positions(lines, start, body_end, blocks):
    inside = {i for _, _, a, b in blocks for i in range(a, b + 1)}
    return [i for i in range(start + 1, body_end) if i not in inside]


def parse(cfg):
    """{"frontends": [...], "backends": [...], "shared": [...], "listens": [names]} from the config text."""
    lines = cfg.split("\n")
    out = {"frontends": [], "backends": [], "shared": [], "listens": []}
    for kind, name, start, body_end in _spans(lines):
        if kind == "listen":
            out["listens"].append(name)
        if kind not in ("frontend", "backend"):
            continue
        blocks = _blocks(lines, start, body_end) if kind == "frontend" else []
        own = _own_positions(lines, start, body_end, blocks)
        indent = _indent_of(lines, range(start + 1, body_end))
        model = _model_from(kind, lines, own, indent)
        model["name"] = name
        if kind == "frontend":
            model["shared"] = [b[0] for b in blocks]
            model["certificates"] = _own_certs(lines, start, body_end)
            _form_view(model)
        else:
            _not_view(model)
        out[kind + "s"].append(model)
        for bname, desc, a, b in blocks:
            sm = _model_from("shared", lines, range(a + 1, b), indent)
            sm.update(name=bname, description=desc, primary=name)
            sm["certificates"] = [c["path"] for c in sm.pop("certificate", [])]
            out["shared"].append(_form_view(sm))
    return out


# --------------------------------------------------------------- rendering ----

def _render_condition(cond):
    cond = _s(cond)
    if not cond:
        return []
    if cond.startswith("unless "):
        return [cond]
    if cond.startswith("if "):
        cond = cond[3:].strip()
    return ["if", cond]


def _render_item(key, item):
    if key == "bind":
        addr, port = _s(item.get("address")) or "*", _s(item.get("port"))
        words = ["bind", f"{addr}:{port}" if port else addr]
        if item.get("ssl"):
            words.append("ssl")
        for crt in item.get("crts") or []:
            words += ["crt", _s(crt)]
        if _s(item.get("crt_list")):
            words += ["crt-list", _s(item["crt_list"])]
        words.append(_s(item.get("options")))
    elif key == "certificate":
        return f"{CERT_META} {_s(item.get('path'))}"
    elif key in ("acl", "certacl"):
        words = ["acl", _s(item.get("name")), _s(item.get("expr"))]
    elif key == "errorfile":
        words = ["errorfile", _s(item.get("code")), _s(item.get("file"))]
    elif key == "action":
        t, params = _s(item.get("type")), _s(item.get("params"))
        if t.endswith(" lua"):   # <head> lua.<script> args
            script, _, params = params.partition(" ")
            t = f"{t}.{script}"
        words = [t, params] + _render_condition(item.get("condition"))
    else:   # server
        addr, port = _s(item.get("address")), _s(item.get("port"))
        words = ["server", _s(item.get("name")), f"{addr}:{port}" if port else addr]
        for flag, word in (("ssl", "ssl"), ("check", "check"), ("check_ssl", "check-ssl")):
            if item.get(flag):
                words.append(word)
        if _s(item.get("mode")) in ("backup", "disabled"):
            words.append(_s(item["mode"]))
        if _s(item.get("weight")):
            words += ["weight", _s(item["weight"])]
        words.append(_s(item.get("options")))
    line = " ".join(w for w in words if w)
    comment = _s(item.get("comment"))
    return line + (f" {comment}" if comment else "")


def _render_scalar(kind, key, value):
    """The line for a scalar field, or None when the field is unset."""
    head, typ = SCALARS[kind][key]
    if typ == "meta":
        return f"{head[0]} {_s(value)}" if _s(value) else None
    if typ == "flag":
        return " ".join(head) if value else None
    if typ == "optrest":
        return None if value is None or value is False else " ".join(head + ([_s(value)] if _s(value) else []))
    return " ".join(head + [_s(value)]) if _s(value) else None


def _other_lines(text, indent):
    text = (text or "").replace("\r\n", "\n").strip("\n")
    if not text.strip():
        return []
    return [(indent + l.rstrip()) if l.strip() else "" for l in text.split("\n")]


def _same(a, b):
    for k in set(a) | set(b):
        av, bv = a.get(k), b.get(k)
        if isinstance(av, bool) or isinstance(bv, bool):
            if bool(av) != bool(bv):
                return False
        elif _s(av) != _s(bv):
            return False
    return True


def _render_lines(kind, model, indent):
    """All lines for a model, in ORDER (used for new sections and blocks)."""
    out = []
    for key in ORDER[kind]:
        if key == "default_backend":   # advanced lines go before it, so the section ends with its fallback
            out += _other_lines(model.get("other"), indent)
        if key in LISTS[kind]:
            out += [indent + _render_item(key, it) for it in model.get(key) or []]
        else:
            line = _render_scalar(kind, key, model.get(key))
            if line:
                out.append(indent + line)
    if "default_backend" not in ORDER[kind]:
        out += _other_lines(model.get("other"), indent)
    return out


def _plan(kind, lines, positions, model, indent):
    """How to rewrite `positions` for the edited model, changing as little as possible.
    Returns ({position: replacement lines}, lines for the start, lines for the end)."""
    cls = _classified(kind, lines, positions)
    out = {i: [lines[i]] for i in positions}
    head, tail, pending = [], [], {}

    for key in SCALARS[kind]:
        pos = next((i for i, c in cls.items() if c and c[0] == key), None)
        new = _render_scalar(kind, key, model.get(key))
        if pos is not None:
            if _render_scalar(kind, key, cls[pos][1]) != new or lines[pos].strip().startswith(LEGACY_META):
                comment = "" if SCALARS[kind][key][1] == "meta" else _split_comment(lines[pos])[1]
                out[pos] = [indent + new + (f" {comment}" if comment else "")] if new else []
        elif new:
            pending[key] = [indent + new]

    for key in LISTS[kind]:
        found = [i for i, c in cls.items() if c and c[0] == key]
        items = model.get(key) or []
        for n, pos in enumerate(found):
            if n < len(items):
                if not _same(cls[pos][1], items[n]) or lines[pos].strip().startswith(LEGACY_META):
                    out[pos] = [indent + _render_item(key, items[n])]
            else:
                out[pos] = []
        extra = [indent + _render_item(key, it) for it in items[len(found):]]
        if extra:
            if found:
                out[found[-1]] = out[found[-1]] + extra
            else:
                pending[key] = extra

    # "other" lines stay in place when unchanged; edited, they're replaced as a block where they started.
    other_pos = [i for i in positions if cls[i] is None and lines[i].strip()]
    old_other = "\n".join(lines[i][len(indent):] if lines[i].startswith(indent) else lines[i].strip() for i in other_pos)
    new_other = (model.get("other") or "").replace("\r\n", "\n").strip("\n")
    if new_other.strip() != old_other.strip():
        new_lines = _other_lines(new_other, indent)
        for i in other_pos:
            out[i] = []
        if other_pos:
            out[other_pos[0]] = new_lines
        else:
            tail += new_lines

    # A kind of line the section didn't have yet: after the last line of an earlier kind in ORDER,
    # else before the first line of a later kind, else at the start.
    order = ORDER[kind]
    for key in [k for k in order if k in pending]:
        rank = order.index(key)
        before = [i for i, c in cls.items() if c and order.index(c[0]) < rank]
        after = [i for i, c in cls.items() if c and order.index(c[0]) > rank]
        if before:
            out[max(before)] = out[max(before)] + pending[key]
        elif after:
            out[min(after)] = pending[key] + out[min(after)]
        else:
            head += pending[key]
    return out, head, tail


def _trim(body):
    while body and not body[-1].strip():
        body.pop()
    return body


# -------------------------------------------------------------- validation ----

def _check(kind, model, taken):
    def need(value, what):
        if not _s(value):
            raise LiveError(f"{what} is required")

    def word(value, what):
        if _s(value) and not re.fullmatch(r"\S+", _s(value)):
            raise LiveError(f"{what} can't contain spaces: {_s(value)!r}")

    name = _s(model.get("name"))
    if not NAME_RE.match(name):
        raise LiveError("Name: use letters, digits and _ . : - only")
    if name in taken:
        raise LiveError(f"a {'shared frontend' if kind == 'shared' else kind} named {name} already exists")
    if "\n" in _s(model.get("description")):
        raise LiveError("Description: one line only")
    for key, (_, typ) in SCALARS[kind].items():
        v = model.get(key)
        if isinstance(v, str) and ("\n" in v or re.search(r"(^|\s)#", v)) and key != "description":
            raise LiveError(f"{key}: one line, no '#'")
        if typ == "word":
            word(v, key)
    for key in LISTS[kind]:
        for item in model.get(key) or []:
            for k, v in item.items():
                if isinstance(v, str) and "\n" in v:
                    raise LiveError(f"{key}: one line per field")
                if k != "comment" and isinstance(v, str) and re.search(r"(^|\s)#", v):
                    raise LiveError(f"{key}: '#' starts a comment in haproxy.cfg")
    for b in model.get("bind") or []:
        word(b.get("address"), "Bind address")
        for crt in b.get("crts") or []:
            word(crt, "Certificate path")
        if b.get("ssl") and not b.get("crts"):
            raise LiveError("An SSL listen address needs a certificate: pick one under SSL offloading")
        if _s(b.get("port")) and not re.fullmatch(r"\d+(-\d+)?", _s(b["port"])):
            raise LiveError(f"Bind port must be a number: {_s(b['port'])!r}")
    for a in model.get("acl") or []:
        need(a.get("name"), "ACL name")
        word(a.get("name"), "ACL name")
        if _s(a.get("name")).startswith(CERT_ACL_PREFIX):
            raise LiveError(f"ACL names starting with {CERT_ACL_PREFIX} are reserved for certificate ACLs")
        need(a.get("expr"), f"ACL {_s(a.get('name'))}: expression")
    for a in model.get("action") or []:
        t = _s(a.get("type"))
        need(t, "Action")
        if kind == "backend" and t.startswith(FRONTEND_ONLY):
            raise LiveError(f"{t.strip()} only works in a frontend")
        if kind != "backend" and t.startswith(BACKEND_ONLY):
            raise LiveError(f"{t.strip()} only works in a backend")
        if t == "use_backend":
            need(a.get("params"), "Use backend: backend")
            word(a.get("params"), "Use backend: backend")
        elif not (t == "redirect" or ACTION_RE.fullmatch(t)):
            raise LiveError(f"Action {t!r}: use http-request …, http-response …, http-after-response …, "
                            "tcp-request …, tcp-response …, redirect or use_backend")
        elif t.endswith(" lua") or t.endswith(" use-service"):
            need(a.get("params"), f"{t}: Lua script name")
        elif t == "redirect":
            need(a.get("params"), "Redirect: parameters")
    for e in model.get("errorfile") or []:
        if not re.fullmatch(r"\d{3}", _s(e.get("code"))):
            raise LiveError("Error file: status code must be 3 digits")
        need(e.get("file"), f"Error file {_s(e.get('code'))}: file")
        word(e.get("file"), "Error file path")
    seen = set()
    for sv in model.get("server") or []:
        n = _s(sv.get("name"))
        need(n, "Server name")
        word(n, "Server name")
        need(sv.get("address"), f"Server {n}: address")
        word(sv.get("address"), f"Server {n}: address")
        if _s(sv.get("port")) and not re.fullmatch(r"\d+", _s(sv["port"])):
            raise LiveError(f"Server {n}: port must be a number")
        if _s(sv.get("weight")) and not re.fullmatch(r"\d+", _s(sv["weight"])):
            raise LiveError(f"Server {n}: weight must be a number")
        if _s(sv.get("mode") or "active") not in ("active", "backup", "disabled"):
            raise LiveError(f"Server {n}: mode must be active, backup or disabled")
        if n in seen:
            raise LiveError(f"Server {n} appears twice")
        seen.add(n)


def _check_acl_names(lines, start, body_end, edited_block=None, acls=()):
    """ACL names must stay unique between a frontend and its shared frontends: HAProxy ORs ACLs that
    share a name, so a clash would silently widen another site's rule."""
    blocks = _blocks(lines, start, body_end)
    groups = {None: _own_positions(lines, start, body_end, blocks)}
    for name, _, a, b in blocks:
        groups[name] = range(a + 1, b)
    owner = {}
    for group, positions in groups.items():
        if group == edited_block:
            continue
        for i in positions:
            c = _classify("shared", lines[i])
            if c and c[0] == "acl":
                owner.setdefault(c[1]["name"], group)
    for a in acls:
        n = _s(a.get("name"))
        if n in owner:
            where = f"shared frontend {owner[n]}" if owner[n] else "the primary frontend"
            raise LiveError(f"ACL name {n} is already used by {where}: HAProxy would OR them together. Pick another name.")


# ----------------------------------------------------------------- apply ----

def _find(spans, kind, name):
    return next((sp for sp in spans if sp[0] == kind and sp[1] == name), None)


def _find_shared(lines, spans, name):
    """(frontend span, block) holding shared frontend `name`, or (None, None)."""
    for sp in spans:
        if sp[0] == "frontend":
            for blk in _blocks(lines, sp[2], sp[3]):
                if blk[0] == name:
                    return sp, blk
    return None, None


def _rename_backend_refs(lines, old, new):
    """Point default_backend / use_backend lines that name backend `old` at `new`."""
    for kind, _, start, body_end in _spans(lines):
        if kind not in ("frontend", "listen"):
            continue
        for i in range(start + 1, body_end):
            code, comment = _split_comment(lines[i])
            words = code.split()
            if len(words) >= 2 and words[0] in ("default_backend", "use_backend") and words[1] == old:
                indent = code[:len(code) - len(code.lstrip())]
                lines[i] = indent + " ".join([words[0], new] + words[2:]) + (f" {comment}" if comment else "")


# ------------------------------------------------------------ certificates ----

def _dedupe_crts(paths):
    """Unique crt paths in order. A file inside a folder that is also listed is left out: the folder loads it."""
    out = []
    for p in paths:
        p = _s(p)
        if p and p not in out:
            out.append(p)
    folders = [p.rstrip("/") for p in out if p.endswith("/")]
    return [p for p in out if p.endswith("/") or posixpath.dirname(p) not in folders]


def _shared_certs(lines, start, body_end):
    """Certificates the shared frontends of a frontend declare."""
    certs = []
    for _, _, a, b in _blocks(lines, start, body_end):
        for i in range(a + 1, b):
            c = _classify("shared", lines[i])
            if c and c[0] == "certificate":
                certs.append(c[1]["path"])
    return certs


def _own_certs(lines, start, body_end):
    """A frontend's own certificates: its `# haproxyui-certificate:` lines if it has them, else the first
    SSL bind's crt paths minus its shared frontends' ones."""
    blocks = _blocks(lines, start, body_end)
    own = _own_positions(lines, start, body_end, blocks)
    meta = [c[1]["path"] for c in (_classify("frontend", lines[i]) for i in own) if c and c[0] == "certificate"]
    if meta:
        return meta
    shared = set(_shared_certs(lines, start, body_end))
    for i in own:
        c = _classify("frontend", lines[i])
        if c and c[0] == "bind" and c[1]["ssl"]:
            return [p for p in c[1]["crts"] if p not in shared]
    return []


def _site_opts(kind, lines, positions):
    """(crt-list options words, SNI filter words) a site's certificates get."""
    vals = {}
    for i in positions:
        c = _classify(kind, lines[i])
        if c and c[0] in ("cert_sni", "cert_ocsp", "cert_ssl"):
            vals.setdefault(c[0], c[1])
    opts = (vals.get("cert_ssl") or "").split() + (["ocsp-update", "on"] if vals.get("cert_ocsp") else [])
    return opts, (vals.get("cert_sni") or "").split()


def _crt_list(frontend, sites, certinfo):
    """crt-list file content for a frontend. sites: [(certificate paths, options words, SNI filter words)];
    folders are expanded into their .pem files. The first line is the default certificate."""
    def tail(opts, sni):
        return (f" [{' '.join(opts)}]" if opts else "") + (f" {' '.join(sni)}" if sni else "")

    entries, folders = [], []
    for certs, opts, sni in sites:
        for p in certs:
            if p.endswith("/"):
                files = sorted(k for k in certinfo if posixpath.dirname(k) == p.rstrip("/"))
                if not files:
                    raise LiveError(f"No certificates found in {p}: HAProxyUI couldn't list that folder")
                folders.append(f"{FOLDER_MARK} {p}{tail(opts, sni)}")
            else:
                files = [p]
            entries += [[f, list(opts), sni] for f in files]
    # HAProxy refuses one certificate with different ocsp-update settings, so OCSP for a file applies to all its lines.
    ocsp = {f for f, o, _ in entries if "ocsp-update" in o}
    for e in entries:
        if e[0] in ocsp and "ocsp-update" not in e[1]:
            e[1] += ["ocsp-update", "on"]
    out = [f"{CRTLIST_MARK} for frontend {frontend}. Generated from haproxy.cfg; change the frontend's SSL offloading instead."]
    out += list(dict.fromkeys(folders))
    out += list(dict.fromkeys(f + tail(o, s) for f, o, s in entries))
    return "\n".join(out) + "\n"


def _sync_binds(lines, start, body_end, own, certinfo=None, crtlists=None):
    """Point every SSL bind of a frontend at its own certificates plus its shared frontends' ones: `crt` options,
    or a generated crt-list (added to crtlists["files"]) when a site uses an SNI filter, OCSP or SSL options."""
    blocks = _blocks(lines, start, body_end)
    own_pos = _own_positions(lines, start, body_end, blocks)
    name = _split_comment(lines[start])[0].split()[1]
    sites = [(list(own), *_site_opts("frontend", lines, own_pos))]
    for _, _, a, b in blocks:
        certs = [c[1]["path"] for c in (_classify("shared", lines[i]) for i in range(a + 1, b)) if c and c[0] == "certificate"]
        sites.append((certs, *_site_opts("shared", lines, range(a + 1, b))))
    crts, crt_list = _dedupe_crts([p for certs, _, _ in sites for p in certs]), ""
    if any(opts or sni for _, opts, sni in sites):
        if crtlists is None:
            raise LiveError("SNI filters, OCSP and certificate SSL options need a crt-list folder")
        content = _crt_list(name, sites, certinfo or {})
        crt_list = f"{crtlists['base']}/{name}-{hashlib.sha256(content.encode()).hexdigest()[:10]}.crtlist"
        crtlists["files"][crt_list] = content
        crts = []
        # Binds no longer show the frontend's own certificates, so record them.
        if own and not any((_classify("frontend", lines[i]) or [""])[0] == "certificate" for i in own_pos):
            binds = [i for i in own_pos if (_classify("frontend", lines[i]) or [""])[0] == "bind"]
            at = binds[-1] + 1 if binds else start + 1
            indent = _indent_of(lines, range(start + 1, body_end))
            lines[at:at] = [f"{indent}{CERT_META} {p}" for p in own]
            own_pos = _own_positions(lines, start, body_end + len(own), _blocks(lines, start, body_end + len(own)))
    for i in own_pos:
        c = _classify("frontend", lines[i])
        if c and c[0] == "bind" and c[1]["ssl"] and (c[1]["crts"] != crts or c[1]["crt_list"] != crt_list):
            if not crts and not crt_list:
                raise LiveError("An SSL listen address would be left without a certificate")
            line = lines[i]
            indent = line[:len(line) - len(line.lstrip())]
            lines[i] = indent + _render_item("bind", dict(c[1], crts=crts, crt_list=crt_list, comment=_split_comment(line)[1]))


def _host_names(paths, certinfo, cn, san):
    """Host names from the certificates' CommonName and / or Subject Alternative Names."""
    hosts = []
    for p in paths:
        infos = [v for k, v in certinfo.items() if k == p or (p.endswith("/") and posixpath.dirname(k) == p.rstrip("/"))]
        if not infos:
            raise LiveError(f"Can't read the host names in {p}: HAProxyUI couldn't read that certificate")
        for info in infos:
            if cn and info.get("cn"):
                hosts.append(info["cn"])
            if san:
                hosts += info.get("san") or []
    out = []
    for h in hosts:
        h = _s(h).lower()
        if h and re.fullmatch(r"[a-z0-9*._-]+", h) and h not in out:
            out.append(h)
    return out


def _cert_acl_items(name, hosts):
    """acl lines matching the Host header (without port) against the host names; *.x.com matches by suffix."""
    aname = CERT_ACL_PREFIX + name
    exact = [h for h in hosts if not h.startswith("*.")]
    wild = [h[1:] for h in hosts if h.startswith("*.")]
    items = []
    if exact:
        items.append({"name": aname, "expr": f"{HOST_FETCH} -i {' '.join(exact)}"})
    if wild:
        items.append({"name": aname, "expr": f"{HOST_FETCH} -i -m end {' '.join(wild)}"})
    return items


def _with_cert_acl(cond, aname):
    """AND aname into a condition (into each || term). "unless" conditions are left alone."""
    cond = _s(cond)
    if cond.startswith("unless "):
        return cond
    if cond.startswith("if "):
        cond = cond[3:].strip()
    terms = [t.split() for t in cond.split("||")] if cond else [[]]
    return " || ".join(" ".join(t if aname in t else [aname] + t) for t in terms)


def _toggle_not(cond, names):
    """Negate (or un-negate) the ACLs in `names` wherever cond uses them: pfSense's ACL "Not"."""
    if not cond or not names:
        return cond
    prefix = "unless " if cond.startswith("unless ") else ""
    words = cond[len(prefix):].split()
    out = ["!" + w if w in names else w[1:] if w.startswith("!") and w[1:] in names else w for w in words]
    return prefix + " ".join(out)


def _not_view(model):
    """ACL "Not" flags for the form, and conditions as the form shows them (without the generated !)."""
    nots = (model.pop("acl_not", "") or "").split()
    for a in model.get("acl") or []:
        a["not"] = a["name"] in nots
    for a in model.get("action") or []:
        a["condition"] = _toggle_not(a.get("condition"), nots)
    return model


def _prepare_not(model):
    """Record the ACLs marked Not and write them as !name in the actions' conditions."""
    nots = [_s(a.get("name")) for a in model.get("acl") or [] if a.get("not")]
    model["acl_not"] = " ".join(dict.fromkeys(nots))
    model["acl"] = [{k: v for k, v in a.items() if k != "not"} for a in model.get("acl") or []]
    model["action"] = [dict(a, condition=_toggle_not(_s(a.get("condition")), nots)) for a in model.get("action") or []]
    return model


def _without_cert_acl(cond, aname):
    if not cond or cond.startswith("unless ") or aname not in cond.split():
        return cond
    terms = [[w for w in t.split() if w != aname] for t in cond.split("||")]
    if any(not t for t in terms):   # a term that was only the certificate ACL: always true without it
        return ""
    return " || ".join(" ".join(t) for t in terms)


def _form_view(model):
    """Turn generated parts back into form fields: certificate ACL flags and crt-list settings, ACL Not flags,
    conditions without aclcrt_<name> and the generated !."""
    flags = (model.pop("cert_acl", "") or "").split()
    model["cert_acl_cn"], model["cert_acl_san"] = "cn" in flags, "san" in flags
    model["cert_acl_more_cn"], model["cert_acl_more_san"] = "more-cn" in flags, "more-san" in flags
    model["sni_filter"] = model.pop("cert_sni", "") or ""
    model["ocsp"] = bool(model.pop("cert_ocsp", ""))
    model["ssl_options"] = model.pop("cert_ssl", "") or ""
    aname = CERT_ACL_PREFIX + model["name"]
    for a in model.get("action") or []:
        a["condition"] = _without_cert_acl(a.get("condition"), aname)
    model.pop("certacl", None)
    model.pop("certificate", None)
    return _not_view(model)


def _prepare(kind, model, certinfo, shared_certs=(), own_meta=False):
    """Fill in a frontend / shared frontend's generated parts from its form fields: the binds' crt lists,
    the certificate ACL lines and flags, crt-list settings, ACL Not flags and aclcrt_<name> in the conditions."""
    certs = [_s(p) for p in model.get("certificates") or [] if _s(p)]
    for p in certs:
        if not re.fullmatch(r"[^\s#\[\]]+", p):
            raise LiveError(f"Certificate path can't contain spaces, '#' or brackets: {p!r}")
    cn, san = bool(model.get("cert_acl_cn")), bool(model.get("cert_acl_san"))
    mcn, msan = bool(model.get("cert_acl_more_cn")), bool(model.get("cert_acl_more_san"))
    model["cert_acl"] = " ".join(w for w, on in (("cn", cn), ("san", san), ("more-cn", mcn), ("more-san", msan)) if on)
    sni, ssl_opts = _s(model.get("sni_filter")), _s(model.get("ssl_options"))
    if sni and not re.fullmatch(r"[A-Za-z0-9*.!_ -]+", sni):
        raise LiveError(f"SNI filter: host names separated by spaces, * and ! allowed: {sni!r}")
    if re.search(r"[#\[\]\n]", ssl_opts):
        raise LiveError("Certificate SSL options can't contain '#' or brackets")
    model["cert_sni"], model["cert_ssl"], model["cert_ocsp"] = sni, ssl_opts, "on" if model.get("ocsp") else ""
    if (sni or ssl_opts or model.get("ocsp")) and not certs:
        raise LiveError("Pick a certificate for the SNI filter / OCSP / SSL options")
    _prepare_not(model)
    if cn or san or mcn or msan:
        if not certs:
            raise LiveError("Pick a certificate before adding certificate ACLs")
        if (mcn or msan) and len(certs) < 2:
            raise LiveError("Add an additional certificate, or untick its ACL options")
        hosts = (_host_names(certs[:1], certinfo or {}, cn, san) if cn or san else []) \
            + (_host_names(certs[1:], certinfo or {}, mcn, msan) if mcn or msan else [])
        hosts = list(dict.fromkeys(hosts))
        if not hosts:
            raise LiveError("The certificate has no host names to build an ACL from")
        model["certacl"] = _cert_acl_items(model["name"], hosts)
        for a in model["action"]:
            a["condition"] = _with_cert_acl(a.get("condition"), CERT_ACL_PREFIX + model["name"])
    else:
        model["certacl"] = []
    if kind == "shared" or own_meta:
        model["certificate"] = [{"path": p} for p in certs]
    elif kind == "frontend":
        model["certificate"] = []
    if kind != "shared":
        crts = _dedupe_crts(certs + list(shared_certs))
        binds = [dict(b) for b in model.get("bind") or []]
        if any(b.get("ssl") for b in binds) and not crts:
            raise LiveError("An SSL listen address needs a certificate: pick one under SSL offloading")
        for b in binds:
            b["crts"] = crts if b.get("ssl") else []
        model["bind"] = binds
    return model


def _apply_shared(lines, spans, original_name, model, certinfo=None, crtlists=None):
    # Shared frontend names are unique among shared frontends. A frontend elsewhere may have the same name (handy
    # when turning a frontend into a shared one), just not its own primary: their aclcrt_<name> ACLs would clash.
    taken = set()
    for sp in spans:
        if sp[0] == "frontend":
            taken |= {b[0] for b in _blocks(lines, sp[2], sp[3])}
    old_span, old_blk = (None, None)
    if original_name is not None:
        old_span, old_blk = _find_shared(lines, spans, original_name)
        if old_blk is None:
            raise LiveError(f"shared frontend {original_name} is not in haproxy.cfg (it may have changed meanwhile: refresh)")
        taken.discard(original_name)
    # The primaries' own certificates, read before the shared frontend's certificates change.
    own = {}
    if old_span:
        own[old_span[1]] = _own_certs(lines, old_span[2], old_span[3])
    if model is None:
        del lines[old_blk[2]:old_blk[3] + 1]
        return _resync(lines, own, certinfo, crtlists)
    model = dict(model, name=_s(model.get("name")))
    _prepare("shared", model, certinfo)
    _check("shared", model, taken)
    primary = _s(model.get("primary"))
    target = _find(spans, "frontend", primary)
    if target is None:
        raise LiveError(f"Primary frontend {primary or '(none)'} not found")
    if model["name"] == primary:
        raise LiveError("A shared frontend can't have the same name as its primary frontend")
    own.setdefault(primary, _own_certs(lines, target[2], target[3]))
    _check_acl_names(lines, target[2], target[3], original_name if old_span and old_span[1] == primary else None,
                     model.get("acl") or [])
    desc = _s(model.get("description"))
    marker_text = f"# shared-frontend: {model['name']}" + (f" {desc}" if desc else "")

    if old_blk and old_span[1] == primary:   # edit in place
        _, _, a, b = old_blk
        indent = lines[a][:len(lines[a]) - len(lines[a].lstrip())] or "    "
        positions = list(range(a + 1, b))
        out, head, tail = _plan("shared", lines, positions, model, indent)
        body = head + [l for i in positions for l in out[i]]
        body = _trim(body) + tail
        start_line = lines[a] if lines[a].strip() == marker_text else indent + marker_text
        end_line = indent + f"# end shared-frontend: {model['name']}"
        if SHARED_END.match(lines[b].strip()).group(1) == model["name"]:
            end_line = lines[b]
        lines[a:b + 1] = [start_line] + body + [end_line]
        return _resync(lines, own, certinfo, crtlists)

    if old_blk:   # moving to another primary: remove it first, then add it there
        del lines[old_blk[2]:old_blk[3] + 1]
        spans = _spans(lines)
        target = _find(spans, "frontend", primary)
    _, _, start, body_end = target
    indent = _indent_of(lines, range(start + 1, body_end))
    block = [indent + marker_text] + _render_lines("shared", model, indent) + [indent + f"# end shared-frontend: {model['name']}"]
    # Before the primary's default_backend, else at the end of its body.
    at = body_end
    blocks = _blocks(lines, start, body_end)
    for i in _own_positions(lines, start, body_end, blocks):
        c = _classify("frontend", lines[i])
        if c and c[0] == "default_backend":
            at = i
            break
    lines[at:at] = block
    return _resync(lines, own, certinfo, crtlists)


def _resync(lines, own, certinfo=None, crtlists=None):
    """After a shared frontend changed: point the SSL binds of these primaries ({name: own certificates}) at
    their own plus their shared frontends' certificates."""
    for name, certs in own.items():
        sp = _find(_spans(lines), "frontend", name)
        if sp:
            _sync_binds(lines, sp[2], sp[3], certs, certinfo, crtlists)
    return lines


def apply(cfg, kind, original_name, model, certinfo=None, crtlists=None):
    """New config text with `kind original_name` replaced by `model`.
    original_name None adds a new one; model None deletes it.
    certinfo: {certificate file path: {"cn": ..., "san": [...]}} for certificate ACLs and expanding folders.
    crtlists: {"base": folder for generated crt-lists, "files": {}}; generated crt-list files are added to "files"."""
    if kind not in KINDS:
        raise LiveError("kind must be frontend, backend or shared")
    lines = cfg.split("\n")
    spans = _spans(lines)
    if kind == "shared":
        return "\n".join(_apply_shared(lines, spans, original_name, model, certinfo, crtlists))

    taken = {name for k, name, *_ in spans if k in (kind, "listen")}   # a frontend and a backend may share a name
    target = None
    if original_name is not None:
        target = _find(spans, kind, original_name)
        if target is None:
            raise LiveError(f"{kind} {original_name} is not in haproxy.cfg (it may have changed meanwhile: refresh)")
        taken.discard(original_name)
    if model is not None:
        model = dict(model, name=_s(model.get("name")))
        if kind == "frontend":
            if "certificates" not in model:   # no SSL offloading fields: keep what the binds load
                model["certificates"] = next((b.get("crts") or [] for b in model.get("bind") or [] if b.get("ssl")), [])
            shared = _shared_certs(lines, target[2], target[3]) if target else []
            own_meta = bool(target) and any((_classify("frontend", lines[i]) or [""])[0] == "certificate"
                                            for i in _own_positions(lines, target[2], target[3], _blocks(lines, target[2], target[3])))
            _prepare(kind, model, certinfo, shared, own_meta)
        else:
            _prepare_not(model)
        _check(kind, model, taken)
        if kind == "frontend" and target is not None:
            blocks = _blocks(lines, target[2], target[3])
            names = [_s(a.get("name")) for a in model.get("acl") or []]
            for bname, _, a, b in blocks:
                for i in range(a + 1, b):
                    c = _classify("shared", lines[i])
                    if c and c[0] == "acl" and c[1]["name"] in names:
                        raise LiveError(f"ACL name {c[1]['name']} is already used by shared frontend {bname}: "
                                        "HAProxy would OR them together. Pick another name.")

    if target is None:   # add
        new = [f"{kind} {model['name']}"] + _render_lines(kind, model, "    ")
        same = [sp for sp in spans if sp[0] == kind]
        if same:
            at = same[-1][3]
            lines[at:at] = [""] + new
        elif kind == "frontend" and any(sp[0] == "backend" for sp in spans):
            at = next(sp for sp in spans if sp[0] == "backend")[2]
            lines[at:at] = new + [""]
        else:
            while lines and not lines[-1].strip():
                lines.pop()
            lines += [""] + new + [""]
        return "\n".join(_finish(lines, kind, model, certinfo, crtlists))

    _, _, start, body_end = target
    if model is None:   # delete the header and body, and one blank line that separated it
        cut_end = body_end
        if cut_end < len(lines) and not lines[cut_end].strip():
            cut_end += 1
        elif start > 0 and not lines[start - 1].strip():
            start -= 1
        return "\n".join(lines[:start] + lines[cut_end:])

    header = lines[start]
    code, comment = _split_comment(header)
    words = code.split()
    if len(words) < 2 or words[1] != model["name"]:
        header = " ".join([kind, model["name"]] + words[2:]) + (f" {comment}" if comment else "")
    blocks = _blocks(lines, start, body_end) if kind == "frontend" else []
    own = _own_positions(lines, start, body_end, blocks)
    indent = _indent_of(lines, range(start + 1, body_end))
    out, head, tail = _plan(kind, lines, own, model, indent)
    body = list(head)
    for i in range(start + 1, body_end):
        body += out[i] if i in out else [lines[i]]
    body = _trim(body) + tail
    lines[start:body_end] = [header] + body
    if kind == "backend" and original_name != model["name"]:
        _rename_backend_refs(lines, original_name, model["name"])
    return "\n".join(_finish(lines, kind, model, certinfo, crtlists))


def _finish(lines, kind, model, certinfo, crtlists):
    """After a frontend is written: its SSL binds load its own and its shared frontends' certificates."""
    if kind == "frontend":
        sp = _find(_spans(lines), "frontend", model["name"])
        _sync_binds(lines, sp[2], sp[3], [_s(p) for p in model.get("certificates") or [] if _s(p)], certinfo, crtlists)
    return lines


def references(cfg, backend):
    """Frontends and shared frontends that send traffic to `backend`."""
    p, out = parse(cfg), []
    for fe in p["frontends"]:
        if fe["default_backend"] == backend or any(a["type"] == "use_backend" and a["params"] == backend for a in fe["action"]):
            out.append(fe["name"])
    for sh in p["shared"]:
        if any(a["type"] == "use_backend" and a["params"] == backend for a in sh["action"]):
            out.append(sh["name"] + " (shared)")
    return out
