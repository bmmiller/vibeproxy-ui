"""The IP addresses of the machine HAProxy runs on, and which HAProxy `bind` lines use them.

Read from /proc (the haproxy image has no `ip` tool), inside the HAProxy container for a Docker server
(with network_mode: host that is the VM's own network) or on the host for a systemd server.
"""
import ipaddress
import re
import shlex
import socket
import struct

from . import remote

PROC_CMD = "cat /proc/net/route; echo @@; cat /proc/net/fib_trie; echo @@; cat /proc/net/if_inet6"
# Interfaces Docker creates; listed, but marked as internal rather than LAN.
DOCKER_IFACE = re.compile(r"^(docker\d*|br-[0-9a-f]+|veth.*|vibeproxyui\d*|cni\d*|flannel.*|cali.*|vxlan.*)$")
WILDCARD_V4 = {"", "*", "0.0.0.0"}
WILDCARD_V6 = {"::"}


class NetError(Exception):
    pass


def _host_cmd(server, cmd):
    ctr = (server.get("docker_container") or "").strip()
    return f"docker exec {shlex.quote(ctr)} sh -c {shlex.quote(cmd)}" if ctr else cmd


def network_mode(server):
    """'host', 'bridge', a network name, or '' for a non-Docker server."""
    ctr = (server.get("docker_container") or "").strip()
    if not ctr:
        return ""
    res = remote.run(server, "docker inspect -f '{{.HostConfig.NetworkMode}}' " + shlex.quote(ctr), timeout=15)
    return res.out.strip() if res.ok else ""


def _hex_ip(h):
    return socket.inet_ntoa(struct.pack("<I", int(h, 16)))


def parse_addresses(text):
    """Parse PROC_CMD output into [{ip, family, iface, prefix}]."""
    parts = text.split("@@")
    if len(parts) < 3:
        raise NetError("unexpected output from /proc/net")
    route_txt, trie_txt, v6_txt = parts[0], parts[1], parts[2]

    routes = []  # (network, iface)
    for line in route_txt.splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        try:
            net = ipaddress.ip_network(f"{_hex_ip(f[1])}/{_hex_ip(f[7])}", strict=False)
        except ValueError:
            continue
        if net.prefixlen:
            routes.append((net, f[0]))

    local, last = [], None
    for line in trie_txt.splitlines():
        m = re.search(r"\|--\s+(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            last = m.group(1)
        elif last and "/32 host LOCAL" in line:
            if last not in local:
                local.append(last)
            last = None

    out = []
    for ip in local:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            continue
        best = max((r for r in routes if addr in r[0]), key=lambda r: r[0].prefixlen, default=None)
        out.append({"ip": ip, "family": 4, "iface": best[1] if best else "", "prefix": best[0].prefixlen if best else 32})

    for line in v6_txt.splitlines():
        f = line.split()
        if len(f) < 6 or len(f[0]) != 32:
            continue
        addr = ipaddress.ip_address(":".join(f[0][i:i + 4] for i in range(0, 32, 4)))
        if addr.is_loopback or addr.is_link_local:
            continue
        out.append({"ip": str(addr), "family": 6, "iface": f[5], "prefix": int(f[2], 16)})
    return out


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def parse_binds(cfg):
    """[{section, addr, port}] for every bind address in frontend/listen sections. addr '' = all IPv4."""
    binds, section = [], None
    for raw in cfg.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not raw[:1].isspace():
            f = line.split()
            section = f"{f[0]} {f[1]}" if f[0] in ("frontend", "listen") and len(f) > 1 else None
            continue
        f = line.split()
        if section is None or f[0] != "bind" or len(f) < 2:
            continue
        for spec in f[1].split(","):
            spec = re.sub(r"^(ipv4|ipv6|tcp4|tcp6|tcp|udp|udp4|udp6|quic4|quic6)@", "", spec)
            if "@" in spec or spec.startswith("/"):
                continue  # unix@, abns@, fd@ ...
            m = re.match(r"^\[([^\]]*)\]:(.+)$", spec) or re.match(r"^(.*):([^:]+)$", spec)
            if not m:
                continue
            binds.append({"section": section, "addr": m.group(1), "port": m.group(2)})
    return binds


def summary(server):
    """Addresses with the binds that cover them, plus binds on addresses this host doesn't have."""
    mode = network_mode(server)
    res = remote.run(server, _host_cmd(server, PROC_CMD), timeout=20)
    if not res.ok:
        raise NetError((res.err or res.out).strip() or f"exit {res.code}")
    addrs = parse_addresses(res.out)

    cfg = remote.read_file(server, server.get("config_path") or "")
    binds = parse_binds(cfg.out) if cfg.ok else []

    have = {a["ip"] for a in addrs}
    for a in addrs:
        a["kind"] = "docker" if DOCKER_IFACE.match(a["iface"] or "") else "lan"
        a["binds"] = []
        for b in binds:
            wild = b["addr"] in (WILDCARD_V4 if a["family"] == 4 else WILDCARD_V6)
            # `bind :::443` / `[::]:443` also accepts IPv4 unless v6only is set
            wild = wild or (a["family"] == 4 and b["addr"] in WILDCARD_V6)
            if wild or b["addr"] == a["ip"]:
                a["binds"].append({"section": b["section"], "port": b["port"], "wildcard": wild})
    missing = [b for b in binds if b["addr"] not in WILDCARD_V4 | WILDCARD_V6 and b["addr"] not in have
               and _is_ip(b["addr"])]  # hostnames are skipped
    warning = ""
    if mode and mode != "host":
        warning = (f"The HAProxy container uses the '{mode}' network, so these are the container's own addresses, "
                   "not the VM's. Use network_mode: host to bind the VM's IPs.")
    return {"network_mode": mode, "warning": warning, "addresses": addrs, "missing": missing,
            "config_read": cfg.ok}
