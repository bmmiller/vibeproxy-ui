"""Run commands and move files on managed servers (locally or over SSH)."""
import shlex
import subprocess

import paramiko

LOCAL_HOSTS = {"local", ""}


class CommandResult:
    def __init__(self, code, out, err):
        self.code, self.out, self.err = code, out, err

    @property
    def ok(self):
        return self.code == 0

    def as_dict(self):
        return {"code": self.code, "stdout": self.out, "stderr": self.err, "ok": self.ok}


def _is_local(server):
    return (server.get("host") or "").strip().lower() in LOCAL_HOSTS


def _ssh(server):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = dict(
        hostname=server["host"],
        port=int(server.get("ssh_port") or 22),
        username=server.get("ssh_user") or "root",
        timeout=10,
        banner_timeout=10,
        auth_timeout=10,
    )
    if server.get("ssh_key_path"):
        kwargs["key_filename"] = server["ssh_key_path"]
    if server.get("ssh_password"):
        kwargs["password"] = server["ssh_password"]
    if not server.get("ssh_key_path") and not server.get("ssh_password"):
        kwargs["allow_agent"] = True
        kwargs["look_for_keys"] = True
    client.connect(**kwargs)
    return client


def _wrap(server, cmd):
    if server.get("use_sudo") and not _is_local(server):
        return "sudo -n sh -c " + shlex.quote(cmd)
    return cmd


def run(server, cmd, timeout=60, stdin_data=None):
    """Run a shell command on the server. Never raises; failures come back as code != 0."""
    cmd = _wrap(server, cmd)
    try:
        if _is_local(server):
            p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout, input=stdin_data)
            return CommandResult(p.returncode, p.stdout, p.stderr)
        client = _ssh(server)
        try:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            if stdin_data is not None:
                stdin.write(stdin_data)
                stdin.channel.shutdown_write()
            out = stdout.read().decode(errors="replace")
            err = stderr.read().decode(errors="replace")
            code = stdout.channel.recv_exit_status()
            return CommandResult(code, out, err)
        finally:
            client.close()
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"timed out after {timeout}s")
    except Exception as e:  # network/auth errors etc.
        return CommandResult(255, "", f"{type(e).__name__}: {e}")


def read_file(server, path):
    return run(server, f"cat {shlex.quote(path)}")


def write_file(server, path, content):
    """Write content via stdin so it works with sudo and without SFTP."""
    return run(server, f"cat > {shlex.quote(path)}", stdin_data=content)


# ---- default service commands -------------------------------------------------

def service_cmd(server, action):
    """Return the shell command for start/stop/restart/reload/status/validate."""
    custom = (server.get(f"{action}_cmd") or "").strip()
    if custom:
        return custom.replace("{config}", shlex.quote(server.get("config_path") or ""))
    cfg = shlex.quote(server.get("config_path") or "/usr/local/etc/haproxy/haproxy.cfg")
    ctr = (server.get("docker_container") or "").strip()
    if ctr:
        c = shlex.quote(ctr)
        return {
            "status": "docker inspect -f '{{.State.Status}}' " + c,
            "start": f"docker start {c}",
            "stop": f"docker stop {c}",
            "restart": f"docker restart {c}",
            "reload": f"docker kill -s HUP {c}",   # official image runs master-worker: HUP = graceful reload
            "validate": f"docker exec {c} haproxy -c -f {cfg}",
        }[action]
    svc = shlex.quote(server.get("service_name") or "haproxy")
    if action == "status":
        return f"systemctl is-active {svc}"
    if action == "validate":
        return "haproxy -c -f " + shlex.quote(server.get("config_path") or "/etc/haproxy/haproxy.cfg")
    return f"systemctl {action} {svc}"
