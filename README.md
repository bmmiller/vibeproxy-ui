# VibeProxyUI

A free, self-hosted web panel for HAProxy, in the spirit of Roxy-WI. It runs as a Docker container
next to the official [`haproxy`](https://hub.docker.com/_/haproxy/) image. It can also manage HAProxy on
other machines over SSH (systemd).

| Feature | What it does |
|---|---|
| **Dashboard and live stats** | Every frontend, backend and server, with status, sessions, rates, traffic, 5xx and errors |
| **Metrics** | Scrapes stats every 15 s into PostgreSQL (kept 7 days by default) and draws charts. Also exposes `/metrics` for **Prometheus/Grafana** |
| **Backend checker** | Watches each backend server's state (UP / DOWN / MAINT / DRAIN). Logs every change and alerts on it |
| **Auto start** | Watchdog that starts HAProxy again if it stops, with retry limits and a cool-down |
| **Let's Encrypt / ACME** | Issues certificates with certbot (HTTP-01 through HAProxy, or Cloudflare DNS-01 for wildcards), installs them in HAProxy **live through the Runtime API (no reload)**, and renews automatically. Works with any ACME CA (Let's Encrypt, ZeroSSL/Google with EAB, step-ca, ...) |
| **Config editor** | Edit `haproxy.cfg` → upload to a temp file → validate with `haproxy -c` → back up → install → reload. Restore from backups |
| **Live backend editing** | Add, remove and re-weight servers, change their address, drain or put them in maintenance, all live through the HAProxy Runtime API with no reload. Each change is also written to `haproxy.cfg` (checked with `haproxy -c` first) |
| **State survives reloads** | Drain / maint / weight / address changes are saved to HAProxy's `server-state-file` before every reload, restart or stop |
| **Alerts** | Slack, Telegram, any JSON webhook (ntfy, n8n, …), email |

![Dashboard](docs/screenshots/dashboard.png)

## Screenshots

| | |
|---|---|
| **Live stats**: every frontend, backend and server, with drain / maint buttons<br>![Live stats](docs/screenshots/live-stats.png) | **Metrics**: sessions, request rate, traffic, response codes, errors, response time<br>![Metrics](docs/screenshots/metrics.png) |
| **Config editor**: validate, save, reload, restore backups<br>![Config editor](docs/screenshots/config-editor.png) | **Certificates**: Let's Encrypt / ACME, issued, deployed and renewed automatically<br>![Certificates](docs/screenshots/certificates.png) |
| **Events**: backend state changes, auto start, config and certificate history<br>![Events](docs/screenshots/events.png) | |

The screenshots come from the bundled demo stack, with generated traffic and a simulated backend outage.
The certificate was issued by [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA.

## Quick start (Docker)

```bash
cp .env.example .env        # set POSTGRES_PASSWORD (required) and VIBEPROXYUI_ADMIN_PASSWORD (optional)
docker compose up -d --build
docker compose logs vibeproxyui | grep password     # only if you left VIBEPROXYUI_ADMIN_PASSWORD blank
```

Open **http://localhost:8080** and sign in as `admin`.

The compose file starts:

* `postgres`: PostgreSQL 17, which holds all VibeProxyUI data: servers, metrics, events, certificates, settings
  and users. It isn't published to the host.
* `vibeproxyui`: the panel (port 8080).
* `haproxy`: `haproxy:lts` on ports 80, 443 and 8404 (stats page). VibeProxyUI registers it automatically on first run.
* `web1`, `web2`: demo backends. Delete them and edit `haproxy/haproxy.cfg` to use your real servers.

### How the containers are wired

```
            ./haproxy/  (haproxy.cfg + certs/)   ← bind-mounted into BOTH containers at /usr/local/etc/haproxy
                 │
 ┌───────────────┴──────────┐      docker.sock       ┌──────────────────────┐
 │ vibeproxyui              │ ─────────────────────▶ │ haproxy (official)   │
 │  • writes config / certs │  start/stop/restart,   │  :80 :443 :8404      │
 │  • docker exec haproxy -c│  reload = kill -s HUP  │  runtime API :9999   │
 │  • runtime API :9999 ◀───┼────────────────────────┤  (compose net only)  │
 │  • ACME challenge answers◀─── /.well-known/acme-challenge/ forwarded ────┤
 └──────────────────────────┘                        └──────────────────────┘
```

* Mount the **directory** `./haproxy`, not just the file. Config saves and certificate installs replace files with a rename.
* HAProxy is reloaded with `SIGHUP`. The image runs in master-worker mode, so the reload is graceful.
  If the new config fails to load, the old worker keeps serving traffic.
* **Security:** mounting `/var/run/docker.sock` gives VibeProxyUI root-level control of the Docker host.
  Don't expose port 8080 to the internet. Keep it behind a VPN or firewall, or put it behind HAProxy
  with an IP allow-list. Never publish port 9999 (the runtime API).

## Data on NFS

All persistent data lives in three places. `docker-compose.nfs.yml` moves all of them to an NFS export:

| Folder on the export | Mounted in | Holds |
|---|---|---|
| `postgres/` | `postgres` | the PostgreSQL database |
| `vibeproxyui/` | `vibeproxyui` at `/data` | ACME account, certbot lineage, challenge files |
| `haproxy/` | `vibeproxyui` **and** `haproxy` at `/usr/local/etc/haproxy` | `haproxy.cfg`, `certs/`, `server-state`, config backups |

1. On the NFS server, create the folders and copy in the starter config:
   ```bash
   mkdir -p /export/vibeproxyui/{postgres,vibeproxyui,haproxy}
   cp haproxy/haproxy.cfg /export/vibeproxyui/haproxy/
   chown 999:999 /export/vibeproxyui/postgres          # the postgres image runs as uid 999
   ```
2. Export it to the Docker host with `rw,sync,no_subtree_check,no_root_squash`. VibeProxyUI runs as root and has to
   write config and certificate files. With `root_squash` those writes fail, unless you squash to a user that owns
   `vibeproxyui/` and `haproxy/`.
3. In `.env`, set `NFS_SERVER` and `NFS_EXPORT`, then start:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.nfs.yml up -d --build
   ```

Docker mounts the export itself with its `local` volume driver (NFSv4.1, `hard`), so the host needs no `/etc/fstab`
entry, only NFS client support (`nfs-common` or `nfs-utils`). Keep the `hard` mount option. A `soft` mount can hand
PostgreSQL an I/O error that corrupts the database. Run only **one** PostgreSQL container against `postgres/`.

To use an external PostgreSQL instead of the bundled one, set `DATABASE_URL`
(`postgresql://user:pass@host:5432/db`) or `PGHOST` / `PGUSER` / `PGPASSWORD` / `PGDATABASE` on `vibeproxyui`,
and remove the `postgres` service.

## Live changes through the Runtime API

VibeProxyUI changes as much as it can through the HAProxy Runtime API, so most changes need no reload:

| Change | How |
|---|---|
| Drain / maint / ready | `set server … state …`, then server state saved |
| Add a server | `add server`, `enable health`, `enable server`, then the `server` line is added to `haproxy.cfg` |
| Weight / address | `set server … weight`, `set server … addr`, then the `server` line is updated in `haproxy.cfg` |
| Remove a server | maint, `shutdown sessions`, `del server`, then the `server` line is removed from `haproxy.cfg` |
| Certificate issue / renew | `new ssl cert`, `set ssl cert`, `commit ssl cert`, `add ssl crt-list` |
| Anything else in the Config tab | validate, then reload (server state is saved first) |

For a backend change, the updated `haproxy.cfg` is validated before anything is applied. If HAProxy refuses the
runtime command, the file is left unchanged. Live editing needs a `socket:` stats source (a runtime API socket with
`level admin`). To keep server state across reloads, `haproxy.cfg` needs these two lines, which the bundled config
already has:

```
global
    server-state-file /usr/local/etc/haproxy/server-state
defaults
    load-server-state-from-file global
```

## Let's Encrypt / ACME

1. Point your domain's DNS at the HAProxy host. Make sure ports 80 and 443 are reachable from the internet.
2. **Certificates → New certificate**: enter a name and the domains, then pick the CA (`letsencrypt`, or `letsencrypt-staging` while you test).
   Accept the CA's terms, then click **Issue**.
3. VibeProxyUI runs certbot, which answers the HTTP-01 challenge. The bundled `haproxy.cfg` forwards
   `/.well-known/acme-challenge/` to VibeProxyUI. VibeProxyUI then writes `certs/<name>.pem` (full chain + key),
   gives it to the container's `haproxy` user, and loads it into HAProxy live through the Runtime API.
   If that isn't possible (no runtime socket, or the cert folder isn't used by a `bind`), it validates and reloads instead.
4. The **Cert renewal** service renews certificates when they have fewer than 30 days left. Failures send an alert
   and retry every 6 hours. Prometheus gets `vibeproxyui_certificate_expiry_timestamp_seconds`.

HAProxy loads every `.pem` in `certs/` and picks one by SNI (`bind *:443 ssl crt /usr/local/etc/haproxy/certs/`).
On first start, VibeProxyUI puts a self-signed `00-default.pem` there because HAProxy won't start with an empty folder.
Once your certificate works, uncomment the HTTPS redirect line in `haproxy.cfg`.

* **Wildcards** (`*.example.com`) need **DNS-01 via Cloudflare**. Use an API token with *Zone → DNS → Edit*.
* **Other CAs**: choose `zerossl`, `google` or `buypass`, or enter a custom ACME directory URL (step-ca, an internal CA).
  Fill in the EAB key ID and HMAC key if the CA requires them.
* Certificate records live in PostgreSQL. The ACME account and certbot's lineage are files in the `vibeproxyui-data`
  volume (`/data/letsencrypt`).

## Prometheus / Grafana

```yaml
scrape_configs:
  - job_name: vibeproxyui
    static_configs: [{ targets: ["vibeproxyui:8080"] }]
    # if you set a token under Settings:
    # authorization: { credentials: "<token>" }
```

Metrics: `vibeproxyui_stats_up`, `vibeproxyui_service_running`, `vibeproxyui_server_up{proxy,sv,status}`,
`vibeproxyui_current_sessions`, `vibeproxyui_request_rate`, `vibeproxyui_bytes_in_total` / `_out_total`,
`vibeproxyui_http_responses_total{code}`, `vibeproxyui_response_time_ms`, `vibeproxyui_connection_errors_total`,
`vibeproxyui_check_failures_total`, `vibeproxyui_certificate_expiry_timestamp_seconds`.

## Managing other HAProxy hosts

Under **Servers → Add server**, set **Host** to the machine's IP and add SSH details (key path or password,
optional `sudo -n`). Leave *Docker container* blank to use `systemctl`, or fill it in if HAProxy runs in Docker on that host.
For the stats source, use the HTTP stats page (`http://10.0.0.5:8404/stats`) or the runtime socket
(`socket:/run/haproxy/admin.sock`, which needs `socat` on that host). Every command can be overridden per server.
Mount SSH keys into the container, for example `- ./keys:/keys:ro`.

For HTTP-01 certificates on a remote HAProxy, forward `/.well-known/acme-challenge/` from that HAProxy to VibeProxyUI's
address on port 8080. The certificate is copied over SSH.

## Configuration

| Env var | Default | |
|---|---|---|
| `POSTGRES_PASSWORD` | **required** (in `.env`) | password for the bundled PostgreSQL |
| `VIBEPROXYUI_ADMIN_PASSWORD` | random, printed once | initial `admin` password |
| `VIBEPROXYUI_PORT` | `8080` | |
| `DATABASE_URL` | | `postgresql://user:pass@host:5432/db`. If unset, the libpq variables `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE` are used (the compose file sets these) |
| `VIBEPROXYUI_DB_POOL` | `10` | max database connections |
| `VIBEPROXYUI_DATA_DIR` | `/data` | ACME/certbot files |
| `VIBEPROXYUI_SECRET` | generated | session signing key |
| `VIBEPROXYUI_DEFAULT_CERT_DIR` | `/usr/local/etc/haproxy/certs` | where the fallback cert is created |
| `VIBEPROXYUI_AUTOSTART_GRACE` | `60` | seconds after start before the watchdog acts |
| `VIBEPROXYUI_SEED_*` | | registers one server on first run (see compose file) |

Intervals, retention, alert channels and service on/off switches are under **Settings** in the UI.

## Running without Docker

```bash
pip install -r requirements.txt
DATABASE_URL=postgresql://vibeproxyui:secret@localhost:5432/vibeproxyui python -m vibeproxyui
```

## License

MIT, see [LICENSE](LICENSE).
