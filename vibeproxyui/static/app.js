"use strict";
// VibeProxyUI front end: plain JS, no build step, no external requests.

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const view = $("#view");
let refreshTimer = null;
let routeToken = 0;

// ------------------------------------------------------------------ api ----
async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined) { init.body = JSON.stringify(opts.body); init.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, init);
  if (r.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Not logged in"); }
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(data?.detail || `HTTP ${r.status}`);
  return data;
}

function toast(msg, kind = "") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`; el.textContent = msg;
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), kind === "err" ? 8000 : 4000);
}

async function busy(btn, fn) {
  btn.disabled = true;
  try { return await fn(); } catch (e) { toast(e.message, "err"); } finally { btn.disabled = false; }
}

// --------------------------------------------------------------- format ----
const fmtNum = (n) => n == null ? "–" : n >= 1e9 ? (n / 1e9).toFixed(1) + "G" : n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? (n / 1e3).toFixed(1) + "k" : String(Math.round(n * 100) / 100);
const fmtBytes = (n) => { if (n == null) return "–"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const fmtBits = (n) => { const u = ["b/s", "kb/s", "Mb/s", "Gb/s"]; let i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "–";
const ago = (ts) => { if (!ts) return "–"; const s = Math.max(0, Date.now() / 1000 - ts); return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`; };
const statusWord = (s) => { s = (s || "").toUpperCase(); if (s.includes("MAINT")) return "MAINT"; return (s.split(" ")[0] || "?"); };

// ---------------------------------------------------------------- auth ----
function showLogin() {
  clearInterval(refreshTimer);
  $("#app").classList.add("hidden"); $("#login").classList.remove("hidden");
  $("#login-form [name=password]").focus();
}

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    await api("/api/login", { method: "POST", body: { username: f.get("username"), password: f.get("password") } });
    $("#login-error").textContent = ""; e.target.reset(); boot();
  } catch (err) { $("#login-error").textContent = err.message; }
});

$("#logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST" }); showLogin(); });

async function boot() {
  try {
    const me = await api("/api/me"); $("#whoami").textContent = me.username;
    $("#version").textContent = me.version;
    $("#version").title = me.version === "dev" ? "Built from source" : "GitHub release " + me.version;
  } catch { return; }
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  route();
  refreshServices();
  if (!boot.started) { boot.started = true; setInterval(refreshServices, 10000); }
}

async function refreshServices() {
  try {
    const st = await api("/api/services");
    const names = { metrics: "Metrics collector", checker: "Backend checker", autostart: "Auto start", acme: "Cert renewal" };
    $("#svc-list").innerHTML = Object.entries(names).map(([k, label]) => {
      const s = st[k]; const cls = !s.enabled ? "" : s.last_error ? "red" : s.last_run ? "green" : "amber";
      const title = !s.enabled ? "disabled" : s.last_error ? s.last_error : s.last_run ? `last run ${ago(s.last_run)} (${s.last_duration}s)` : "starting";
      return `<div title="${esc(title)}"><span class="dot ${cls}"></span>${label}</div>`;
    }).join("");
  } catch { /* ignore */ }
}

// --------------------------------------------------------------- router ----
window.addEventListener("hashchange", route);

function route() {
  clearInterval(refreshTimer);
  const token = ++routeToken;
  const parts = location.hash.replace(/^#\/?/, "").split("/").filter(Boolean);
  const page = parts[0] || "dashboard";
  $$("nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === (page === "server" ? "servers" : page)));
  const pages = { dashboard: pageDashboard, servers: pageServers, server: pageServer, certificates: pageCerts, events: pageEvents, settings: pageSettings };
  (pages[page] || pageDashboard)(parts.slice(1), token);
}

function every(ms, fn, token) {
  refreshTimer = setInterval(() => { if (token === routeToken) fn(); else clearInterval(refreshTimer); }, ms);
}

// ------------------------------------------------------------ dashboard ----
async function pageDashboard(_, token) {
  view.innerHTML = `
    <div class="page-head"><div><h1>Dashboard</h1><div class="muted">All HAProxy instances at a glance</div></div>
      <button class="btn primary" id="add">+ Add server</button></div>
    <div id="cards" class="grid cards"></div>
    <div class="card" style="margin-top:20px"><h2>Recent events</h2><div id="recent"></div></div>`;
  $("#add").onclick = () => serverForm();
  const load = async () => {
    const [ov, ev] = await Promise.all([api("/api/overview"), api("/api/events?limit=12")]);
    if (token !== routeToken) return;
    $("#cards").innerHTML = ov.servers.length ? ov.servers.map(serverCard).join("") :
      `<div class="card empty">No servers yet. Add your first HAProxy instance to start collecting metrics.</div>`;
    $$(".server-card").forEach((c) => c.onclick = () => location.hash = `#/server/${c.dataset.id}`);
    $("#recent").innerHTML = eventsTable(ev, true);
  };
  await load().catch((e) => toast(e.message, "err"));
  every(10000, load, token);
}

function serverCard(o) {
  const s = o.server, m = o.summary;
  let state = ["green", "Healthy"];
  if (o.service_down_since) state = ["red", "Service down"];
  else if (o.error) state = ["red", "Stats unreachable"];
  else if (m && m.servers_down) state = ["amber", `${m.servers_down} server(s) down`];
  else if (!m) state = ["", "No data"];
  const flag = (on, label) => `<span class="pill ${on ? "on" : ""}"><span class="dot ${on ? "green" : ""}"></span>${label}</span>`;
  return `<div class="card server-card" data-id="${s.id}">
    <div class="top"><div><div class="name">${esc(s.name)}</div>
      <div class="muted mono">${esc(s.docker_container ? "docker: " + s.docker_container : s.host)}</div></div>
      <span class="pill on"><span class="dot ${state[0]}"></span>${esc(state[1])}</span></div>
    <div class="kpis">
      <div class="kpi"><div class="v">${m ? fmtNum(m.sessions) : "–"}</div><div class="l">Sessions</div></div>
      <div class="kpi"><div class="v">${m ? fmtNum(m.req_rate) : "–"}</div><div class="l">Req/s</div></div>
      <div class="kpi"><div class="v">${m ? `${m.servers_up}/${m.servers_total}` : "–"}</div><div class="l">Servers up</div></div>
      <div class="kpi"><div class="v">${m ? m.backends : "–"}</div><div class="l">Backends</div></div>
    </div>
    ${o.error ? `<div class="error mono" style="margin-top:10px">${esc(o.error)}</div>` : ""}
    <div class="flags">${flag(s.metrics_enabled, "Metrics")}${flag(s.checker_enabled, "Checker")}${flag(s.autostart_enabled, "Auto start")}</div>
  </div>`;
}

// -------------------------------------------------------------- servers ----
async function pageServers(_, token) {
  view.innerHTML = `<div class="page-head"><div><h1>Servers</h1><div class="muted">HAProxy instances managed by VibeProxyUI</div></div>
    <button class="btn primary" id="add">+ Add server</button></div><div class="card table-wrap" id="list"></div>`;
  $("#add").onclick = () => serverForm();
  const servers = await api("/api/servers");
  if (token !== routeToken) return;
  $("#list").innerHTML = servers.length ? `<table><thead><tr><th>Name</th><th>Managed as</th><th>Stats source</th><th>Metrics</th><th>Checker</th><th>Auto start</th><th></th></tr></thead><tbody>
    ${servers.map((s) => `<tr><td><a href="#/server/${s.id}">${esc(s.name)}</a></td>
      <td class="mono">${esc(s.docker_container ? "docker: " + s.docker_container : (s.host === "local" ? "local: " : "ssh: ") + (s.host === "local" ? s.service_name : `${s.ssh_user}@${s.host}`))}</td>
      <td class="mono">${esc(s.stats_url || "–")}</td>
      <td>${s.metrics_enabled ? "✓" : "–"}</td><td>${s.checker_enabled ? "✓" : "–"}</td><td>${s.autostart_enabled ? "✓" : "–"}</td>
      <td class="num"><button class="btn small" data-test="${s.id}">Test</button> <button class="btn small" data-edit="${s.id}">Edit</button></td></tr>`).join("")}
    </tbody></table>` : `<div class="empty">No servers yet.</div>`;
  $$("[data-edit]").forEach((b) => b.onclick = () => serverForm(servers.find((s) => s.id == b.dataset.edit)));
  $$("[data-test]").forEach((b) => b.onclick = () => busy(b, () => testServer(b.dataset.test)));
}

async function testServer(id) {
  const r = await api(`/api/servers/${id}/test`, { method: "POST" });
  const svc = r.service, st = r.stats;
  toast(`Service check: ${svc.ok ? "OK" : "failed"} — ${(svc.stdout || svc.stderr || "").trim().slice(0, 160)}\n` +
        `Stats: ${st.ok ? `OK (${st.rows} rows)` : st.error}`, svc.ok && st.ok ? "ok" : "err");
}

function serverForm(s) {
  const isNew = !s;
  s = s || { host: "local", ssh_port: 22, ssh_user: "root", service_name: "haproxy", docker_container: "",
    config_path: "/usr/local/etc/haproxy/haproxy.cfg", metrics_enabled: 1, checker_enabled: 1, autostart_enabled: 0 };
  const inp = (name, label, opts = {}) => `<label class="${opts.full ? "full" : ""}">${label}
    <input name="${name}" type="${opts.type || "text"}" value="${opts.secret ? "" : esc(s[name] ?? "")}" placeholder="${esc(opts.ph || "")}">
    ${opts.hint ? `<span class="hint">${opts.hint}</span>` : ""}</label>`;
  const chk = (name, label) => `<label class="check"><input type="checkbox" name="${name}" ${s[name] ? "checked" : ""}>${label}</label>`;
  openModal(`<h2>${isNew ? "Add server" : "Edit " + esc(s.name)}</h2>
  <form id="srv-form" class="grid" style="gap:14px">
    <div class="form-grid">
      ${inp("name", "Name", { ph: "edge-lb-1" })}
      ${inp("host", "Host", { ph: "local or 10.0.0.5", hint: "<b>local</b> = commands run inside the VibeProxyUI container/machine; anything else = SSH" })}
    </div>
    <fieldset><legend>How HAProxy runs</legend><div class="form-grid">
      ${inp("docker_container", "Docker container", { ph: "haproxy", hint: "Set this for the official haproxy image. Leave blank for systemd." })}
      ${inp("service_name", "systemd service", { ph: "haproxy" })}
      ${inp("config_path", "Config path", { full: true, hint: "Docker: the path inside both containers (shared volume)" })}
    </div></fieldset>
    <fieldset><legend>Stats source (metrics + checker)</legend><div class="form-grid">
      ${inp("stats_url", "Stats URL or runtime socket", { full: true, ph: "http://haproxy:8404/stats   or   socket:haproxy:9999   or   socket:/run/haproxy/admin.sock", hint: "A <b>socket:</b> source also enables drain / maintenance buttons." })}
      ${inp("stats_user", "Stats user")}
      ${inp("stats_password", "Stats password", { type: "password", secret: true, ph: s.has_stats_password ? "•••••• (unchanged)" : "" })}
    </div></fieldset>
    <fieldset><legend>SSH (remote hosts only)</legend><div class="form-grid">
      ${inp("ssh_user", "User")}${inp("ssh_port", "Port", { type: "number" })}
      ${inp("ssh_key_path", "Private key path", { ph: "/keys/id_ed25519" })}
      ${inp("ssh_password", "Password", { type: "password", secret: true, ph: s.has_ssh_password ? "•••••• (unchanged)" : "" })}
      <div class="full">${chk("use_sudo", "Run commands with sudo -n")}</div>
    </div></fieldset>
    <fieldset><legend>Services</legend><div class="row" style="gap:22px">
      ${chk("metrics_enabled", "Collect metrics")}${chk("checker_enabled", "Backend checker + alerts")}${chk("autostart_enabled", "Auto start if down")}
    </div></fieldset>
    <details><summary class="muted" style="cursor:pointer">Custom commands (optional overrides)</summary>
      <div class="form-grid" style="margin-top:12px">
        ${["status", "start", "stop", "restart", "reload", "validate"].map((a) => inp(`${a}_cmd`, a, { ph: "default" })).join("")}
        <div class="hint full">Use <span class="mono">{config}</span> for the config path. A status command must exit 0 when HAProxy is running.</div>
      </div></details>
  </form>
  <div class="modal-actions">${isNew ? "" : `<button class="btn danger" id="del" style="margin-right:auto">Delete</button>`}
    <button class="btn" id="cancel">Cancel</button><button class="btn primary" id="save">${isNew ? "Add server" : "Save"}</button></div>`);
  $("#cancel").onclick = closeModal;
  if (!isNew) $("#del").onclick = async () => {
    if (!confirm(`Delete ${s.name}? Its metrics history is removed too.`)) return;
    await api(`/api/servers/${s.id}`, { method: "DELETE" }); closeModal(); toast("Server deleted"); location.hash = "#/servers"; route();
  };
  $("#save").onclick = (e) => busy(e.target, async () => {
    const body = {};
    $$("#srv-form input").forEach((i) => body[i.name] = i.type === "checkbox" ? i.checked : i.value);
    const saved = await api(isNew ? "/api/servers" : `/api/servers/${s.id}`, { method: isNew ? "POST" : "PUT", body });
    closeModal(); toast(isNew ? "Server added" : "Saved", "ok");
    if (isNew) location.hash = `#/server/${saved.id}`; else route();
  });
}

function openModal(html) { $("#modal-box").innerHTML = html; $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); $("#modal-box").innerHTML = ""; }
$("#modal").addEventListener("mousedown", (e) => { if (e.target.id === "modal") closeModal(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

// --------------------------------------------------------- server detail ----
async function pageServer(parts, token) {
  const id = parts[0], tab = parts[1] || "stats";
  let s;
  try { s = (await api("/api/servers")).find((x) => x.id == id); } catch (e) { return toast(e.message, "err"); }
  if (!s) { view.innerHTML = `<div class="empty">Server not found.</div>`; return; }
  const tabs = { stats: "Live stats", sections: "Frontends & backends", metrics: "Metrics", network: "Network", config: "Config", events: "Events" };
  view.innerHTML = `<div class="page-head"><div><h1>${esc(s.name)}</h1>
      <div class="muted mono">${esc(s.docker_container ? "docker container " + s.docker_container : s.host === "local" ? "local " + s.service_name : s.ssh_user + "@" + s.host)} · ${esc(s.config_path)}</div></div>
    <div class="row"><span id="svc-state" class="pill"><span class="dot"></span>checking…</span>
      ${["reload", "restart", "start", "stop"].map((a) => `<button class="btn small ${a === "stop" ? "danger" : ""}" data-act="${a}">${a[0].toUpperCase() + a.slice(1)}</button>`).join("")}
      <button class="btn small" id="edit">Edit</button></div></div>
    <div class="tabs">${Object.entries(tabs).map(([k, v]) => `<a href="#/server/${id}/${k}" class="${k === tab ? "active" : ""}">${v}</a>`).join("")}</div>
    <div id="tab"></div>`;
  $("#edit").onclick = () => serverForm(s);
  const checkSvc = async () => {
    try {
      const r = await api(`/api/servers/${id}/action/status`, { method: "POST" });
      const out = (r.stdout || "").trim(); const up = r.ok && !["inactive", "failed", "exited", "dead", "created", "false"].includes(out);
      $("#svc-state").innerHTML = `<span class="dot ${up ? "green" : "red"}"></span>${esc(up ? "running" : (out || "not running"))}`;
      $("#svc-state").title = r.stderr || r.command;
    } catch { /* ignore */ }
  };
  checkSvc();
  $$("[data-act]").forEach((b) => b.onclick = () => {
    const a = b.dataset.act;
    if ((a === "stop" || a === "restart") && !confirm(`${a} HAProxy on ${s.name}?` + (a === "stop" && s.autostart_enabled ? "\n\nAuto start is on for this server and will start it again." : ""))) return;
    busy(b, async () => {
      const r = await api(`/api/servers/${id}/action/${a}`, { method: "POST" });
      toast((r.ok ? `${a}: OK` : `${a} failed: ${(r.stderr || r.stdout).trim()}`) + (r.state ? `
${r.state}` : ""), r.ok ? "ok" : "err");
      setTimeout(checkSvc, 1500);
    });
  });
  ({ stats: tabStats, sections: tabSections, metrics: tabMetrics, network: tabNetwork, config: tabConfig, events: tabEvents }[tab] || tabStats)(s, token, parts.slice(2));
}

// Live stats, laid out like pfSense's HAProxy widget: one block per backend with its servers under it
// (sessions and a status icon each) and, from the runtime API, the client connections on each server.
const statsPrefs = JSON.parse(localStorage.getItem("statsPrefs") || '{"clients":true,"details":false}');

function statusIcon(r) {
  const s = (r.status || "").toUpperCase();
  const [cls, glyph] = s === "NO CHECK" ? ["nocheck", "✓"] : s.startsWith("UP") && s.includes("/") ? ["warn", "✓"]
    : s.startsWith("UP") || s === "OPEN" ? ["up", "✓"] : s.startsWith("DOWN") || s === "STOP" ? ["down", "✕"]
    : s.includes("MAINT") ? ["maint", "⏸"] : s.startsWith("DRAIN") || s.startsWith("NOLB") ? ["warn", "↓"] : ["unk", "?"];
  const tip = [r.status, r.check_status && `check ${r.check_status}`].filter(Boolean).join(" · ");
  return `<span class="si ${cls}" title="${esc(tip)}">${glyph}</span>`;
}

function statsDetails(r) {
  const bits = [r.addr && r.addr, r.weight != null && !["FRONTEND", "BACKEND"].includes(r.svname) && `weight ${r.weight}`,
    r.check_status && `check ${r.check_status}`, `total ${fmtNum(r.stot)}`, r.req_rate != null && `${r.req_rate} req/s`,
    `in ${fmtBytes(r.bin)}`, `out ${fmtBytes(r.bout)}`, r.hrsp_5xx && `5xx ${fmtNum(r.hrsp_5xx)}`,
    (r.econ || r.eresp) && `errors ${fmtNum((r.econ || 0) + (r.eresp || 0))}`, r.changed_at && `changed ${ago(r.changed_at)}`];
  return bits.filter(Boolean).map(esc).join(" · ");
}

async function tabStats(s, token) {
  $("#tab").innerHTML = `<div class="stats-head">
      <div id="sum" class="row" style="gap:14px"></div>
      <div class="row" style="gap:14px;margin-left:auto">
        <label class="check"><input type="checkbox" id="st-clients" ${statsPrefs.clients ? "checked" : ""}>Clients</label>
        <label class="check"><input type="checkbox" id="st-details" ${statsPrefs.details ? "checked" : ""}>Details</label>
        <span class="muted" id="upd"></span></div></div>
    <div id="tbl"></div>`;
  let d = null;
  const sessCell = (cur, lim) => `${fmtNum(cur ?? 0)}${lim ? ` <span class="muted">/ ${fmtNum(lim)}</span>` : ""}`;

  const render = () => {
    if (!d) return;
    $("#upd").textContent = d.ts ? `updated ${ago(d.ts)}` : "";
    if (d.error) { $("#tbl").innerHTML = `<div class="card error mono">${esc(d.error)}</div>`; return; }
    const m = d.summary || {};
    const down = m.servers_down || 0, maint = m.servers_maint || 0;
    $("#sum").innerHTML = `<span><b>${m.servers_up ?? 0}/${m.servers_total ?? 0}</b> <span class="muted">servers up</span></span>`
      + (down ? `<span class="lvl-critical"><b>${down}</b> down</span>` : "")
      + (maint ? `<span class="lvl-warning"><b>${maint}</b> in maintenance / drain</span>` : "")
      + `<span><b>${fmtNum(m.sessions ?? 0)}</b> <span class="muted">sessions</span></span>`
      + `<span><b>${m.req_rate ?? 0}</b> <span class="muted">req/s</span></span>`;

    const rt = d.runtime_enabled, details = statsPrefs.details;
    const fronts = d.rows.filter((r) => r.svname === "FRONTEND");
    const backends = d.rows.filter((r) => r.svname === "BACKEND");
    const servers = (px) => d.rows.filter((r) => r.proxy === px && !["FRONTEND", "BACKEND"].includes(r.svname));
    const clients = {};
    if (statsPrefs.clients) (d.sessions || []).forEach((c) => (clients[`${c.be}/${c.srv}`] ||= []).push(c));
    const detailRow = (r, cls = "") => details ? `<tr class="st-detail ${cls}"><td colspan="4">${statsDetails(r)}</td></tr>` : "";
    const open = $$("#tbl details[open]").map((x) => x.dataset.key);   // keep an open action menu open across refreshes

    let html = `<div class="stats-cols">`;
    if (fronts.length) {
      html += `<div class="sblock"><table class="stbl"><thead><tr><th>Frontends</th><th class="num">Sessions</th><th class="c">Status</th><th></th></tr></thead><tbody>`
        + fronts.map((r) => `<tr class="st-px"><td>${esc(r.proxy)}</td><td class="num">${sessCell(r.scur, r.slim)}</td><td class="c">${statusIcon(r)}</td><td></td></tr>${detailRow(r)}`).join("")
        + `</tbody></table></div>`;
    }
    for (const b of backends) {
      const srvs = servers(b.proxy);
      html += `<div class="sblock"><table class="stbl"><thead><tr><th>Backend / servers</th><th class="num">Sessions</th><th class="c">Status</th><th></th></tr></thead><tbody>
        <tr class="st-px"><td>${esc(b.proxy)}</td><td class="num">${sessCell(b.scur, b.slim)}</td><td class="c">${statusIcon(b)}</td>
          <td class="num">${rt ? `<button class="icon-btn" data-addsrv="${esc(b.proxy)}" title="Add a server to ${esc(b.proxy)}">+</button>` : ""}</td></tr>${detailRow(b)}`;
      for (const r of srvs) {
        const st = (r.status || "").toUpperCase(), inMaint = st.includes("MAINT"), key = `${r.proxy}/${r.svname}`;
        const cl = clients[key] || [];
        html += `<tr class="st-srv"><td title="${esc(r.addr || "")}">${esc(r.svname)}</td>
          <td class="num">${st === "NO CHECK" ? `<span class="nocheck-txt">no check</span>` : fmtNum(r.scur ?? 0)}</td>
          <td class="c">${statusIcon(r)}</td>
          <td class="num st-act">${rt ? `<button class="icon-btn ${inMaint ? "go" : "stop"}" data-rt="${inMaint ? "ready" : "maint"}" data-px="${esc(r.proxy)}" data-sv="${esc(r.svname)}"
              title="${inMaint ? "Take out of maintenance (ready)" : "Put in maintenance"}">${inMaint ? "▶" : "■"}</button><details class="act-menu" data-key="${esc(key)}" ${open.includes(key) ? "open" : ""}>
              <summary class="icon-btn" title="More actions">⋯</summary><div class="menu">
                ${["ready", "drain", "maint"].map((x) => `<button data-rt="${x}" data-px="${esc(r.proxy)}" data-sv="${esc(r.svname)}">${{ ready: "Ready", drain: "Drain (no new sessions)", maint: "Maintenance" }[x]}</button>`).join("")}
                <button data-editsrv="${esc(key)}">Edit weight / address…</button></div></details>` : ""}</td></tr>${detailRow(r, "srv")}`;
        html += cl.slice(0, 10).map((c) => `<tr class="st-client"><td>${esc(c.src)}</td><td colspan="3" class="num" style="white-space:nowrap">${esc(c.age)} <span class="muted">/ ${esc(c.id)}</span></td></tr>`).join("");
        if (cl.length > 10) html += `<tr class="st-client"><td colspan="4" class="muted">+ ${cl.length - 10} more connections</td></tr>`;
      }
      if (!srvs.length) html += `<tr class="st-srv"><td colspan="4" class="muted">No servers</td></tr>`;
      html += `</tbody></table></div>`;
    }
    $("#tbl").innerHTML = html + `</div>` + (statsPrefs.clients && !rt ? `<p class="hint">Client connections need the runtime API (a <span class="mono">socket:</span> stats source).</p>` : "");

    $$("#tbl [data-rt]").forEach((btn) => btn.onclick = () => busy(btn, async () => {
      const r = await api(`/api/servers/${s.id}/runtime`, { method: "POST", body: { proxy: btn.dataset.px, svname: btn.dataset.sv, state: btn.dataset.rt } });
      toast(r.ok ? `Runtime API: set server ${btn.dataset.px}/${btn.dataset.sv} state ${btn.dataset.rt}
haproxy.cfg not changed` + (r.state ? `; ${r.state}` : "") : (r.stdout || r.stderr),
        !r.ok ? "err" : r.state && !r.state.startsWith("server state saved") ? "" : "ok");
      $$("#tbl details[open]").forEach((x) => x.open = false);
      load(true);
    }));
    $$("#tbl [data-addsrv]").forEach((btn) => btn.onclick = () => backendServerForm(s, btn.dataset.addsrv, null, () => load(true)));
    $$("#tbl [data-editsrv]").forEach((btn) => btn.onclick = () => {
      const [px, sv] = [btn.dataset.editsrv.slice(0, btn.dataset.editsrv.indexOf("/")), btn.dataset.editsrv.slice(btn.dataset.editsrv.indexOf("/") + 1)];
      btn.closest("details").open = false;
      backendServerForm(s, px, d.rows.find((r) => r.proxy === px && r.svname === sv), () => load(true));
    });
  };

  const load = async (refresh) => {
    const q = new URLSearchParams();
    if (refresh) q.set("refresh", "1");
    if (statsPrefs.clients) q.set("clients", "1");
    const r = await api(`/api/servers/${s.id}/stats?${q}`);
    if (token !== routeToken) return;
    d = r;
    render();
  };
  const pref = (k) => (e) => { statsPrefs[k] = e.target.checked; localStorage.setItem("statsPrefs", JSON.stringify(statsPrefs)); k === "clients" ? load(false) : render(); };
  $("#st-clients").onchange = pref("clients");
  $("#st-details").onchange = pref("details");
  await load(false).catch((e) => toast(e.message, "err"));
  every(10000, () => load(false), token);
}

function backendServerForm(s, backend, row, done) {
  const isNew = !row;
  const [host, port] = row && row.addr ? [row.addr.slice(0, row.addr.lastIndexOf(":")), row.addr.slice(row.addr.lastIndexOf(":") + 1)] : ["", ""];
  openModal(`<h2>${isNew ? `Add server to ${esc(backend)}` : `Edit ${esc(backend)}/${esc(row.svname)}`}</h2>
    <p class="muted" style="margin-top:0">Applied live through the HAProxy Runtime API (no reload) and written to haproxy.cfg,
      after checking it with <span class="mono">haproxy -c</span>, so it survives restarts.</p>
    <form id="bs-form" class="form-grid">
      <label>Name<input name="name" value="${esc(row ? row.svname : "")}" ${isNew ? "" : "disabled"} placeholder="web3"></label>
      <label>Weight (0–256)<input name="weight" type="number" min="0" max="256" value="${esc(row ? row.weight ?? "" : "1")}"></label>
      <label>Address<input name="host" value="${esc(host)}" placeholder="10.0.0.7 or web3"><span class="hint">Hostnames are resolved where HAProxy runs</span></label>
      <label>Port<input name="port" type="number" min="1" max="65535" value="${esc(port)}" placeholder="80"></label>
      ${isNew ? `<label class="check full"><input type="checkbox" name="check" checked>Health check (<span class="mono">check</span>)</label>` : ""}
    </form>
    <div id="bs-steps"></div>
    <div class="modal-actions">${isNew ? "" : `<button class="btn danger" id="bs-del" style="margin-right:auto">Remove server</button>`}
      <button class="btn" id="bs-cancel">Close</button><button class="btn primary" id="bs-save">${isNew ? "Add live" : "Apply live"}</button></div>`);
  const f = $("#bs-form");
  const send = async (body) => {
    const r = await api(`/api/servers/${s.id}/backend-server`, { method: "POST", body: { backend, ...body } });
    $("#bs-steps").innerHTML = (r.error ? `<div class="error" style="margin-top:8px">${esc(r.error)}</div>` : "")
      + `<div style="margin-top:12px">${changeHtml(r.change)}</div>`;
    if (r.ok) {
      toast("Applied live and saved to haproxy.cfg", "ok"); done();
      f.classList.add("hidden"); $("#bs-save").classList.add("hidden"); $("#bs-del")?.classList.add("hidden");
      $("#bs-cancel").textContent = "Done"; $("#bs-cancel").classList.add("primary");
    }
    return r.ok;
  };
  $("#bs-cancel").onclick = closeModal;
  $("#bs-save").onclick = (e) => busy(e.target, async () => {
    const body = { op: isNew ? "add" : "update", name: isNew ? f.name.value.trim() : row.svname, weight: f.weight.value };
    if (isNew || f.host.value !== host || f.port.value !== port) { body.host = f.host.value.trim(); body.port = f.port.value; }
    if (isNew) body.check = f.check.checked;
    await send(body);
  });
  if (!isNew) $("#bs-del").onclick = (e) => {
    if (!confirm(`Remove ${backend}/${row.svname}?

It is put in maintenance, its sessions are closed, then it is deleted live and removed from haproxy.cfg.`)) return;
    busy(e.target, async () => { await send({ op: "delete", name: row.svname }); });
  };
}

// --------------------------------------------------------------- charts ----
const COLORS = ["#3b82f6", "#22c55e", "#f59e0b", "#ef4444", "#a78bfa", "#22d3ee"];

function lineChart(t, series, fmt = fmtNum) {
  const W = 600, H = 170, L = 64, R = 8, T = 8, B = 22;
  if (!t.length) return `<svg class="chart" viewBox="0 0 ${W} ${H}"><text x="${W / 2}" y="${H / 2}" text-anchor="middle">No data yet</text></svg>`;
  const t0 = t[0], t1 = t[t.length - 1] || t0 + 1;
  const peak = Math.max(0, ...series.flatMap((s) => s.data));
  const max = (peak > 0 ? peak : 1) * 1.1;  // all-zero data: show a 0..1 axis, not "0, 0, 0"
  const x = (v) => L + ((v - t0) / Math.max(1, t1 - t0)) * (W - L - R);
  const y = (v) => T + (1 - v / max) * (H - T - B);
  let g = "";
  for (let i = 0; i <= 3; i++) {
    const v = (max / 3) * i, yy = y(v);
    g += `<line x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}" stroke="#263243"/><text x="${L - 6}" y="${yy + 3}" text-anchor="end">${esc(fmt(v))}</text>`;
  }
  const span = t1 - t0;
  for (let i = 0; i <= 4; i++) {
    const tv = t0 + (span * i) / 4, d = new Date(tv * 1000);
    const lbl = span > 86400 * 2 ? `${d.getMonth() + 1}/${d.getDate()}` : d.toTimeString().slice(0, 5);
    g += `<text x="${x(tv)}" y="${H - 6}" text-anchor="${i === 0 ? "start" : i === 4 ? "end" : "middle"}">${lbl}</text>`;
  }
  const paths = series.map((s, i) => {
    const pts = s.data.map((v, j) => `${x(t[j]).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    const c = s.color || COLORS[i];
    return `<polyline points="${x(t0)},${y(0)} ${pts} ${x(t1)},${y(0)}" fill="${c}" fill-opacity=".08" stroke="none"/>` +
           `<polyline points="${pts}" fill="none" stroke="${c}" stroke-width="1.8" stroke-linejoin="round"/>`;
  }).join("");
  return `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${g}${paths}</svg>`;
}

async function tabMetrics(s, token) {
  const ranges = { 900: "15 min", 3600: "1 hour", 21600: "6 hours", 86400: "24 hours", 604800: "7 days" };
  const st = tabMetrics.state ||= { range: 3600, proxy: "" };
  $("#tab").innerHTML = `<div class="row" style="margin-bottom:14px">
      <select id="range">${Object.entries(ranges).map(([k, v]) => `<option value="${k}" ${k == st.range ? "selected" : ""}>${v}</option>`).join("")}</select>
      <select id="proxy"><option value="">All frontends</option></select>
      <span class="muted" id="bucket"></span></div><div class="grid charts" id="charts"></div>`;
  const load = async () => {
    const d = await api(`/api/servers/${s.id}/metrics?range=${st.range}&proxy=${encodeURIComponent(st.proxy)}`);
    if (token !== routeToken) return;
    const sel = $("#proxy");
    sel.innerHTML = `<option value="">All frontends</option>` + d.proxies.map((p) => `<option ${p === st.proxy ? "selected" : ""}>${esc(p)}</option>`).join("");
    $("#bucket").textContent = `${d.t.length} points · ${d.bucket}s resolution`;
    const last = (a) => a.length ? a[a.length - 1] : 0;
    const charts = [
      ["Current sessions", [{ name: "sessions", data: d.sessions }], fmtNum, fmtNum(last(d.sessions))],
      ["Requests / connections per second", [{ name: "req/s", data: d.req_rate }, { name: "conn/s", data: d.conn_rate }], fmtNum, `${fmtNum(last(d.req_rate))} req/s`],
      ["Traffic", [{ name: "in", data: d.in_bps }, { name: "out", data: d.out_bps }], fmtBits, `${fmtBits(last(d.in_bps))} in · ${fmtBits(last(d.out_bps))} out`],
      ["HTTP responses / s", [{ name: "2xx", data: d.rsp_2xx, color: COLORS[1] }, { name: "4xx", data: d.rsp_4xx, color: COLORS[2] }, { name: "5xx", data: d.rsp_5xx, color: COLORS[3] }], fmtNum, `${fmtNum(last(d.rsp_5xx))} 5xx/s`],
      ["Errors / s (connection + response)", [{ name: "errors", data: d.errors, color: COLORS[3] }], fmtNum, fmtNum(last(d.errors))],
      ["Avg response time (ms)", [{ name: "ms", data: d.rtime, color: COLORS[4] }], fmtNum, `${fmtNum(last(d.rtime))} ms`],
    ];
    $("#charts").innerHTML = charts.map(([title, series, fmt, cur]) => `<div class="card chart-card"><h2>${title}<span class="cur">${esc(cur)}</span></h2>
      ${lineChart(d.t, series, fmt)}${series.length > 1 ? `<div class="legend">${series.map((x, i) => `<span><i style="background:${x.color || COLORS[i]}"></i>${x.name}</span>`).join("")}</div>` : ""}</div>`).join("");
  };
  $("#range").onchange = (e) => { st.range = +e.target.value; load(); };
  $("#proxy").onchange = (e) => { st.proxy = e.target.value; load(); };
  await load().catch((e) => toast(e.message, "err"));
  every(15000, load, token);
}

async function tabNetwork(s) {
  const st = tabNetwork.state ||= { all: false };
  $("#tab").innerHTML = `<div class="row" style="justify-content:space-between;margin-bottom:12px">
      <label class="check"><input type="checkbox" id="all" ${st.all ? "checked" : ""}>Show Docker / internal interfaces</label>
      <button class="btn small" id="reload">Refresh</button></div><div id="net"><div class="empty">Reading addresses…</div></div>`;
  const draw = async () => {
    let d;
    try { d = await api(`/api/servers/${s.id}/network`); }
    catch (e) { $("#net").innerHTML = `<div class="card empty lvl-critical">${esc(e.message)}</div>`; return; }
    const rows = d.addresses.filter((a) => st.all || a.kind === "lan");
    const hidden = d.addresses.length - rows.length;
    const bindTxt = (a) => a.binds.length ? a.binds.map((b) =>
      `<span class="badge ${b.wildcard ? "" : "UP"}" title="${esc(b.section)}${b.wildcard ? " (bind on all addresses)" : ""}">${esc(b.section.split(" ")[1])} :${esc(b.port)}${b.wildcard ? " *" : ""}</span>`).join(" ")
      : `<span class="muted">not used</span>`;
    $("#net").innerHTML = (d.warning ? `<div class="card lvl-warning" style="margin-bottom:12px">${esc(d.warning)}</div>` : "")
      + (d.missing.length ? `<div class="card lvl-critical" style="margin-bottom:12px">These bind lines use an address this host doesn't have.
          HAProxy won't start with them until the IP is added to the host:<br>${d.missing.map((b) =>
            `<span class="mono">${esc(b.section)}: bind ${esc(b.addr)}:${esc(b.port)}</span>`).join("<br>")}</div>` : "")
      + `<div class="card table-wrap"><table><thead><tr><th>Address</th><th>Interface</th><th>Type</th><th>HAProxy listening</th><th></th></tr></thead><tbody>
      ${rows.map((a) => `<tr><td class="mono">${esc(a.ip)}<span class="muted">/${a.prefix}</span></td><td class="mono">${esc(a.iface || "–")}</td>
        <td>${a.kind === "lan" ? `IPv${a.family}` : `<span class="muted">Docker</span>`}</td><td>${bindTxt(a)}</td>
        <td><button class="btn small" data-bind="${esc(a.family === 6 ? `[${a.ip}]` : a.ip)}" title="Copy a bind line for this address">Copy bind</button></td></tr>`).join("")
        || `<tr><td colspan="5" class="empty">No LAN addresses found.</td></tr>`}</tbody></table></div>
      <p class="hint">${hidden ? `${hidden} Docker / internal address${hidden > 1 ? "es" : ""} hidden. ` : ""}Read from ${esc(s.docker_container ? `the ${s.docker_container} container (network: ${d.network_mode || "?"})` : s.host === "local" ? "this machine" : s.host)}.
        <b>*</b> = a bind on all addresses (<span class="mono">bind *:443</span>); green = a bind on this address only.
        To give a site its own IP, add the IP to the VM, then use <span class="mono">bind &lt;ip&gt;:443 …</span> in that site's frontend.</p>`;
    $$("[data-bind]").forEach((b) => b.onclick = () => {
      const line = `bind ${b.dataset.bind}:443 ssl crt /usr/local/etc/haproxy/certs/ alpn h2,http/1.1`;
      (navigator.clipboard ? navigator.clipboard.writeText(line) : Promise.reject()).then(() => toast("Copied: " + line, "ok"), () => prompt("Copy this line:", line));
    });
  };
  $("#all").onchange = (e) => { st.all = e.target.checked; draw(); };
  $("#reload").onclick = draw;
  draw();
}

// ---------------------------------------------------------- change log ----
// What a change made from the UI did: the commands it sent and its diff of haproxy.cfg.
function diffHtml(diff) {
  if (!diff) return `<div class="muted">haproxy.cfg was not changed.</div>`;
  return `<pre class="diff">${diff.replace(/\n$/, "").split("\n").map((l) => {
    const c = l.startsWith("+++") || l.startsWith("---") ? "d-file" : l.startsWith("@@") ? "d-hunk" : l.startsWith("+") ? "d-add" : l.startsWith("-") ? "d-del" : "";
    return `<span class="${c}">${esc(l) || " "}</span>`;
  }).join("")}</pre>`;
}

function diffCounts(diff) {
  const lines = (diff || "").split("\n");
  return { add: lines.filter((l) => l.startsWith("+") && !l.startsWith("+++")).length, del: lines.filter((l) => l.startsWith("-") && !l.startsWith("---")).length };
}

function commandsHtml(cmds) {
  const list = (cmds || []).filter((c) => !c.read_only);
  if (!list.length) return `<div class="muted">None</div>`;
  return `<div class="cmds">${list.map((c) => `<div class="cmd"><span class="${c.ok ? "ok-mark" : "lvl-critical"}">${c.ok ? "✓" : "✗"}</span>
    <span class="badge">${c.kind === "runtime" ? "Runtime API" : esc(c.step || "shell")}</span> <span class="mono">${esc(c.cmd)}</span>
    ${c.out ? `<div class="mono muted cmd-out">→ ${esc(c.out)}</div>` : ""}</div>`).join("")}</div>`;
}

function changeHtml(ch) {
  if (!ch) return "";
  return `<div class="change">
    <div class="row" style="gap:8px"><span class="badge ${ch.ok ? "UP" : "DOWN"}">${ch.ok ? "applied" : "failed"}</span><b>${esc(ch.summary)}</b>
      <span class="muted">${esc(ch.source)} · ${esc(ch.username || "system")} · ${fmtTime(ch.ts)}</span></div>
    ${ch.note ? `<div class="hint" style="margin-top:6px">${esc(ch.note)}</div>` : ""}
    <h3>Commands sent</h3>${commandsHtml(ch.commands)}
    <h3>Change to haproxy.cfg</h3>${diffHtml(ch.diff)}</div>`;
}

function showChange(ch) {
  openModal(`<h2>What this change did</h2>${changeHtml(ch)}<div class="modal-actions"><button class="btn primary" id="ch-close">Close</button></div>`);
  $("#ch-close").onclick = closeModal;
}

// --------------------------------------------------------------- config ----
function cfgHighlight(text) {
  const rest = (t) => { const i = t.search(/\s#/); return i < 0 ? esc(t) : esc(t.slice(0, i)) + `<span class="c-com">${esc(t.slice(i))}</span>`; };
  return text.replace(/\n$/, "").split("\n").map((line, i) => {
    let h;
    const com = line.match(/^(\s*)(#.*)$/), sec = line.match(/^(\S+)(.*)$/), kw = line.match(/^(\s+)(\S+)(.*)$/);
    if (com) h = `${com[1]}<span class="c-com">${esc(com[2])}</span>`;
    else if (sec) h = `<span class="c-sec">${esc(sec[1])}</span><span class="c-name">${rest(sec[2])}</span>`;
    else if (kw) h = `${kw[1]}<span class="c-kw">${esc(kw[2])}</span>${rest(kw[3])}`;
    else h = esc(line);
    return `<div class="ln"><span class="n">${i + 1}</span><span class="t">${h || " "}</span></div>`;
  }).join("");
}

async function tabConfig(s) {
  const st = tabConfig.state ||= {};
  if (st.server !== s.id) Object.assign(st, { server: s.id, mode: "view", draft: null });
  $("#tab").innerHTML = `<div class="grid cfg-grid">
    <div>
      <div class="row" style="justify-content:space-between;margin-bottom:10px">
        <div class="seg"><button data-view="view">Current config</button><button data-view="edit">Edit</button></div>
        <div class="row"><span id="dirty" class="pill hidden"><span class="dot amber"></span>unsaved edits</span>
          <span class="muted mono" id="cfg-meta"></span><button class="btn small" id="cfg-refresh">Refresh</button></div></div>
      <div id="cfg-view" class="cfg-view">Loading…</div>
      <div id="cfg-edit" class="hidden"><textarea id="cfg" class="code" spellcheck="false"></textarea>
        <div class="row" style="margin-top:10px">
          <button class="btn" id="review">Review changes</button>
          <button class="btn" data-mode="validate">Validate</button>
          <button class="btn" data-mode="save">Save…</button>
          <button class="btn primary" data-mode="save_reload">Save &amp; reload…</button>
          <button class="btn" data-mode="save_restart">Save &amp; restart…</button>
          <button class="btn ghost" id="discard">Discard edits</button></div>
        <div class="hint" style="margin-top:6px">Every save shows the diff first. It is validated with <span class="mono">haproxy -c</span> before it replaces the file, and the old file is kept as a backup.</div></div>
      <div id="steps"></div>
    </div>
    <div>
      <div class="card"><h2>Recent changes</h2><div class="hint" style="margin-bottom:8px">Every change made from VibeProxyUI: what it did to haproxy.cfg and the commands it sent. Click one for details.</div>
        <div id="changes" class="change-list"></div></div>
      <div class="card" style="margin-top:14px"><h2>Backups</h2><div class="hint" style="margin-bottom:8px">Made on each save. Click one to load it into the editor.</div><div id="backups" class="mono"></div></div>
    </div></div>`;
  let current = "";
  const setDirty = () => { st.draft = $("#cfg").value; $("#dirty").classList.toggle("hidden", st.draft === current); };
  const setMode = (m) => {
    st.mode = m;
    $$("[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === m));
    $("#cfg-view").classList.toggle("hidden", m !== "view"); $("#cfg-edit").classList.toggle("hidden", m !== "edit");
    if (m === "edit") $("#cfg").focus();
  };
  const loadCfg = async (keepDraft = true) => {
    try {
      const d = await api(`/api/servers/${s.id}/config`);
      current = d.content;
      $("#cfg-view").innerHTML = cfgHighlight(current);
      $("#cfg-meta").textContent = `${d.path} · ${current.replace(/\n$/, "").split("\n").length} lines`;
      $("#cfg").value = keepDraft && st.draft != null ? st.draft : current;
      setDirty();
    } catch (e) { $("#cfg-view").innerHTML = `<div class="empty lvl-critical">${esc(e.message)}</div>`; }
  };
  const loadChanges = async () => {
    const ch = (await api(`/api/servers/${s.id}/changes?limit=30`)).changes;
    $("#changes").innerHTML = ch.length ? ch.map((c) => {
      const n = diffCounts(c.diff);
      return `<a href="#" data-ch="${c.id}"><div class="row" style="justify-content:space-between;gap:6px"><span><span class="${c.ok ? "ok-mark" : "lvl-critical"}">${c.ok ? "✓" : "✗"}</span> ${esc(c.summary)}</span>
        <span class="mono">${c.diff ? `<span class="d-add-t">+${n.add}</span> <span class="d-del-t">−${n.del}</span>` : c.ok ? `<span class="muted">live only</span>` : `<span class="muted">not applied</span>`}</span></div>
        <div class="muted" style="font-size:12px">${esc(c.source)} · ${esc(c.username || "system")} · ${ago(c.ts)}</div></a>`;
    }).join("") : `<span class="muted">No changes yet.</span>`;
    $$("[data-ch]").forEach((a) => a.onclick = (e) => { e.preventDefault(); showChange(ch.find((c) => c.id == a.dataset.ch)); });
  };
  const loadBackups = async () => {
    const b = (await api(`/api/servers/${s.id}/config/backups`)).backups;
    $("#backups").innerHTML = b.length ? b.map((p) => `<div><a href="#" data-bak="${esc(p)}">${esc(p.split("/").pop())}</a></div>`).join("") : `<span class="muted">None yet</span>`;
    $$("[data-bak]").forEach((a) => a.onclick = async (e) => {
      e.preventDefault();
      $("#cfg").value = (await api(`/api/servers/${s.id}/config/backup?path=${encodeURIComponent(a.dataset.bak)}`)).content;
      setDirty(); setMode("edit");
      toast("Backup loaded into the editor. Save to restore it.");
    });
  };
  const review = async () => (await api(`/api/servers/${s.id}/config/diff`, { method: "POST", body: { content: $("#cfg").value } }));
  const apply = async (mode, btn) => busy(btn, async () => {
    const r = await api(`/api/servers/${s.id}/config`, { method: "POST", body: { content: $("#cfg").value, mode } });
    $("#steps").innerHTML = r.steps.map((x) => `<div style="margin-top:12px"><b>${esc(x.step)}</b> <span class="${x.ok ? "" : "lvl-critical"}">${x.ok ? "ok" : "failed"}</span>
      ${x.command ? `<span class="muted mono"> $ ${esc(x.command)}</span>` : ""}${x.backup ? `<span class="muted mono"> backup: ${esc(x.backup)}</span>` : ""}
      ${((x.stdout || "") + (x.stderr || "")).trim() ? `<pre class="out">${esc(((x.stdout || "") + "\n" + (x.stderr || "")).trim())}</pre>` : ""}</div>`).join("");
    toast(r.ok ? (mode === "validate" ? "Configuration is valid" : "Configuration applied") : "Failed: see the details below", r.ok ? "ok" : "err");
    if (mode !== "validate" && r.change) {
      if (r.ok) { st.draft = null; await loadCfg(false); setMode("view"); }
      showChange(r.change);
      loadChanges(); loadBackups();
    }
  });
  $$("[data-view]").forEach((b) => b.onclick = () => setMode(b.dataset.view));
  $("#cfg").addEventListener("input", setDirty);
  $("#cfg").addEventListener("keydown", (e) => {
    if (e.key === "Tab") { e.preventDefault(); const t = e.target, p = t.selectionStart; t.setRangeText("    ", p, t.selectionEnd, "end"); setDirty(); }
  });
  $("#cfg-refresh").onclick = () => { loadCfg(); loadChanges(); };
  $("#discard").onclick = () => { st.draft = null; $("#cfg").value = current; setDirty(); };
  $("#review").onclick = (e) => busy(e.target, async () => {
    const d = await review();
    openModal(`<h2>Your edits</h2><p class="muted" style="margin-top:0">Compared with the file on the server: <span class="d-add-t">+${d.added}</span> <span class="d-del-t">−${d.removed}</span> lines.</p>
      ${diffHtml(d.diff)}<div class="modal-actions"><button class="btn primary" id="rv-close">Close</button></div>`);
    $("#rv-close").onclick = closeModal;
  });
  $$("[data-mode]").forEach((b) => b.onclick = async () => {
    const mode = b.dataset.mode;
    if (mode === "validate") return apply(mode, b);
    const d = await review();
    if (!d.diff) return toast("No changes to save. Use Reload or Restart at the top to apply the file as it is.");
    const label = { save: "Save", save_reload: "Save & reload", save_restart: "Save & restart" }[mode];
    openModal(`<h2>${label}: review the changes</h2>
      <p class="muted" style="margin-top:0"><span class="d-add-t">+${d.added}</span> <span class="d-del-t">−${d.removed}</span> lines.
      The new file is checked with <span class="mono">haproxy -c</span> first; if HAProxy rejects it, nothing changes.
      ${mode === "save" ? "HAProxy keeps running the old config until the next reload." : mode === "save_restart" ? "A restart drops open connections." : "A reload is graceful: open connections finish on the old config."}</p>
      ${diffHtml(d.diff)}
      <div class="modal-actions"><button class="btn" id="rv-cancel">Cancel</button><button class="btn primary" id="rv-apply">${label}</button></div>`);
    $("#rv-cancel").onclick = closeModal;
    $("#rv-apply").onclick = () => { closeModal(); apply(mode, b); };
  });
  setMode(st.mode);
  await Promise.all([loadCfg(), loadChanges().catch(() => {}), loadBackups().catch(() => {})]);
}

async function tabEvents(s, token) {
  $("#tab").innerHTML = `<div class="card" id="ev"></div>`;
  const load = async () => { const ev = await api(`/api/events?server_id=${s.id}&limit=300`); if (token === routeToken) $("#ev").innerHTML = eventsTable(ev, false); };
  await load(); every(15000, load, token);
}

// --------------------------------------------------------- certificates ----
// Follow certbot's output for one certificate in #out, polling until the run ends (or the page changes).
async function watchCertLog(c, token, onDone) {
  const st = watchCertLog.state ||= {};
  if (st.id === c.id && st.token === token && st.active) return;  // already following this run
  Object.assign(st, { id: c.id, token, active: true });
  $("#out").innerHTML = `<div class="card cert-log" style="margin-top:16px">
    <div class="row" style="justify-content:space-between"><h2 style="margin:0">certbot · ${esc(c.name)}</h2>
      <div class="row"><span id="log-state" class="pill on"><span class="dot amber"></span>starting…</span><span id="log-time" class="muted mono"></span>
      <label class="check" style="margin:0"><input type="checkbox" id="log-follow" checked>Follow</label>
      <button class="btn small ghost" id="log-close">Close</button></div></div>
    <pre class="out log-out" id="log-out"></pre></div>`;
  const out = $("#log-out");
  $("#log-close").onclick = () => { st.active = false; $("#out").innerHTML = ""; };
  let since = 0, run = null;
  const fmtDur = (s) => s < 60 ? `${Math.round(s)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  while (st.active && st.id === c.id && token === routeToken) {
    let d;
    try { d = await api(`/api/certificates/${c.id}/log?since=${since}`); } catch (e) { toast(e.message, "err"); break; }
    if (!$("#log-out")) break;  // closed or re-rendered
    if (run !== null && d.run !== run) since = 0;  // a newer run started
    run = d.run;
    if (d.lines.length) {
      const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
      out.insertAdjacentHTML("beforeend", d.lines.map((l) => {
        const cls = /error|failed|problem|unauthorized|timed out/i.test(l) ? "log-bad"
          : /^(certbot finished|installed|successfully|congratulations)/i.test(l.trim()) ? "log-good"
          : l.startsWith("$ ") ? "log-cmd" : /^(waiting|performing|requesting|renewing|installing|cleaning)/i.test(l.trim()) ? "log-step" : "";
        return `<span class="${cls}">${esc(l) || " "}</span>`;
      }).join(""));
      if ($("#log-follow").checked && (atBottom || since === 0)) out.scrollTop = out.scrollHeight;
    }
    since = d.next;
    const state = d.running ? ["amber", "running"] : d.ok ? ["green", "succeeded"] : d.ok === false ? ["red", "failed"] : ["", "last run"];
    $("#log-state").innerHTML = `<span class="dot ${state[0]}"></span>${state[1]}${d.user ? ` · ${esc(d.user)}` : ""}`;
    if (d.started) $("#log-time").textContent = d.running ? fmtDur(Date.now() / 1000 - d.started) : d.ended ? `took ${fmtDur(d.ended - d.started)}` : fmtTime(d.started);
    if (!d.running) {
      if (!d.lines.length && since === 0) out.innerHTML = `<span class="muted">No log yet for this certificate.</span>`;
      if (!d.stored && st.active) onDone?.(d);
      break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  st.active = false;
}

async function pageCerts(_, token) {
  view.innerHTML = `<div class="page-head"><div><h1>Certificates</h1><div class="muted">Let's Encrypt and other ACME CAs · issued with certbot, deployed to HAProxy, renewed automatically</div></div>
    <button class="btn primary" id="add">+ New certificate</button></div><div class="card table-wrap" id="list"></div><div id="out"></div>`;
  const load = async () => {
    const d = await api("/api/certificates");
    if (token !== routeToken) return;
    $("#add").onclick = () => certForm(null, d);
    $("#list").innerHTML = d.certificates.length ? `<table><thead><tr><th>Name</th><th>Domains</th><th>Server</th><th>CA / challenge</th><th>Status</th><th>Expires</th><th>Auto renew</th><th></th></tr></thead><tbody>
      ${d.certificates.map((c) => {
        const cls = c.status === "valid" ? (c.days_left < 14 ? "amber" : "green") : c.status === "error" ? "red" : c.status === "running" ? "amber" : "";
        return `<tr><td><b>${esc(c.name)}</b></td><td class="mono">${c.domains.map(esc).join("<br>")}</td><td>${esc(c.server_name || "–")}</td>
          <td class="muted">${esc(c.acme_server.startsWith("https://") ? new URL(c.acme_server).host : c.acme_server)}<br>${c.challenge === "http" ? "HTTP-01" : "DNS-01 Cloudflare"}</td>
          <td><span class="pill on" title="${esc(c.last_error)}"><span class="dot ${cls}"></span>${esc(c.status)}</span></td>
          <td>${c.expires_at ? `${esc(new Date(c.expires_at * 1000).toLocaleDateString())}<div class="muted">${c.days_left} days</div>` : "–"}</td>
          <td>${c.auto_renew ? "✓" : "–"}</td>
          <td class="num" style="white-space:nowrap"><button class="btn small primary" data-issue="${c.id}">${c.expires_at ? "Renew now" : "Issue"}</button>
            <button class="btn small" data-deploy="${c.id}" ${c.expires_at ? "" : "disabled"}>Deploy</button>
            <button class="btn small" data-clog="${c.id}" ${c.has_log ? "" : "disabled"} title="certbot output of the ${c.running ? "current" : "last"} run">Log</button>
            <button class="btn small" data-cedit="${c.id}">Edit</button></td></tr>`;
      }).join("")}</tbody></table>` : `<div class="empty">No certificates yet.<br><br>HTTP-01 needs your domain's DNS pointing at this HAProxy on port 80, with
        <span class="mono">/.well-known/acme-challenge/</span> forwarded to VibeProxyUI (the bundled haproxy.cfg does this).</div>`;
    $$("[data-cedit]").forEach((b) => b.onclick = () => certForm(d.certificates.find((c) => c.id == b.dataset.cedit), d));
    const follow = (c) => watchCertLog(c, token, (r) => {
      toast(r.ok ? `${c.name}: certificate issued and installed` : `${c.name}: certbot failed, see the log`, r.ok ? "ok" : "err");
      load();
    });
    $$("[data-issue]").forEach((b) => b.onclick = () => busy(b, async () => {
      const c = d.certificates.find((x) => x.id == b.dataset.issue);
      if (c.running) return follow(c);
      try { await api(`/api/certificates/${c.id}/issue${c.expires_at ? "?force=1" : ""}`, { method: "POST" }); }
      catch (e) { if (!/already running/.test(e.message)) return toast(e.message, "err"); }
      load(); follow(c);
    }));
    $$("[data-clog]").forEach((b) => b.onclick = () => follow(d.certificates.find((x) => x.id == b.dataset.clog)));
    // A run started elsewhere (auto renewal, another browser): follow it.
    const running = d.certificates.find((c) => c.running);
    if (running && !watchCertLog.state?.active) follow(running);
    $$("[data-deploy]").forEach((b) => b.onclick = () => busy(b, async () => {
      const r = await api(`/api/certificates/${b.dataset.deploy}/deploy`, { method: "POST" });
      toast(r.output, r.ok ? "ok" : "err"); load();
    }));
  };
  await load().catch((e) => toast(e.message, "err"));
  every(15000, load, token);
}

async function certForm(c, d) {
  const isNew = !c;
  const servers = await api("/api/servers");
  if (!servers.length) return toast("Add a server first", "err");
  c = c || { name: "", domains: [], email: d.default_email, server_id: servers[0].id, challenge: "http", acme_server: "letsencrypt", key_type: "ecdsa", auto_renew: 1, cert_dir: "", eab_kid: "" };
  const known = Object.keys(d.acme_servers), custom = !known.includes(c.acme_server);
  openModal(`<h2>${isNew ? "New certificate" : "Edit " + esc(c.name)}</h2>
  <form id="cert-form" class="grid" style="gap:14px"><div class="form-grid">
    <label>Name<input name="name" value="${esc(c.name)}" placeholder="example-com" ${isNew ? "" : "disabled"}><span class="hint">Becomes <span class="mono">&lt;name&gt;.pem</span> in HAProxy's cert folder</span></label>
    <label>Deploy to<select name="server_id">${servers.map((s) => `<option value="${s.id}" ${s.id == c.server_id ? "selected" : ""}>${esc(s.name)}</option>`).join("")}</select></label>
    <label class="full">Domains (one per line or comma separated)<textarea name="domains" rows="3" placeholder="example.com&#10;www.example.com">${esc(c.domains.join("\n"))}</textarea></label>
    <label>Account email<input name="email" type="email" value="${esc(c.email)}" placeholder="you@example.com"><span class="hint">Expiry notices from the CA</span></label>
    <label>Key type<select name="key_type"><option value="ecdsa" ${c.key_type === "ecdsa" ? "selected" : ""}>ECDSA P-256 (recommended)</option><option value="rsa" ${c.key_type === "rsa" ? "selected" : ""}>RSA 2048</option></select></label>
    <label>ACME server<select name="acme_pick">${known.map((k) => `<option value="${k}" ${k === c.acme_server ? "selected" : ""}>${k}</option>`).join("")}<option value="custom" ${custom ? "selected" : ""}>Custom directory URL…</option></select></label>
    <label id="acme-url-wrap" class="${custom ? "" : "hidden"}">Directory URL<input name="acme_url" value="${custom ? esc(c.acme_server) : ""}" placeholder="https://ca.internal/acme/directory"></label>
    <label>EAB key ID<input name="eab_kid" value="${esc(c.eab_kid)}" placeholder="ZeroSSL / Google / step-ca"><span class="hint">Only if your CA requires External Account Binding</span></label>
    <label>EAB HMAC key<input name="eab_hmac_key" type="password" placeholder="${c.has_eab_hmac_key ? "•••••• (unchanged)" : ""}"></label>
    <label>Challenge<select name="challenge"><option value="http" ${c.challenge === "http" ? "selected" : ""}>HTTP-01 (through HAProxy port 80)</option>
      <option value="dns-cloudflare" ${c.challenge === "dns-cloudflare" ? "selected" : ""}>DNS-01 via Cloudflare (allows wildcards)</option></select></label>
    <label id="dns-wrap" class="${c.challenge === "dns-cloudflare" ? "" : "hidden"}">Cloudflare API token<input name="dns_token" type="password" placeholder="${c.has_dns_token ? "•••••• (unchanged)" : "Zone:DNS:Edit token"}"></label>
    <label class="full">HAProxy cert folder<input name="cert_dir" value="${esc(c.cert_dir)}" placeholder="default: &lt;config folder&gt;/certs"></label>
    <label class="check full"><input type="checkbox" name="auto_renew" ${c.auto_renew ? "checked" : ""}>Renew automatically</label>
    ${isNew ? `<label class="check full"><input type="checkbox" name="agree_tos">I accept the selected CA's terms of service / subscriber agreement</label>` : ""}
  </div></form>
  <div class="modal-actions">${isNew ? "" : `<button class="btn danger" id="del" style="margin-right:auto">Delete</button>`}
    <button class="btn" id="cancel">Cancel</button><button class="btn primary" id="save">${isNew ? "Create" : "Save"}</button></div>`);
  const f = $("#cert-form");
  f.acme_pick.onchange = () => $("#acme-url-wrap").classList.toggle("hidden", f.acme_pick.value !== "custom");
  f.challenge.onchange = () => $("#dns-wrap").classList.toggle("hidden", f.challenge.value !== "dns-cloudflare");
  $("#cancel").onclick = closeModal;
  if (!isNew) $("#del").onclick = async () => {
    if (!confirm(`Delete certificate ${c.name} from VibeProxyUI?`)) return;
    const rm = confirm(`Also delete ${c.name}.pem from HAProxy's cert folder?\n\nOnly do this if no HAProxy bind still needs it.`);
    await api(`/api/certificates/${c.id}?remove_file=${rm}`, { method: "DELETE" }); closeModal(); toast("Deleted"); route();
  };
  $("#save").onclick = (e) => busy(e.target, async () => {
    const body = {
      name: f.name.value, server_id: f.server_id.value, domains: f.domains.value, email: f.email.value, key_type: f.key_type.value,
      acme_server: f.acme_pick.value === "custom" ? f.acme_url.value : f.acme_pick.value, eab_kid: f.eab_kid.value, eab_hmac_key: f.eab_hmac_key.value,
      challenge: f.challenge.value, dns_token: f.dns_token.value, cert_dir: f.cert_dir.value, auto_renew: f.auto_renew.checked,
      agree_tos: isNew ? f.agree_tos.checked : true,
    };
    await api(isNew ? "/api/certificates" : `/api/certificates/${c.id}`, { method: isNew ? "POST" : "PUT", body });
    closeModal(); toast(isNew ? "Created — click Issue to request it" : "Saved", "ok"); route();
  });
}

// --------------------------------------------------------------- events ----
function eventsTable(ev, showServer) {
  if (!ev.length) return `<div class="empty">No events yet.</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>Time</th>${showServer ? "<th>Server</th>" : ""}<th>Source</th><th>Message</th></tr></thead><tbody>
    ${ev.map((e) => `<tr><td class="muted" title="${esc(fmtTime(e.ts))}" style="white-space:nowrap">${esc(ago(e.ts))}</td>
      ${showServer ? `<td style="white-space:nowrap">${esc(e.server_name || "–")}</td>` : ""}<td><span class="pill">${esc(e.source)}</span></td>
      <td class="lvl-${esc(e.level)}">${esc(e.message)}</td></tr>`).join("")}</tbody></table></div>`;
}

async function pageEvents(_, token) {
  view.innerHTML = `<div class="page-head"><div><h1>Events</h1><div class="muted">Backend state changes, auto start actions, config changes</div></div>
    <select id="src"><option value="">All sources</option>${["checker", "autostart", "acme", "action", "config", "system"].map((s) => `<option>${s}</option>`).join("")}</select></div>
    <div class="card" id="ev"></div>`;
  const load = async () => { const ev = await api(`/api/events?limit=500&source=${$("#src").value}`); if (token === routeToken) $("#ev").innerHTML = eventsTable(ev, true); };
  $("#src").onchange = load;
  await load(); every(15000, load, token);
}

// ------------------------------------------------------------- settings ----
async function pageSettings() {
  const s = await api("/api/settings");
  const inp = (k, label, opts = {}) => `<label class="${opts.full ? "full" : ""}">${label}<input name="${k}" type="${opts.type || "text"}"
    value="${opts.secret ? "" : esc(s[k])}" placeholder="${esc(opts.secret && s["has_" + k] ? "•••••• (unchanged)" : opts.ph || "")}">${opts.hint ? `<span class="hint">${opts.hint}</span>` : ""}</label>`;
  const svc = (k, label) => `<label class="check"><input type="checkbox" name="svc_${k}" ${s["svc_" + k] !== "0" ? "checked" : ""}>${label}</label>`;
  view.innerHTML = `<div class="page-head"><div><h1>Settings</h1></div><button class="btn primary" id="save">Save settings</button></div>
  <form id="set-form" class="grid two">
    <div class="card"><h2>Services</h2><div class="grid" style="gap:12px">
      <div class="row" style="gap:20px">${svc("metrics", "Metrics collector")}${svc("checker", "Backend checker")}${svc("autostart", "Auto start")}${svc("acme", "Certificate renewal")}</div>
      <div class="hint">Turn a service off for every server here. Each server also has its own switches.</div>
      <div class="form-grid">
        ${inp("metrics_interval", "Metrics interval (s)", { type: "number" })}${inp("metrics_retention_days", "Keep metrics (days)", { type: "number" })}
        ${inp("checker_interval", "Checker interval (s)", { type: "number" })}${inp("autostart_interval", "Auto start interval (s)", { type: "number" })}
        ${inp("autostart_max_attempts", "Auto start attempts before giving up", { type: "number" })}${inp("autostart_cooldown", "Wait after giving up (s)", { type: "number" })}
        ${inp("acme_renew_days", "Renew certificates when fewer days left than", { type: "number" })}${inp("acme_default_email", "Default ACME account email")}
      </div></div></div>
    <div class="card"><h2>Alerts</h2><div class="form-grid">
      ${inp("alert_slack_webhook", "Slack webhook URL", { full: true, ph: "https://hooks.slack.com/services/…" })}
      ${inp("alert_telegram_token", "Telegram bot token", { secret: true })}${inp("alert_telegram_chat_id", "Telegram chat ID")}
      ${inp("alert_webhook_url", "Generic webhook (JSON POST)", { full: true, ph: "https://ntfy.sh/your-topic, n8n, Discord-compatible relay…" })}
      ${inp("alert_smtp_host", "SMTP host")}${inp("alert_smtp_port", "SMTP port", { type: "number" })}
      ${inp("alert_smtp_user", "SMTP user")}${inp("alert_smtp_password", "SMTP password", { type: "password", secret: true })}
      ${inp("alert_smtp_from", "From")}${inp("alert_smtp_to", "To")}
      <div class="full"><button type="button" class="btn" id="test-alert">Send test alert</button></div></div></div>
    <div class="card"><h2>Prometheus / Grafana</h2>
      <p class="muted" style="margin-top:0">Scrape <span class="mono">${esc(location.origin)}/metrics</span> from Prometheus, then chart it in Grafana.</p>
      <div class="form-grid">${inp("prometheus_token", "Bearer token (optional)", { full: true, secret: true, hint: "If set, Prometheus must send <span class='mono'>Authorization: Bearer &lt;token&gt;</span>." })}</div></div>
    <div class="card"><h2>Change password</h2><div class="form-grid">
      <label>Current<input type="password" id="pw-cur" autocomplete="current-password"></label>
      <label>New (8+ characters)<input type="password" id="pw-new" autocomplete="new-password"></label>
      <div class="full"><button type="button" class="btn" id="pw-save">Change password</button></div></div></div>
  </form>`;
  $("#save").onclick = (e) => busy(e.target, async () => {
    const body = {};
    $$("#set-form input[name]").forEach((i) => body[i.name] = i.type === "checkbox" ? (i.checked ? "1" : "0") : i.value);
    await api("/api/settings", { method: "PUT", body }); toast("Settings saved", "ok"); pageSettings(); refreshServices();
  });
  $("#test-alert").onclick = (e) => busy(e.target, async () => {
    const r = await api("/api/alerts/test", { method: "POST" });
    toast(r.results.length ? r.results.map((x) => `${x.channel}: ${x.ok ? "sent" : "failed — " + x.detail}`).join("\n") : "No alert channels configured (save settings first)",
      r.results.length && r.results.every((x) => x.ok) ? "ok" : "err");
  });
  $("#pw-save").onclick = (e) => busy(e.target, async () => {
    await api("/api/password", { method: "POST", body: { current: $("#pw-cur").value, new: $("#pw-new").value } });
    toast("Password changed", "ok"); $("#pw-cur").value = $("#pw-new").value = "";
  });
}

boot().catch(() => showLogin());
