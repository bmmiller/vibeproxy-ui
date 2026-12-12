"use strict";
// Frontends & backends tab: pfSense-style forms for each frontend, backend and shared frontend.
// The server turns a form into an edit of haproxy.cfg (sections.py); saving uses the same
// validate → back up → install → reload path as the text editor.
// Uses $, $$, esc, api, toast, busy, openModal, closeModal, diffHtml, changeHtml from app.js.

const CERT_DIR = "/usr/local/etc/haproxy/certs/";

const ACL_PRESETS = [
  ["hdr(host)", "Host matches", true], ["hdr_beg(host)", "Host starts with", true], ["hdr_end(host)", "Host ends with", true],
  ["hdr_sub(host)", "Host contains", true], ["hdr_reg(host)", "Host regex", true],
  ["path", "Path matches", true], ["path_beg", "Path starts with", true], ["path_end", "Path ends with", true],
  ["path_sub", "Path contains", true], ["path_reg", "Path regex", true],
  ["ssl_fc_sni", "SNI matches (TLS)", true], ["src", "Source IP / network", false], ["", "Custom expression", false],
];

// pfSense's action list: [haproxy.cfg keyword, label, parameters hint, needs a backend picker, where: "fe" | "be" | ""]
const ACTIONS = [
  ["use_backend", "Use Backend", "", true, "fe"],
  ["", "Custom", "", false, ""],
  ["http-request allow", "http-request allow", "", false, ""],
  ["http-request deny", "http-request deny", "deny_status 403 (optional)", false, ""],
  ["http-request tarpit", "http-request tarpit", "deny_status 403 (optional)", false, ""],
  ["http-request auth", "http-request auth", "realm Restricted (optional)", false, ""],
  ["http-request redirect", "http-request redirect", "scheme https code 301   or   location https://example.com", false, ""],
  ["http-request lua", "http-request lua action", "script name, then its arguments", false, ""],
  ["http-request use-service", "http-request lua service", "lua.myservice", false, ""],
  ["http-request add-header", "http-request header add", "X-Site organizr", false, ""],
  ["http-request set-header", "http-request header set", "X-Forwarded-Proto https", false, ""],
  ["http-request del-header", "http-request header delete", "X-Powered-By", false, ""],
  ["http-request replace-header", "http-request header replace", "Host ^www\\.(.*)$ \\1", false, ""],
  ["http-request replace-path", "http-request header replace path", "^/api/(.*) /\\1", false, ""],
  ["http-request replace-value", "http-request header replace value", "X-Forwarded-For ^192\\.168\\.(.*)$ 10.\\1", false, ""],
  ["http-request set-method", "http-request set method", "GET", false, ""],
  ["http-request set-path", "http-request set path", "/new%[path]", false, ""],
  ["http-request set-query", "http-request set query", "%[query,regsub(%3D,=,g)]", false, ""],
  ["http-request set-uri", "http-request set uri", "/new%[path]", false, ""],
  ["http-response allow", "http-response allow", "", false, ""],
  ["http-response deny", "http-response deny", "deny_status 502 (optional)", false, ""],
  ["http-response lua", "http-response lua action", "script name, then its arguments", false, ""],
  ["http-response add-header", "http-response header add", "X-Frame-Options SAMEORIGIN", false, ""],
  ["http-response set-header", "http-response header set", "Strict-Transport-Security max-age=31536000", false, ""],
  ["http-response del-header", "http-response header delete", "Server", false, ""],
  ["http-response replace-header", "http-response header replace", "Location ^http://(.*)$ https://\\1", false, ""],
  ["http-response replace-value", "http-response header replace value", "Cache-Control ^public$ private", false, ""],
  ["http-response set-status", "http-response set status", "503 reason \"Maintenance\"", false, ""],
  ["http-after-response add-header", "http-after-response header add", "X-Served-By %[env(HOSTNAME)]", false, ""],
  ["http-after-response set-header", "http-after-response header set", "Strict-Transport-Security max-age=31536000", false, ""],
  ["http-after-response del-header", "http-after-response header delete", "Server", false, ""],
  ["http-after-response replace-header", "http-after-response header replace", "Location ^http://(.*)$ https://\\1", false, ""],
  ["http-after-response replace-value", "http-after-response header replace value", "Cache-Control ^public$ private", false, ""],
  ["http-after-response set-status", "http-after-response set status", "503", false, ""],
  ["tcp-request connection accept", "tcp-request connection accept", "", false, "fe"],
  ["tcp-request connection reject", "tcp-request connection reject", "", false, "fe"],
  ["tcp-request content accept", "tcp-request content accept", "", false, ""],
  ["tcp-request content reject", "tcp-request content reject", "", false, ""],
  ["tcp-request content lua", "tcp-request content lua script", "script name, then its arguments", false, ""],
  ["tcp-request content use-service", "tcp-request content use-service", "lua.myservice", false, ""],
  ["tcp-response content accept", "tcp-response content accept", "", false, "be"],
  ["tcp-response content close", "tcp-response content close", "", false, "be"],
  ["tcp-response content reject", "tcp-response content reject", "", false, "be"],
];

const BALANCE = [
  ["", "None", "Inherit from defaults, or no balancing (one server). Custom balance settings can go in Advanced."],
  ["roundrobin", "Round robin", "Each server is used in turns, according to its weight. Weights can change on the fly."],
  ["static-rr", "Static round robin", "Like round robin, but weight changes on the fly have no effect. Slightly less CPU."],
  ["leastconn", "Least connections", "The server with the fewest connections gets the request. Best for long sessions (LDAP, SQL, WebSockets)."],
  ["source", "Source", "The client IP picks the server, so a client keeps reaching the same server while the server list is unchanged."],
  ["uri", "URI (HTTP only)", "The URI picks the server, so the same URI always reaches the same server. Used for caches."],
];

const val = (v) => (v == null ? "" : String(v));

// ------------------------------------------------------------ list view ----
async function tabSections(s, token, sub) {
  if (sub[0] && sub[0] !== "list") return sectionEditor(s, token, sub[0], sub[1] ? decodeURIComponent(sub[1]) : null);
  $("#tab").innerHTML = `<div class="empty">Reading haproxy.cfg…</div>`;
  let d;
  try { d = await api(`/api/servers/${s.id}/sections`); } catch (e) { $("#tab").innerHTML = `<div class="card empty lvl-critical">${esc(e.message)}</div>`; return; }
  if (token !== routeToken) return;
  const base = `#/server/${s.id}/sections`;
  const used = (b) => [...d.frontends.filter((f) => f.default_backend === b || f.action.some((a) => a.type === "use_backend" && a.params === b)).map((f) => f.name),
    ...d.shared.filter((x) => x.action.some((a) => a.type === "use_backend" && a.params === b)).map((x) => x.name)];
  const status = (x) => x.disabled ? `<span class="pill"><span class="dot"></span>disabled</span>` : `<span class="pill on"><span class="dot green"></span>active</span>`;
  const binds = (f) => f.bind.map((b) => `<div class="mono">${esc((b.address || "*") + (b.port ? ":" + b.port : ""))}${b.ssl ? ` <span class="badge">SSL</span>` : ""}</div>`).join("") || `<span class="muted">none</span>`;
  const targets = (x) => [...new Set(x.action.filter((a) => a.type === "use_backend").map((a) => a.params))];
  const feRows = d.frontends.map((f) => {
    const shared = d.shared.filter((x) => x.primary === f.name);
    return `<tr><td><a href="${base}/frontend/${encodeURIComponent(f.name)}"><b>${esc(f.name)}</b></a>${f.description ? `<div class="muted">${esc(f.description)}</div>` : ""}</td>
      <td>${status(f)}</td><td>${binds(f)}</td><td>${esc(f.mode || "–")}</td>
      <td class="mono">${esc([...targets(f), f.default_backend ? f.default_backend + " (default)" : ""].filter(Boolean).join(", ") || "–")}</td>
      <td class="num" style="white-space:nowrap"><a class="btn small" href="${base}/shared?primary=${encodeURIComponent(f.name)}">+ Shared</a>
        <a class="btn small" href="${base}/frontend/${encodeURIComponent(f.name)}">Edit</a></td></tr>`
      + shared.map((x) => `<tr class="sub"><td>↳ <a href="${base}/shared/${encodeURIComponent(x.name)}">${esc(x.name)}</a>
          <span class="badge">shared</span>${x.description ? `<div class="muted">${esc(x.description)}</div>` : ""}</td>
        <td></td><td class="muted">uses ${esc(f.name)}</td><td></td>
        <td class="mono">${esc(targets(x).join(", ") || "–")}</td>
        <td class="num"><a class="btn small" href="${base}/shared/${encodeURIComponent(x.name)}">Edit</a></td></tr>`).join("");
  }).join("");
  const beRows = d.backends.map((b) => {
    const chk = b.httpchk != null ? `HTTP ${b.httpchk || ""}` : b.ssl_hello_chk ? "SSL hello" : b.server.some((x) => x.check) ? "Basic (TCP)" : "none";
    const u = used(b.name);
    return `<tr><td><a href="${base}/backend/${encodeURIComponent(b.name)}"><b>${esc(b.name)}</b></a>${b.description ? `<div class="muted">${esc(b.description)}</div>` : ""}</td>
      <td>${status(b)}</td>
      <td>${b.server.map((x) => `<div class="mono">${esc(x.name)} ${esc(x.address + (x.port ? ":" + x.port : ""))}${x.mode !== "active" ? ` <span class="badge MAINT">${esc(x.mode)}</span>` : ""}${x.ssl ? ` <span class="badge">SSL</span>` : ""}</div>`).join("") || `<span class="muted">no servers</span>`}</td>
      <td>${esc((b.balance || "–").split(" ")[0])}</td><td>${esc(chk)}</td>
      <td class="mono">${u.length ? esc(u.join(", ")) : `<span class="muted">unused</span>`}</td>
      <td class="num"><a class="btn small" href="${base}/backend/${encodeURIComponent(b.name)}">Edit</a></td></tr>`;
  }).join("");
  $("#tab").innerHTML = `
    <div class="card table-wrap"><div class="row" style="justify-content:space-between;margin-bottom:6px"><h2 style="margin:0">Frontends</h2>
        <div class="row"><a class="btn small" href="${base}/shared">+ Add shared frontend</a><a class="btn small primary" href="${base}/frontend">+ Add frontend</a></div></div>
      ${d.frontends.length ? `<table><thead><tr><th>Name</th><th>Status</th><th>Listening on</th><th>Mode</th><th>Backends</th><th></th></tr></thead><tbody>${feRows}</tbody></table>`
        : `<div class="empty">No frontends.</div>`}
      <p class="hint">A <b>shared frontend</b> adds a site to another frontend's IP:port, like pfSense: its ACLs and actions are merged into the primary frontend.</p></div>
    <div class="card table-wrap" style="margin-top:16px"><div class="row" style="justify-content:space-between;margin-bottom:6px"><h2 style="margin:0">Backends</h2>
        <a class="btn small primary" href="${base}/backend">+ Add backend</a></div>
      ${d.backends.length ? `<table><thead><tr><th>Name</th><th>Status</th><th>Servers</th><th>Balance</th><th>Health check</th><th>Used by</th><th></th></tr></thead><tbody>${beRows}</tbody></table>`
        : `<div class="empty">No backends.</div>`}</div>
    ${d.listens.length ? `<p class="hint">${d.listens.length} <span class="mono">listen</span> section${d.listens.length > 1 ? "s" : ""} (${esc(d.listens.join(", "))}): edit those on the Config tab.</p>` : ""}`;
}

// ----------------------------------------------------- editable tables ----
// cols: [{key, label, type: text|number|check|select, options: [[value,label]], ph, width, hidden(item)}]
function rowsHtml(id, cols, items, addLabel, opts = {}) {
  const cell = (c, it, i) => {
    if (c.hidden && c.hidden(it)) return `<td></td>`;
    const v = it[c.key], type = typeof c.type === "function" ? c.type(it) : c.type;
    if (type === "check") return `<td class="c"><input type="checkbox" data-r="${i}" data-k="${c.key}" ${v ? "checked" : ""}></td>`;
    if (type === "select") {
      const opts = typeof c.options === "function" ? c.options(it) : c.options;
      return `<td><select data-r="${i}" data-k="${c.key}">${opts.map(([ov, ol]) => `<option value="${esc(ov)}" ${val(v) === ov ? "selected" : ""}>${esc(ol)}</option>`).join("")}</select></td>`;
    }
    const ph = typeof c.ph === "function" ? c.ph(it) : c.ph || "";
    return `<td><input data-r="${i}" data-k="${c.key}" value="${esc(val(v))}" placeholder="${esc(ph)}" ${c.type === "number" ? `inputmode="numeric"` : ""}></td>`;
  };
  return `<div class="table-wrap"><table class="rows" id="${id}"><thead><tr>${cols.map((c) => `<th style="${c.width ? `width:${c.width}` : ""}">${c.label}</th>`).join("")}<th style="width:${opts.confirm ? 124 : 92}px"></th></tr></thead><tbody>
    ${items.map((it, i) => `<tr>${cols.map((c) => cell(c, it, i)).join("")}<td class="num" style="white-space:nowrap">
      ${opts.confirm ? `<button type="button" class="btn small row-ok ${opts.dirty && opts.dirty(it, i) ? "dirty" : ""}" data-ok="${i}" title="${esc(opts.confirmTitle || "Apply")}">✓</button>` : ""}<button type="button" class="btn small ghost" data-up="${i}" title="Move up" ${i ? "" : "disabled"}>↑</button><button type="button" class="btn small ghost" data-down="${i}" title="Move down" ${i < items.length - 1 ? "" : "disabled"}>↓</button><button type="button" class="btn small ghost danger" data-del="${i}" title="Remove">✕</button></td></tr>`).join("")
    || `<tr><td colspan="${cols.length + 1}" class="muted">None</td></tr>`}
    </tbody></table></div><button type="button" class="btn small" data-add="${id}" style="margin-top:6px">+ ${addLabel}</button>`;
}

// Draws a rows table into el and keeps items (an array, edited in place) in sync with it.
// opts.confirm(i): adds a ✓ button to each row, solid green once the row differs from how the editor opened.
function rowsTable(el, id, cols, items, addLabel, blank, onChange, opts = {}) {
  const orig = items.map((it) => JSON.stringify(it));
  const dirty = (it, i) => JSON.stringify(it) !== orig[i];
  const markDirty = () => $$("[data-ok]", el).forEach((b) => b.classList.toggle("dirty", dirty(items[+b.dataset.ok], +b.dataset.ok)));
  const draw = () => {
    el.innerHTML = rowsHtml(id, cols, items, addLabel, opts.confirm ? { ...opts, dirty } : {});
    if (opts.confirm) $$("[data-ok]", el).forEach((b) => b.onclick = () => opts.confirm(+b.dataset.ok));
    $$("[data-k]", el).forEach((inp) => {
      const ev = inp.type === "checkbox" || inp.tagName === "SELECT" ? "change" : "input";
      inp.addEventListener(ev, () => {
        const it = items[+inp.dataset.r], col = cols.find((c) => c.key === inp.dataset.k);
        it[inp.dataset.k] = inp.type === "checkbox" ? inp.checked : inp.value;
        const redraw = col.onChange && col.onChange(it, inp);
        if (onChange) onChange();
        if (redraw) draw(); else markDirty();
      });
    });
    $$("[data-del]", el).forEach((b) => b.onclick = () => { items.splice(+b.dataset.del, 1); draw(); onChange && onChange(); });
    $$("[data-up]", el).forEach((b) => b.onclick = () => { const i = +b.dataset.up; [items[i - 1], items[i]] = [items[i], items[i - 1]]; draw(); });
    $$("[data-down]", el).forEach((b) => b.onclick = () => { const i = +b.dataset.down; [items[i + 1], items[i]] = [items[i], items[i + 1]]; draw(); });
    $(`[data-add="${id}"]`, el).onclick = () => { items.push(blank()); draw(); onChange && onChange(); };
  };
  draw();
  return draw;
}

// ACLs: the form shows pfSense-style "expression / value / case sensitive"; haproxy.cfg keeps the raw expression.
function aclToForm(a) {
  const m = (a.expr || "").match(/^(\S+)((?:\s+-i)?)\s+(\S.*)$/);
  const preset = m && ACL_PRESETS.find((p) => p[0] && p[0] === m[1]);
  if (preset && !m[3].startsWith("-") && (preset[2] || !m[2]))
    return { name: a.name, fetch: preset[0], value: m[3], cs: preset[2] ? !m[2] : false, not: !!a.not, comment: a.comment || "" };
  return { name: a.name, fetch: "", value: a.expr || "", cs: false, not: !!a.not, comment: a.comment || "" };
}
function aclFromForm(a) {
  const preset = ACL_PRESETS.find((p) => p[0] === a.fetch);
  const expr = !a.fetch ? val(a.value).trim() : `${a.fetch}${preset && preset[2] && !a.cs ? " -i" : ""} ${val(a.value).trim()}`;
  return { name: val(a.name).trim(), expr, not: !!a.not, comment: a.comment || "" };
}
function actionToForm(a) {
  const known = ACTIONS.some((x) => x[0] && x[0] === a.type);
  return { type: known ? a.type : "", custom: known ? "" : a.type, params: a.params, condition: a.condition, comment: a.comment || "" };
}
function actionFromForm(a) {
  return { type: a.type || val(a.custom).trim(), params: val(a.params).trim(), condition: val(a.condition).trim(), comment: a.comment || "" };
}

const aclCols = () => [
  { key: "name", label: "Name", ph: "organizr", width: "16%" },
  { key: "fetch", label: "Expression", type: "select", options: ACL_PRESETS.map((p) => [p[0], p[1]]), width: "20%", onChange: () => true },
  { key: "value", label: "Value", ph: (it) => it.fetch ? (it.fetch === "src" ? "192.168.1.0/24" : it.fetch.startsWith("path") ? "/api" : "organizr.example.com") : "hdr(host) -i organizr.example.com" },
  { key: "cs", label: "CS", type: "check", width: "50px", hidden: (it) => !(ACL_PRESETS.find((p) => p[0] === it.fetch) || [])[2] },
  { key: "not", label: "Not", type: "check", width: "50px" },
];
const actionCols = (backends, inBackend) => [
  { key: "type", label: "Action", type: "select", width: "21%", onChange: () => true,
    options: ACTIONS.filter((a) => !a[4] || (a[4] === "be") === inBackend).map((a) => [a[0], a[1]]) },
  { key: "custom", label: "Directive", ph: "http-request auth", width: "17%", hidden: (it) => !!it.type },
  { key: "params", label: "Parameters", type: (it) => it.type === "use_backend" ? "select" : "text",
    options: () => [["", "— backend —"], ...backends.map((b) => [b, b])], ph: (it) => (ACTIONS.find((a) => a[0] === it.type) || ["", "", "parameters"])[2] },
  { key: "condition", label: "Condition ACL names", ph: "organizr   (all must match; !acl negates; || for OR)", width: "26%" },
];

// ------------------------------------------------------------- editor ----
async function sectionEditor(s, token, kind, name) {
  const base = `#/server/${s.id}/sections`;
  const query = new URLSearchParams(location.hash.split("?")[1] || "");
  if (kind.includes("?")) kind = kind.split("?")[0];
  if (name && name.includes("?")) name = name.split("?")[0];
  if (!["frontend", "backend", "shared"].includes(kind)) { location.hash = base; return; }
  $("#tab").innerHTML = `<div class="empty">Reading haproxy.cfg…</div>`;
  let d;
  try { d = await api(`/api/servers/${s.id}/sections`); } catch (e) { $("#tab").innerHTML = `<div class="card empty lvl-critical">${esc(e.message)}</div>`; return; }
  if (token !== routeToken) return;
  const list = { frontend: d.frontends, backend: d.backends, shared: d.shared }[kind];
  const isNew = !name;
  const orig = isNew ? null : list.find((x) => x.name === name);
  if (!isNew && !orig) { $("#tab").innerHTML = `<div class="card empty">No ${esc(kind)} named ${esc(name)} in haproxy.cfg. <a href="${base}">Back to the list</a></div>`; return; }
  const m = JSON.parse(JSON.stringify(orig || {
    frontend: { name: "", description: "", disabled: false, mode: "http", bind: [{ address: "*", port: "80", ssl: false, options: "" }],
      certificates: [], cert_acl_cn: false, cert_acl_san: false, cert_acl_more_cn: false, cert_acl_more_san: false,
      sni_filter: "", ocsp: false, ssl_options: "", acl: [], action: [], errorfile: [], default_backend: "", maxconn: "", timeout_client: "", timeout_http_request: "",
      forwardfor: true, httplog: false, http_server_close: false, other: "" },
    backend: { name: "", description: "", disabled: false, mode: "", balance: "roundrobin", server: [], acl: [], action: [], errorfile: [],
      httpchk: null, ssl_hello_chk: false, log_checks: false, default_server: "", forwardfor: false, cookie: "", stick_table: "", stick_on: "",
      retries: "", timeout_connect: "", timeout_server: "", timeout_check: "", other: "" },
    shared: { name: "", description: "", primary: query.get("primary") || (d.frontends[0] || {}).name || "",
      certificates: [], cert_acl_cn: false, cert_acl_san: false, cert_acl_more_cn: false, cert_acl_more_san: false,
      sni_filter: "", ocsp: false, ssl_options: "", acl: [], action: [], other: "" },
  }[kind]));
  const acls = (m.acl || []).map(aclToForm), actions = (m.action || []).map(actionToForm);
  const backends = d.backends.map((b) => b.name);
  const title = { frontend: "frontend", backend: "backend", shared: "shared frontend" }[kind];
  const txt = (key, label, opts = {}) => `<label class="${opts.full ? "full" : ""}">${label}<input data-f="${key}" value="${esc(val(m[key]))}" placeholder="${esc(opts.ph || "")}">${opts.hint ? `<span class="hint">${opts.hint}</span>` : ""}</label>`;
  // SSL offloading starts ticked when the section has certificates or (frontend) an SSL listen address
  const useSsl = (m.certificates || []).length > 0 || (kind === "frontend" && (m.bind || []).some((b) => b.ssl));
  const chk = (key, label, hint) => `<label class="check full"><input type="checkbox" data-f="${key}" ${m[key] ? "checked" : ""}>${label}${hint ? `<span class="hint" style="margin-left:6px">${hint}</span>` : ""}</label>`;
  const sel = (key, label, options, hint) => `<label>${label}<select data-f="${key}">${options.map(([v, l]) => `<option value="${esc(v)}" ${val(m[key]) === v ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>${hint ? `<span class="hint">${hint}</span>` : ""}</label>`;
  const statusSel = `<label>Status<select data-f="disabled"><option value="" ${m.disabled ? "" : "selected"}>Active</option><option value="1" ${m.disabled ? "selected" : ""}>Disabled</option></select></label>`;
  // Certificates HAProxy can load: folders the config uses plus HAProxyUI's own folder, and the .pem files in them.
  const folders = d.cert_folders || [];
  const certHome = (folders[0] || {}).path || CERT_DIR;
  const day = (t) => t ? new Date(t * 1000).toLocaleDateString() : "";
  const certOpts = () => {
    const opts = [["", "— none —"]];
    folders.forEach((f) => {
      opts.push([f.path, `All certificates in ${f.path} (${f.files.length})`]);
      f.files.forEach((c) => opts.push([c.path, `${c.path.split("/").pop()} — ${c.cn || (c.san || [])[0] || "no name"}${c.not_after ? `, expires ${day(c.not_after)}` : ""}${c.not_after && c.not_after * 1000 < Date.now() ? " (EXPIRED)" : ""}`]));
    });
    (m.certificates || []).forEach((p) => { if (p && !opts.some((o) => o[0] === p)) opts.push([p, `${p} (not readable by HAProxyUI)`]); });
    return opts;
  };
  const modeSel = sel("mode", "Mode", [["", "Inherit from defaults"], ["http", "http (layer 7)"], ["tcp", "tcp (layer 4)"]]);

  let html = `<div class="page-head" style="margin-bottom:12px"><div><h2 style="margin:0;font-size:18px">${isNew ? `New ${title}` : `Edit ${title} <span class="mono">${esc(name)}</span>`}</h2>
      <div class="muted"><a href="${base}">← Frontends &amp; backends</a></div></div></div>
    <form id="sec-form" class="grid" style="gap:16px" onsubmit="return false">
    <fieldset><legend>${kind === "backend" ? "Backend server pool" : "General"}</legend><div class="form-grid">
      ${txt("name", "Name", { ph: kind === "backend" ? "organizr_pool" : "organizr-LAN" })}${txt("description", "Description")}
      ${kind === "shared" ? sel("primary", "Primary frontend", d.frontends.map((f) => [f.name, `${f.name} — ${f.bind.map((b) => (b.address || "*") + ":" + b.port).join(", ")}`]),
          "The frontend whose IP:port this site shares. Its ACLs and actions are merged into it.") : statusSel + modeSel}
    </div></fieldset>`;

  if (kind === "frontend") html += `
    <fieldset><legend>Listen addresses</legend><div id="binds"></div>
      <p class="hint">Address <span class="mono">*</span> listens on every IP of the host. <b>SSL</b> listen addresses use the certificates picked under SSL offloading.</p></fieldset>`;
  if (kind !== "backend") html += `
    <fieldset><legend><label class="legend-check"><input type="checkbox" id="ssl-use" ${useSsl ? "checked" : ""}>SSL offloading</label></legend>
      <p class="hint" id="ssl-off-note" style="margin:0"></p>
      <div class="form-grid" id="ssl-body">
      <label>Certificate<select id="cert-main"></select>
        <span class="hint">${kind === "shared" ? "Added to the primary frontend's SSL listen addresses; HAProxy picks the certificate by SNI."
          : "A folder loads every certificate in it; HAProxy picks one by SNI. Shared frontends add their own certificates."}</span></label>
      <label id="cert-other-wrap">Certificate path<input id="cert-other" placeholder="${esc(certHome)}site.pem"></label>
      ${chk("cert_acl_cn", "Add ACL for certificate CommonName", `Only this ${title}'s actions run for requests whose Host is the certificate's CommonName`)}
      ${chk("cert_acl_san", "Add ACL for certificate Subject Alternative Names", "Same, for every name on the certificate (wildcards match any subdomain)")}
      ${txt("sni_filter", "SNI filter", { ph: "plex.example.com   or   *.example.com !public.example.com",
        hint: "Serve these certificates only for these names (crt-list SNI filter). Blank = the names on the certificates." })}
      <label class="check" style="align-self:end"><input type="checkbox" data-f="ocsp" ${m.ocsp ? "checked" : ""}>OCSP stapling
        <span class="hint" style="margin-left:6px">HAProxy fetches and refreshes OCSP responses itself (<span class="mono">ocsp-update on</span>)</span></label>
      <div class="full"><div class="hint" style="margin-bottom:6px">Additional certificates</div><div id="cert-more"></div></div>
      ${chk("cert_acl_more_cn", "Add ACL for the additional certificates' CommonName")}
      ${chk("cert_acl_more_san", "Add ACL for the additional certificates' Subject Alternative Names")}
      ${txt("ssl_options", "Advanced certificate-specific SSL options", { full: true, ph: "alpn h2,http/1.1 ciphers ECDHE+AESGCM ssl-min-ver TLSv1.2",
        hint: "Options for these certificates only, separated by spaces: alpn, ciphers, ciphersuites, curves, ssl-min-ver, ssl-max-ver, no-ca-names, …" })}
      <p class="hint full" id="cert-note"></p>
    </div></fieldset>`;
  if (kind === "backend") html += `
    <fieldset><legend>Server list</legend><div id="servers"></div>
      <p class="hint"><b>backup</b> servers only get traffic when every active one is down; <b>disabled</b> ones get none. <b>Encrypt (SSL)</b> encrypts traffic to the server
        (adds <span class="mono">verify none</span>, as pfSense does, unless you set <span class="mono">verify</span> yourself). <b>SSL checks</b> runs health checks over SSL;
        encrypted servers already get them. Whether servers are checked at all is the <b>Health check method</b> under Health checking.</p></fieldset>
    <fieldset><legend>Load balancing (when several servers are defined)</legend><div id="balance"></div></fieldset>`;

  html += `<fieldset><legend>${kind === "backend" ? "Access control lists and actions" : "Access control lists and actions"}</legend>
      <div class="hint" style="margin-bottom:6px">ACLs define conditions. ACLs with the same name are combined with OR.</div><div id="acls"></div>
      <div class="hint" style="margin:14px 0 6px">Actions run when their condition matches. List several ACL names to require all of them, <span class="mono">!name</span> to negate one,
        <span class="mono">||</span> for OR. Empty = always.</div><div id="actions"></div>
      ${kind === "frontend" ? `<div class="form-grid" style="margin-top:14px">${sel("default_backend", "Default backend", [["", "None"], ...backends.map((b) => [b, b])],
          "Used when no action above picked a backend. With shared frontends this can stay None.")}</div>` : ""}
    </fieldset>`;

  if (kind === "frontend" && !isNew) {
    const shared = d.shared.filter((x) => x.primary === name);
    html += `<fieldset><legend>Shared frontends</legend>${shared.length ? shared.map((x) => `<div><a href="${base}/shared/${encodeURIComponent(x.name)}">${esc(x.name)}</a>
        <span class="muted">${esc(x.description || "")}</span></div>`).join("") : `<span class="muted">None.</span>`}
      <div style="margin-top:8px"><a class="btn small" href="${base}/shared?primary=${encodeURIComponent(name)}">+ Add shared frontend</a></div></fieldset>`;
  }
  if (kind === "backend") html += `
    <fieldset><legend>Timeout / retry settings</legend><div class="form-grid">
      ${txt("timeout_connect", "Connection timeout", { ph: "5s", hint: "Give up if the connection to a server doesn't complete in this time. Blank = from defaults." })}
      ${txt("timeout_server", "Server timeout", { ph: "30s", hint: "How long to wait for data from the server. Blank = from defaults." })}
      ${txt("retries", "Retries", { ph: "3", hint: "Connection attempts after a failure, possibly on another server." })}
    </div></fieldset>
    <fieldset><legend>Health checking</legend><div class="form-grid">
      <label>Health check method<select id="hc-method"><option value="none">None</option><option value="basic">Basic (TCP connect)</option><option value="http">HTTP</option><option value="ssl">SSL hello</option></select>
        <span class="hint">How every server in this backend is tested (<span class="mono">check</span> on each server). None = never marked down.</span></label>
      <label id="hc-http-wrap">HTTP check<input id="hc-http" placeholder="GET /health" value="${esc(m.httpchk || "")}"><span class="hint">Method and URI, e.g. <span class="mono">GET /health</span>. Blank = OPTIONS /.</span></label>
      <label>Check frequency<input id="hc-inter" placeholder="2s"><span class="hint">Time between checks (<span class="mono">inter</span>). Blank = 2s.</span></label>
      ${txt("timeout_check", "Check timeout", { ph: "", hint: "Blank = the connect/server timeouts." })}
      ${chk("log_checks", "Log checks", "Log every change of a server's health")}
    </div></fieldset>
    <fieldset><legend>Persistence</legend><div class="form-grid">
      <label class="check full"><input type="checkbox" id="cookie-on" ${m.cookie ? "checked" : ""}>Cookie persistence<span class="hint" style="margin-left:6px">Sets a cookie so a client keeps reaching the same server (http only)</span></label>
      <label class="full" id="cookie-wrap">Cookie settings<input data-f="cookie" value="${esc(m.cookie || "")}" placeholder="SERVERID insert indirect nocache"></label>
      <label>Stick table<select id="stick"><option value="">None</option><option value="src">Source IP</option><option value="custom">Custom</option></select>
        <span class="hint">Remembers which server each client used, in memory.</span></label><div></div>
      <label id="stick-t-wrap">stick-table<input data-f="stick_table" value="${esc(m.stick_table || "")}" placeholder="type ip size 200k expire 30m"></label>
      <label id="stick-o-wrap">stick on<input data-f="stick_on" value="${esc(m.stick_on || "")}" placeholder="src"></label>
    </div></fieldset>`;
  if (kind === "frontend") html += `
    <fieldset><legend>Options</legend><div class="form-grid">
      ${chk("forwardfor", "Add X-Forwarded-For header", "<span class='mono'>option forwardfor</span>")}
      ${chk("httplog", "Detailed HTTP logging", "<span class='mono'>option httplog</span>")}
      ${chk("http_server_close", "Close server connections after each response", "<span class='mono'>option http-server-close</span>")}
      ${txt("maxconn", "Max connections", { ph: "from defaults" })}${txt("timeout_client", "Client timeout", { ph: "30s" })}
      ${txt("timeout_http_request", "HTTP request timeout", { ph: "10s", hint: "Time a client gets to send its request headers" })}
    </div></fieldset>`;
  if (kind !== "shared") html += `
    <fieldset><legend>Error files</legend><div id="errorfiles"></div>
      <p class="hint">Replace HAProxy's own error pages, e.g. the 503 sent when no server is available. The file is read when HAProxy starts.</p></fieldset>`;
  html += `
    <fieldset><legend>Advanced</legend><label class="full">Other lines in this ${title}<textarea data-f="other" class="code" style="min-height:110px" spellcheck="false"
      placeholder="Any haproxy.cfg lines the form doesn't cover, one per line">${esc(m.other || "")}</textarea>
      <span class="hint">Kept as written, including comments. Lines the form understands are shown in the fields above instead.</span></label></fieldset>
    </form>
    <div class="row sticky-actions">
      ${isNew ? "" : `<button class="btn danger" id="sec-del" style="margin-right:auto">Delete ${title}</button>`}
      <a class="btn ghost" href="${base}">Cancel</a>
      <button class="btn" data-go="validate">Validate</button>
      <button class="btn" data-go="save">Save…</button>
      <button class="btn primary" data-go="save_reload">Save &amp; reload…</button>
    </div>
    <div id="sec-steps"></div>`;
  $("#tab").innerHTML = html;

  // ----- wire up -----
  $$("#sec-form [data-f]").forEach((inp) => {
    const ev = inp.type === "checkbox" || inp.tagName === "SELECT" ? "change" : "input";
    inp.addEventListener(ev, () => {
      const k = inp.dataset.f;
      m[k] = inp.type === "checkbox" ? inp.checked : k === "disabled" ? inp.value === "1" : inp.value;
    });
  });
  if (kind === "frontend") rowsTable($("#binds"), "bind-rows", [
    { key: "address", label: "Address", ph: "* or 192.168.1.50", width: "22%" },
    { key: "port", label: "Port", ph: "443", width: "11%" },
    { key: "ssl", label: "SSL", type: "check", width: "60px", onChange: (it) => {
      if (it.ssl && !certMain()) setCertMain(certHome);
      certNote();
      if (it.ssl && !it.options) { it.options = "alpn h2,http/1.1"; return true; }
    } },
    { key: "options", label: "Other options", ph: "alpn h2,http/1.1" },
  ], m.bind, "Add listen address", () => ({ address: "*", port: "", ssl: false, options: "" }));

  // ----- SSL offloading: certificates[0] is the main pick, the rest are "additional" rows
  let certMain = () => "", setCertMain = () => {}, certNote = () => {};
  const moreCerts = [];
  if (kind !== "backend") {
    const selEl = $("#cert-main"), other = $("#cert-other");
    const fill = (v) => {
      const opts = certOpts();
      const known = opts.some((o) => o[0] === v);
      selEl.innerHTML = opts.map(([ov, ol]) => `<option value="${esc(ov)}">${esc(ol)}</option>`).join("") + `<option value="__other">Other path…</option>`;
      selEl.value = known ? v : "__other";
      other.value = known ? "" : v;
      $("#cert-other-wrap").classList.toggle("hidden", known);
    };
    certMain = () => selEl.value === "__other" ? other.value.trim() : selEl.value;
    setCertMain = (v) => { fill(v); certNote(); };
    certNote = () => {
      const msgs = [], on = $("#ssl-use").checked;
      $("#ssl-body").classList.toggle("hidden", !on);
      const sslBinds = kind === "frontend" && (m.bind || []).some((b) => b.ssl);
      $("#ssl-off-note").innerHTML = on ? "" : (sslBinds
        ? `<span class="lvl-warning">A listen address has SSL ticked but there's no certificate: tick SSL offloading, or untick SSL on the listen addresses.</span>`
        : `Tick to terminate HTTPS here with ${kind === "shared" ? "this site's" : "this frontend's"} certificates.`);
      const fe = kind === "shared" ? d.frontends.find((f) => f.name === m.primary) : m;
      const ssl = fe && (fe.bind || []).some((b) => b.ssl);
      const any = certMain() || moreCerts.some((c) => c.path);
      if (kind === "shared" && any && !ssl) msgs.push(`Frontend ${esc(m.primary)} has no SSL listen address, so these certificates won't be used.`);
      const acl = m.cert_acl_cn || m.cert_acl_san || m.cert_acl_more_cn || m.cert_acl_more_san;
      if ((m.cert_acl_more_cn || m.cert_acl_more_san) && !moreCerts.some((c) => c.path)) msgs.push("Add an additional certificate for its ACL options.");
      if ((m.sni_filter || "").trim() || m.ocsp || (m.ssl_options || "").trim())
        msgs.push(`SNI filter, OCSP and SSL options need a crt-list: the frontend's SSL listen addresses then load a generated
          <span class="mono">crt-lists/${esc(kind === "shared" ? m.primary : m.name || "frontend")}-….crtlist</span> next to haproxy.cfg instead of <span class="mono">crt</span> options.`);
      if (acl && !any) msgs.push("Pick a certificate for the certificate ACLs.");
      if (acl && any) msgs.push(`Generates <span class="mono">acl aclcrt_${esc(m.name || "name")}</span> from the certificates' host names and adds it to every action's condition (except <span class="mono">unless</span> ones).`);
      $("#cert-note").innerHTML = msgs.join("<br>");
    };
    (m.certificates || []).slice(1).forEach((p) => moreCerts.push({ path: p }));
    fill((m.certificates || [])[0] || "");
    selEl.addEventListener("change", () => { $("#cert-other-wrap").classList.toggle("hidden", selEl.value !== "__other"); certNote(); });
    other.addEventListener("input", certNote);
    $("#ssl-use").addEventListener("change", certNote);
    if (kind === "frontend") $("#binds").addEventListener("change", certNote);
    rowsTable($("#cert-more"), "cert-rows", [{ key: "path", label: "Certificate", type: "select", options: certOpts }],
      moreCerts, "Add certificate", () => ({ path: "" }), certNote);
    $$("[data-f=cert_acl_cn], [data-f=cert_acl_san], [data-f=cert_acl_more_cn], [data-f=cert_acl_more_san], [data-f=sni_filter], [data-f=ocsp], [data-f=ssl_options], [data-f=primary], [data-f=name]").forEach((i) => i.addEventListener(i.tagName === "INPUT" && i.type !== "checkbox" ? "input" : "change", certNote));
    certNote();
  }

  let drawServers;
  if (kind === "backend") {
    drawServers = rowsTable($("#servers"), "srv-rows", [
      { key: "mode", label: "Mode", type: "select", options: [["active", "active"], ["backup", "backup"], ["disabled", "disabled"]], width: "100px" },
      { key: "name", label: "Name", ph: "web1", width: "13%" },
      { key: "address", label: "Address", ph: "192.168.1.20", width: "17%" },
      { key: "port", label: "Port", ph: "80", width: "8%" },
      { key: "ssl", label: "Encrypt (SSL)", type: "check", width: "84px", onChange: (it) => { if (it.ssl && !/(^|\s)verify\s/.test(it.options || "")) { it.options = ((it.options || "") + " verify none").trim(); return true; } } },
      { key: "check_ssl", label: "SSL checks", type: "check", width: "70px" },
      { key: "weight", label: "Weight", ph: "1", width: "64px" },
      { key: "options", label: "Other options", ph: "inter 3s fall 2 rise 2" },
    ], m.server, "Add server", () => ({ mode: "active", name: "", address: "", port: "", ssl: false, check_ssl: false, check: $("#hc-method").value !== "none", weight: "", options: "" }));

    // Balance radios
    const cur = (m.balance || "").split(/\s+/)[0];
    const known = BALANCE.some((b) => b[0] === cur);
    const uriArgs = cur === "uri" ? (m.balance || "").split(/\s+/).slice(1) : [];
    const argVal = (k) => { const i = uriArgs.indexOf(k); return i >= 0 ? uriArgs[i + 1] || "" : ""; };
    $("#balance").innerHTML = BALANCE.map(([v, l, h]) => `<label class="radio"><input type="radio" name="bal" value="${v}" ${(known ? cur === v : false) ? "checked" : ""}>
        <span><b>${l}</b><span class="hint">${h}</span></span></label>`).join("")
      + `<div id="uri-opts" class="form-grid" style="margin:4px 0 0 28px;max-width:520px"><label>Len (optional)<input id="uri-len" value="${esc(argVal("len"))}"></label>
          <label>Depth (optional)<input id="uri-depth" value="${esc(argVal("depth"))}"></label>
          <label class="check full"><input type="checkbox" id="uri-whole" ${uriArgs.includes("whole") ? "checked" : ""}>Use the whole URI, including the query string</label></div>`
      + `<label class="radio"><input type="radio" name="bal" value="custom" ${known ? "" : "checked"}><span><b>Custom</b><span class="hint">Any other <span class="mono">balance</span> algorithm</span></span></label>
        <input id="bal-custom" value="${esc(known ? "" : m.balance || "")}" placeholder="hdr(host)" style="margin-left:28px;max-width:320px">`;
    const syncBal = () => {
      const pick = $$("[name=bal]").find((r) => r.checked)?.value ?? "";
      $("#uri-opts").classList.toggle("hidden", pick !== "uri"); $("#bal-custom").classList.toggle("hidden", pick !== "custom");
      if (pick === "uri") m.balance = ["uri", $("#uri-len").value && `len ${$("#uri-len").value}`, $("#uri-depth").value && `depth ${$("#uri-depth").value}`, $("#uri-whole").checked && "whole"].filter(Boolean).join(" ");
      else if (pick === "custom") m.balance = $("#bal-custom").value;
      else m.balance = pick;
    };
    $$("#balance input").forEach((i) => i.addEventListener(i.type === "radio" || i.type === "checkbox" ? "change" : "input", syncBal));
    syncBal();

    // Health check method + frequency (inter on default-server)
    // pfSense sets health checks per backend: "check" goes on every server. Servers checked differently
    // in haproxy.cfg keep their own setting until another method is picked.
    const checked = m.server.filter((sv) => sv.check).length;
    const mixed = checked > 0 && checked < m.server.length;
    if (mixed) $("#hc-method").insertAdjacentHTML("afterbegin", `<option value="mixed">Some servers only (${checked} of ${m.server.length}, kept as they are)</option>`);
    const method = mixed ? "mixed" : m.server.length && !checked ? "none" : m.httpchk != null ? "http" : m.ssl_hello_chk ? "ssl" : "basic";
    $("#hc-method").value = method;
    const ds = (m.default_server || "").split(/\s+/).filter(Boolean);
    const di = ds.indexOf("inter");
    $("#hc-inter").value = di >= 0 ? ds[di + 1] || "" : "";
    const syncHc = () => {
      const mth = $("#hc-method").value;
      $("#hc-http-wrap").classList.toggle("hidden", mth !== "http");
      m.httpchk = mth === "http" ? $("#hc-http").value.trim() : null;
      m.ssl_hello_chk = mth === "ssl";
      if (mth !== "mixed") m.server.forEach((sv) => { sv.check = mth !== "none"; });
      $("#hc-inter").closest("label").classList.toggle("hidden", mth === "none");
      const words = (m.default_server || "").split(/\s+/).filter(Boolean);
      const i = words.indexOf("inter");
      if (i >= 0) words.splice(i, 2);
      if ($("#hc-inter").value.trim()) words.push("inter", $("#hc-inter").value.trim());
      m.default_server = words.join(" ");
    };
    ["#hc-method", "#hc-http", "#hc-inter"].forEach((q) => $(q).addEventListener(q === "#hc-method" ? "change" : "input", syncHc));
    syncHc();

    // Cookie persistence: also gives each server its "cookie <name>"
    const syncCookie = () => {
      const on = $("#cookie-on").checked;
      $("#cookie-wrap").classList.toggle("hidden", !on);
      if (on && !m.cookie) { m.cookie = "SERVERID insert indirect nocache"; $("[data-f=cookie]").value = m.cookie; }
      if (!on) m.cookie = "";
      m.server.forEach((sv) => {
        const has = /(^|\s)cookie\s+\S+/.test(sv.options || "");
        if (on && !has && sv.name) sv.options = ((sv.options || "") + ` cookie ${sv.name}`).trim();
        if (!on && has) sv.options = (sv.options || "").replace(/(^|\s)cookie\s+\S+/, "").trim();
      });
      drawServers();
    };
    $("#cookie-on").addEventListener("change", syncCookie);
    $("#cookie-wrap").classList.toggle("hidden", !m.cookie);

    const stickMode = !m.stick_table && !m.stick_on ? "" : m.stick_on === "src" && m.stick_table === "type ip size 200k expire 30m" ? "src" : "custom";
    $("#stick").value = stickMode;
    const syncStick = (init) => {
      const v = $("#stick").value;
      $("#stick-t-wrap").classList.toggle("hidden", v !== "custom"); $("#stick-o-wrap").classList.toggle("hidden", v !== "custom");
      if (init === true) return;
      if (v === "") { m.stick_table = ""; m.stick_on = ""; }
      if (v === "src") { m.stick_table = "type ip size 200k expire 30m"; m.stick_on = "src"; }
      $("[data-f=stick_table]").value = m.stick_table; $("[data-f=stick_on]").value = m.stick_on;
    };
    $("#stick").addEventListener("change", syncStick);
    syncStick(true);
  }

  const rowOk = { confirm: () => $("[data-go=save]").click(), confirmTitle: "Review and save (no reload)" };
  rowsTable($("#acls"), "acl-rows", aclCols(), acls, "Add ACL", () => ({ name: "", fetch: "hdr(host)", value: "", cs: false, not: false }), null, rowOk);
  rowsTable($("#actions"), "act-rows", actionCols(backends, kind === "backend"), actions, "Add action",
    () => ({ type: kind === "backend" ? "http-request set-header" : "use_backend", custom: "", params: "", condition: acls.length ? acls[acls.length - 1].name : "" }), null, rowOk);
  if (kind !== "shared") rowsTable($("#errorfiles"), "err-rows", [
    { key: "code", label: "Status code", ph: "503", width: "120px" },
    { key: "file", label: "File", ph: "/usr/local/etc/haproxy/errors/503.http" },
  ], m.errorfile, "Add error file", () => ({ code: "", file: "" }));

  // ----- save -----
  const model = () => {
    const out = JSON.parse(JSON.stringify(m));
    out.acl = acls.map(aclFromForm);
    out.action = actions.map(actionFromForm);
    if (kind === "backend" && $("#hc-method").value !== "mixed") out.server.forEach((sv) => { sv.check = $("#hc-method").value !== "none"; });
    if (kind !== "backend") out.certificates = [certMain(), ...moreCerts.map((c) => c.path)].filter(Boolean);
    if (kind !== "backend" && !$("#ssl-use").checked)   // offloading off: no certificates or certificate settings
      Object.assign(out, { certificates: [], cert_acl_cn: false, cert_acl_san: false, cert_acl_more_cn: false,
                           cert_acl_more_san: false, sni_filter: "", ocsp: false, ssl_options: "" });
    return out;
  };
  const preview = (del) => api(`/api/servers/${s.id}/sections/preview`, { method: "POST", body: { kind, original: name, model: del ? null : model(), delete: !!del } });
  const showSteps = (r) => {
    $("#sec-steps").innerHTML = r.steps.map((x) => `<div style="margin-top:12px"><b>${esc(x.step)}</b> <span class="${x.ok ? "" : "lvl-critical"}">${x.ok ? "ok" : "failed"}</span>
      ${x.command ? `<span class="muted mono"> $ ${esc(x.command)}</span>` : ""}
      ${((x.stdout || "") + (x.stderr || "")).trim() ? `<pre class="out">${esc(((x.stdout || "") + "\n" + (x.stderr || "")).trim())}</pre>` : ""}</div>`).join("");
  };
  const apply = async (p, mode, btn) => busy(btn, async () => {
    const r = await api(`/api/servers/${s.id}/config`, { method: "POST", body: { content: p.content, mode, source: "form", summary: p.summary, base_sha: p.base_sha, files: p.files } });
    showSteps(r);
    toast(r.ok ? p.summary : "Not applied: see the details below", r.ok ? "ok" : "err");
    if (r.change) showChange(r.change);
    if (r.ok) {
      const newName = model().name;
      location.hash = p.deleted ? base : `${base}/${kind}/${encodeURIComponent(newName)}`;
      if (!p.deleted && newName === name) route();
    }
  });
  const confirmApply = (p, mode, btn) => {
    if (!p.diff) return toast("Nothing changed.");
    const label = { save: "Save", save_reload: "Save & reload" }[mode];
    openModal(`<h2>${esc(p.summary)}</h2>
      ${p.references && p.references.length ? `<div class="card lvl-warning" style="margin-bottom:10px">Still used by: ${esc(p.references.join(", "))}. HAProxy will reject the config until those point elsewhere.</div>` : ""}
      <p class="muted" style="margin-top:0"><span class="d-add-t">+${p.added}</span> <span class="d-del-t">−${p.removed}</span> lines in haproxy.cfg.
        It is checked with <span class="mono">haproxy -c</span> first; if HAProxy rejects it, nothing changes.
        ${mode === "save" ? "HAProxy keeps running the old config until the next reload." : "A reload is graceful: open connections finish on the old config."}</p>
      ${diffHtml(p.diff)}
      ${Object.entries(p.files || {}).map(([f, text]) => `<p class="muted" style="margin:12px 0 4px">Writes <span class="mono">${esc(f)}</span>:</p>
        <pre class="out">${esc(text)}</pre>`).join("")}
      <div class="modal-actions"><button class="btn" id="rv-cancel">Cancel</button><button class="btn primary" id="rv-apply">${label}</button></div>`);
    $("#rv-cancel").onclick = closeModal;
    $("#rv-apply").onclick = () => { closeModal(); apply(p, mode, btn); };
  };
  $$("[data-go]").forEach((b) => b.onclick = () => busy(b, async () => {
    const p = await preview(false);
    if (b.dataset.go === "validate") {
      const r = await api(`/api/servers/${s.id}/config`, { method: "POST", body: { content: p.content, mode: "validate", files: p.files } });
      showSteps(r);
      return toast(r.ok ? "HAProxy accepts this configuration" : "HAProxy rejected it: see the details below", r.ok ? "ok" : "err");
    }
    confirmApply(p, b.dataset.go, b);
  }));
  if (!isNew) $("#sec-del").onclick = (e) => busy(e.target, async () => {
    const extra = kind === "frontend" && orig.shared && orig.shared.length ? `\n\nIts shared frontends (${orig.shared.join(", ")}) are deleted with it.` : "";
    if (!confirm(`Delete ${title} ${name}?${extra}`)) return;
    const p = await preview(true);
    p.deleted = true;
    confirmApply(p, "save_reload", e.target);
  });
}
