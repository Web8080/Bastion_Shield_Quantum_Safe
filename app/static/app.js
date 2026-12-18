/* Author: Victor Ibhafidon in collaboration with Muse */
"use strict";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let lastFindings = [];
const crqc = () => $("#crqc").value;

async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}
const post = (path, body) => api(path, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})});

document.querySelectorAll("#tabs button").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + btn.dataset.view));
  });
});
$("#crqc").addEventListener("change", refresh);
$("#reset").addEventListener("click", async () => { await post("/api/reset-demo"); refresh(); });

function bars(el, obj) {
  const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map((e) => e[1]));
  el.innerHTML = entries.map(([k, v]) =>
    `<div class="bar-row"><span>${esc(k)}</span><div class="bar"><i style="width:${100 * v / max}%"></i></div><b>${v}</b></div>`).join("") || "<p class='muted'>No data.</p>";
}

async function loadOverview() {
  const o = await api(`/api/overview?crqc_year=${crqc()}`);
  const cards = [
    [o.total_assets, "Cryptographic assets", "in the inventory"],
    [o.quantum_vulnerable, "Quantum-vulnerable", "RSA, ECC, DH or broken classical"],
    [o.readiness_percent + "%", "Hybrid or migrated", `${o.hybrid_or_migrated} of ${o.total_assets} assets`],
    [o.exposure_index, "Exposure index", "mean priority score, 0 to 100"],
    [o.mosca_breaches, "Mosca breaches", "shelf life plus migration exceeds time to CRQC"],
    [o.critical_band + o.high_band, "Critical or high band", `${o.critical_band} critical, ${o.high_band} high`],
  ];
  $("#kpis").innerHTML = cards.map(([v, l, s]) =>
    `<div class="card"><div class="value">${esc(v)}</div><div class="label">${esc(l)}</div><div class="sub">${esc(s)}</div></div>`).join("");
  $("#top-priorities").innerHTML = o.top_priorities.map((a) => `
    <div class="priority"><div><b>${esc(a.name)}</b> <span class="pill ${a.risk.band}">${a.risk.band}</span>
      <small>${esc(a.algorithm)} on ${esc(a.system)}. ${esc(a.risk.replacement)}. ${esc(a.risk.phase)}.</small></div>
      <div class="score">${a.risk.score}</div></div>`).join("");
  bars($("#by-algorithm"), o.by_algorithm);
  bars($("#by-status"), o.by_status);
  const t = await api("/api/timelines");
  $("#timelines").innerHTML = t.timelines.map((x) => `
    <div class="timeline"><div class="date">${esc(x.date)}</div><div class="auth">${esc(x.authority)}</div>
    <div><b>${esc(x.milestone)}</b><br><span class="muted">${esc(x.detail)}</span></div></div>`).join("");
}

const STATUSES = ["not-started", "discovered", "planned", "in-progress", "hybrid-deployed", "migrated", "retired"];
async function loadAssets() {
  const {assets} = await api(`/api/assets?crqc_year=${crqc()}`);
  const q = $("#search").value.toLowerCase(), band = $("#band-filter").value;
  const rows = assets.filter((a) => (!band || a.risk.band === band) &&
    (!q || JSON.stringify(a).toLowerCase().includes(q)));
  $("#assets-table tbody").innerHTML = rows.map((a) => `<tr>
    <td><span class="score">${a.risk.score}</span><br><span class="pill ${a.risk.band}">${a.risk.band}</span></td>
    <td><b>${esc(a.name)}</b><br><span class="muted">${esc(a.system)}<br>${esc(a.owner)} · ${esc(a.vendor)}${a.depends_on ? "<br>Depends on " + esc(a.depends_on) : ""}</span></td>
    <td>${esc(a.algorithm)}<br><span class="muted">${esc(a.protocol)} ${esc(a.protocol_version)}</span></td>
    <td class="${esc(a.risk.quantum_status)}"><b>${esc(a.risk.quantum_status)}</b>${a.risk.cnsa2_approved ? "<br><span class='muted'>CNSA 2.0</span>" : ""}${a.risk.ncsc_recommended ? "<br><span class='muted'>NCSC recommended</span>" : ""}</td>
    <td>${esc(a.criticality)}<br><span class="muted">${esc(a.exposure)}${a.harvest_now_decrypt_later ? "<br>HNDL exposed" : ""}</span></td>
    <td>${a.shelf_life_years} yrs<br><span class="muted">migrate ${a.migration_years} yrs</span></td>
    <td>${a.risk.mosca.already_too_late && a.risk.quantum_status === "vulnerable"
      ? "<span class='pill critical'>act now</span>" : "<span class='pill low'>in window</span>"}
      <br><span class="muted">X+Y ${a.risk.mosca.x_plus_y} vs Z ${a.risk.mosca.years_to_crqc_assumption}</span></td>
    <td>${esc(a.risk.replacement)}<br><span class="muted">${esc(a.risk.phase)}</span></td>
    <td><select data-status="${a.id}">${STATUSES.map((s) =>
      `<option ${s === a.status ? "selected" : ""}>${s}</option>`).join("")}</select></td></tr>`).join("");
  document.querySelectorAll("[data-status]").forEach((sel) => sel.addEventListener("change", async () => {
    await post(`/api/assets/${sel.dataset.status}/status`, {status: sel.value});
    refresh();
  }));
}
$("#search").addEventListener("input", loadAssets);
$("#band-filter").addEventListener("change", loadAssets);

$("#add-asset").addEventListener("submit", async (e) => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target).entries());
  data.shelf_life_years = Number(data.shelf_life_years);
  data.migration_years = Number(data.migration_years);
  data.harvest_now_decrypt_later = data.harvest_now_decrypt_later ? 1 : 0;
  data.status = "discovered"; data.protocol_version = "";
  await post("/api/assets", data);
  e.target.reset();
  refresh();
});

function renderFindings(result) {
  lastFindings = result.findings || [];
  $("#scan-summary").textContent = result.error ? result.error :
    `${lastFindings.length} findings${result.files_scanned ? ` across ${result.files_scanned} files` : ""}.`;
  $("#scan-results").innerHTML = lastFindings.map((f) => `<div class="finding">
    <b>${esc(f.algorithm)}</b> <span class="${esc(f.quantum_status)}">${esc(f.quantum_status)}</span>
    <span class="muted">${esc(f.source)}:${f.line} · score ${f.score}</span>
    <br><code>${esc(f.evidence)}</code>
    <small>${esc(f.note)} Replacement: ${esc(f.replacement)}</small></div>`).join("");
  $("#scan-import").hidden = !lastFindings.some((f) => f.quantum_status !== "resistant");
}
$("#scan-paste").addEventListener("click", async () =>
  renderFindings(await post("/api/scan/text", {text: $("#scan-text").value})));
$("#scan-dir").addEventListener("click", async () =>
  renderFindings(await post("/api/scan/directory", {path: $("#scan-path").value})));
$("#scan-import").addEventListener("click", async () => {
  const r = await post("/api/scan/import", {findings: lastFindings});
  $("#scan-summary").textContent = `Imported ${r.created} discovered assets into the inventory.`;
  refresh();
});
$("#scan-sample").addEventListener("click", () => {
  $("#scan-text").value = [
    "ssl_protocols TLSv1.2 TLSv1.3;",
    "ssl_certificate /etc/ssl/rsa-2048.crt;",
    "const { generateKeyPair } = require('crypto'); generateKeyPair('rsa', { modulusLength: 2048 });",
    "KeyPairGenerator.getInstance(\"RSA\"); MessageDigest.getInstance(\"SHA-1\");",
    "const cipher = createCipheriv('aes-128-cbc', key, iv);",
    "// pilot: X25519MLKEM768 enabled on staging, ML-DSA-65 for document signing",
  ].join("\n");
});

async function loadPlan() {
  const plan = await api(`/api/plan?crqc_year=${crqc()}`);
  const titles = {
    wave_2_by_2031_highest_priority: "Wave 2: highest priority, migrate by 1 Jan 2031 (NCSC)",
    wave_3_by_2035_complete: "Wave 3: plan by 2028, complete by 2035 (NCSC)",
    done_or_hybrid: "Hybrid deployed or migrated",
  };
  $("#plan-waves").innerHTML = Object.entries(titles).map(([key, title]) => `
    <div class="panel"><h2>${title} (${plan.waves[key].length})</h2>
    ${plan.waves[key].map((a) => `<div class="priority"><div><b>${esc(a.name)}</b>
      <small>${esc(a.algorithm)} to ${esc(a.risk.replacement)}. Owner ${esc(a.owner)}. Status ${esc(a.status)}.
      ${a.risk.mosca.already_too_late ? "Mosca breach: " + esc(a.risk.mosca.verdict) : ""}</small></div>
      <div class="score">${a.risk.score}</div></div>`).join("") || "<p class='muted'>Nothing in this wave.</p>"}
    </div>`).join("");
}

async function loadDependencies() {
  const d = await api(`/api/dependencies?crqc_year=${crqc()}`);
  $("#blockers").innerHTML = d.blockers.map(([name, count]) =>
    `<div class="priority"><div><b>${esc(name)}</b><small>${count} asset${count > 1 ? "s" : ""} depend on this. Its migration unblocks them.</small></div>
     <div class="score">${count}</div></div>`).join("");
  $("#dep-edges").innerHTML = d.edges.map((e) =>
    `<div class="edge">${esc(e.from)} <span>depends on</span> ${esc(e.to)} <span class="muted">(priority ${e.risk})</span></div>`).join("");
}

async function loadAgility() {
  const {policies} = await api("/api/policies");
  $("#policies").innerHTML = policies.map((p) => `<div class="policy">
    <div><b>${esc(p.name)}</b> <span class="pill minimal">${esc(p.mode)}</span><small>${esc(p.rule)}</small></div>
    <button class="switch ${p.enabled ? "on" : ""}" data-policy="${p.id}" aria-label="Toggle ${esc(p.name)}"></button></div>`).join("");
  document.querySelectorAll("[data-policy]").forEach((btn) => btn.addEventListener("click", async () => {
    await post(`/api/policies/${btn.dataset.policy}/toggle`);
    loadAgility(); loadAudit();
  }));
  const {algorithms} = await api("/api/algorithms");
  $("#algorithm-select").innerHTML = algorithms.map((a) => `<option>${esc(a.name)}</option>`).join("");
  $("#algorithms-table tbody").innerHTML = algorithms.map((a) => `<tr>
    <td><b>${esc(a.name)}</b></td><td>${esc(a.family)}</td><td>${esc(a.standard)}</td>
    <td class="${esc(a.quantum_status)}"><b>${esc(a.quantum_status)}</b></td>
    <td>${a.cnsa2_approved ? "Yes" : "No"}</td><td>${a.ncsc_recommended ? "Yes" : "No"}</td>
    <td>${esc(a.replacement)}<br><span class="muted">${esc(a.notes)}</span></td></tr>`).join("");
}

$("#run-lab").addEventListener("click", async () => {
  $("#lab-output").textContent = "Running...";
  const r = await api("/api/lab/hybrid");
  $("#lab-output").textContent = JSON.stringify(r, null, 2);
});

$("#run-dsa").addEventListener("click", async () => {
  $("#dsa-output").textContent = "Signing...";
  const r = await post("/api/lab/mldsa", {message: $("#dsa-message").value});
  $("#dsa-output").textContent = JSON.stringify(r, null, 2);
});

$("#scan-tls").addEventListener("click", async () => {
  $("#tls-output").textContent = "Connecting...";
  try {
    const r = await post("/api/scan/tls", {host: $("#tls-host").value});
    $("#tls-output").textContent = JSON.stringify(r, null, 2);
  } catch (e) { $("#tls-output").textContent = "Scan failed: " + e.message; }
});
$("#vendor-letters").addEventListener("click", async () => {
  const r = await api("/api/vendor-letters");
  const el = $("#letters-output");
  el.hidden = false;
  el.textContent = r.letters.map((l) => `=== ${l.vendor} (${l.systems} systems) ===\n${l.letter}`).join("\n\n");
});

async function loadAudit() {
  const a = await api("/api/audit");
  $("#audit-verification").textContent =
    `HMAC-linked chain verification: ${a.verification.valid ? "VALID" : "BROKEN at entry " + a.verification.broken_at}, ${a.verification.entries} entries.`;
  $("#audit-table tbody").innerHTML = a.entries.map((e) => `<tr>
    <td>${esc(e.ts.replace("T", " ").slice(0, 19))}</td><td>${esc(e.actor)}</td>
    <td>${esc(e.action)}</td><td>${esc(e.detail)}</td>
    <td><code>${esc(e.entry_hash.slice(0, 16))}...</code></td></tr>`).join("");
}

async function refresh() {
  await Promise.all([loadOverview(), loadAssets(), loadPlan(), loadDependencies(), loadAgility(), loadAudit()]);
}
refresh().catch((e) => { document.querySelector("main").insertAdjacentHTML("afterbegin",
  `<p class="notice">Failed to load: ${esc(e.message)}</p>`); });
