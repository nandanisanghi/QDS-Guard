/* QDS-Guard dashboard - vanilla JS, no dependencies. */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const NS = "http://www.w3.org/2000/svg";
let STATE = null;
let showTable = false;

const THREAT = {
  NONE: { label: "Accepted", tone: "good", icon: "✓" },
  FORGERY: { label: "Forgery", tone: "critical", icon: "✕" },
  IMPERSONATION_OR_TAMPERING: { label: "Impersonation / tampering", tone: "critical", icon: "✕" },
  REPLAY_ATTACK: { label: "Replay attack", tone: "critical", icon: "✕" },
  UNAUTHORIZED_VERIFICATION: { label: "Unauthorized verification", tone: "critical", icon: "✕" },
  QUANTUM_CHANNEL_MANIPULATION: { label: "Channel manipulation", tone: "critical", icon: "✕" },
  CHANNEL_DEGRADATION: { label: "Channel degradation", tone: "serious", icon: "!" },
  SIGNER_INCONSISTENCY_REPUDIATION: { label: "Signer inconsistency (repudiation)", tone: "critical", icon: "✕" },
};
const threatInfo = t => THREAT[t] || { label: t, tone: "warning", icon: "?" };
const badge = t => { const i = threatInfo(t); return `<span class="badge"><span class="ico ${i.tone}">${i.icon}</span>${i.label}</span>`; };
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x, d = 1) => (x == null ? "–" : (100 * x).toFixed(d) + "%");
const sci = x => (x == null ? "–" : x === 0 ? "0" : x >= 1e-3 ? x.toPrecision(3) : x.toExponential(2).replace("e", "×10^").replace(/\^\+?(-?\d+)/, (_, e) => sup(e)));
const sup = e => [...e].map(c => "⁰¹²³⁴⁵⁶⁷⁸⁹"["0123456789".indexOf(c)] ?? (c === "-" ? "⁻" : c)).join("");
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

// ------------------------------------------------------------------ api --
async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const r = await fetch(path, opt);
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
function toast(msg, err = false) {
  const t = $("#toast"); t.textContent = msg; t.className = "toast show" + (err ? " error" : "");
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.className = "toast"), 2600);
}
async function busy(btn, fn) {
  const old = btn?.innerHTML; if (btn) { btn.disabled = true; btn.innerHTML = `<span class="spinner"></span> Working…`; }
  try { return await fn(); } catch (e) { toast(e.message, true); } finally { if (btn) { btn.disabled = false; btn.innerHTML = old; } }
}

// ----------------------------------------------------------------- tabs --
$$(".tab").forEach(b => b.addEventListener("click", () => {
  $$(".tab").forEach(x => x.classList.toggle("active", x === b));
  $$(".tabpanel").forEach(p => p.classList.toggle("active", p.id === "tab-" + b.dataset.tab));
  if (b.dataset.tab === "ledger") loadLedger();
  if (b.dataset.tab === "analysis") loadAnalysis();
  if (b.dataset.tab === "circuit") loadCircuit();
}));
$("#theme-toggle").addEventListener("click", () => {
  const cur = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  document.documentElement.dataset.theme = cur === "dark" ? "light" : "dark";
  localStorage.setItem("qds-theme", document.documentElement.dataset.theme);
  render(); if (ANALYSIS) drawAnalysis(ANALYSIS); if (QASM) drawCircuit(QASM);
});
if (localStorage.getItem("qds-theme")) document.documentElement.dataset.theme = localStorage.getItem("qds-theme");

// --------------------------------------------------------------- render --
async function refresh() { STATE = await api("/api/status"); render(); }

function render() {
  const s = STATE; if (!s) return;
  // pills
  const sess = s.distribution?.session;
  $("#pill-session").innerHTML = !s.distributed ? `<span class="dot" style="background:var(--ink-2)"></span>Session: keys not distributed`
    : sess.accepted ? `<span class="dot" style="background:var(--good)"></span>Session: secure`
    : `<span class="dot" style="background:var(--critical)"></span>Session: aborted`;
  $("#pill-ledger").innerHTML = `<span class="dot" style="background:${s.ledger.valid ? "var(--good)" : "var(--critical)"}"></span>Ledger: ${s.ledger.blocks} blocks · ${s.ledger.valid ? "intact" : "TAMPERED at #" + s.ledger.first_bad}`;
  $("#pill-slots").textContent = `Key slots: ${s.slots_left}/${s.slots_total} free`;
  // selects
  const opts = s.recipients.map(n => `<option>${n}</option>`).join("");
  $$(".sel-recipients").forEach(sel => { const v = sel.value; sel.innerHTML = opts; if (s.recipients.includes(v)) sel.value = v; });
  if (!$("#atk-target").dataset.init) { $("#atk-target").value = s.recipients[s.recipients.length - 1]; $("#atk-target").dataset.init = 1; }
  // config form
  const f = $("#f-reset");
  for (const k of ["L", "n_slots", "recipients", "fidelity", "coalition_size"]) if (document.activeElement !== f[k]) f[k].value = s.config[k];
  f.symmetrize.checked = s.config.symmetrize;
  // tiles
  const checks = s.events.filter(e => e.kind !== "distribution");
  const ok = checks.filter(e => e.verdict.accepted).length;
  $("#t-total").textContent = checks.length;
  $("#t-ok").textContent = ok;
  $("#t-threat").textContent = checks.length - ok;
  const th = s.thresholds;
  $("#t-th").textContent = th ? `${pct(th.s_a)} / ${pct(th.s_v)}` : "–";
  $("#t-pf").textContent = th ? sci(th.forgery_exact) : "–";
  // distribution
  $("#btn-dist").disabled = s.distributed;
  $("#btn-dist").textContent = s.distributed ? "Keys distributed (reset for a new session)" : "Teleport public keys";
  const tb = $("#links tbody");
  tb.innerHTML = s.distribution ? Object.entries(s.distribution.links).map(([n, v]) =>
    `<tr><td>Alice → ${esc(n)}</td><td>${pct(v.rate, 2)}</td><td>${badge(v.threat)}</td></tr>`).join("") :
    `<tr><td colspan="3" class="hint">Not distributed yet.</td></tr>`;
  $("#session-verdict").innerHTML = s.distribution ?
    `${badge(sess.threat)}<div class="ev-reason">${esc(sess.reason)}</div>
     <div class="ev-meta">${s.distribution.teleported_qubits.toLocaleString()} qubits teleported in ${(s.distribution.time_ms / 1000).toFixed(2)} s</div>` : "";
  renderSigs(); renderFeed(); renderEventsChart();
}

function renderSigs() {
  const s = STATE, box = $("#sigs");
  if (!s.signatures.length) { box.innerHTML = `<p class="hint">No signatures yet.</p>`; return; }
  const opts = s.recipients.map(n => `<option>${n}</option>`).join("") + `<option>${s.outsider}</option>`;
  box.innerHTML = s.signatures.slice().reverse().map(g => `
    <div class="sig" data-id="${g.id}">
      <div class="sig-top"><span class="sig-msg">“${esc(g.message)}”</span><span class="sig-meta">${g.id}</span></div>
      <div class="sig-meta">${g.bits.length} bits · slots ${g.slots[0]}–${g.slots[1]} · ${g.qubits.toLocaleString()} revealed key qubits · digest ${g.digest}…</div>
      <div class="sig-actions">
        <select aria-label="Verifier">${opts}</select>
        <label><input type="checkbox"> forwarded</label>
        <button class="small">Verify</button>
      </div>
    </div>`).join("");
  $$(".sig", box).forEach(el => {
    const btn = $("button", el);
    btn.addEventListener("click", () => busy(btn, async () => {
      const ev = await api("/api/verify", { sig_id: el.dataset.id, verifier: $("select", el).value, forwarded: $("input", el).checked });
      lastEventId = ev.id; await refresh();
    }));
  });
}

let lastEventId = null;
function renderFeed() {
  const ev = STATE.events.slice().reverse();
  const th = STATE.thresholds;
  $("#feed").innerHTML = ev.length ? ev.map(e => {
    const v = e.verdict;
    const meas = v.total ? `mismatch ${v.mismatches.toLocaleString()}/${v.total.toLocaleString()} = ${pct(v.rate, 2)} · threshold ${pct(v.threshold, 2)}${v.p_value_honest < 1e-3 ? ` · p(honest) ${sci(v.p_value_honest)}` : ""}` : "decided by protocol rule (no qubits consumed)";
    return `<li class="ev ${e.id === lastEventId ? "flash" : ""}">
      <div class="ev-top"><span class="ev-label">${esc(e.label)}</span>${badge(v.threat)}</div>
      <div class="ev-reason">${esc(v.reason)}</div>
      <div class="ev-meta">#${e.id} · ${e.kind === "distribution" ? "key distribution" : meas} · ${e.time_ms.toFixed(1)} ms</div>
    </li>`;
  }).join("") : `<li class="hint">Events will appear here.</li>`;
}

// ------------------------------------------------------- svg utilities --
function el(tag, attrs = {}, parent) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}
function tip(evt, html) {
  const t = $("#tooltip"); t.innerHTML = html; t.classList.add("show");
  const pad = 14, w = t.offsetWidth, h = t.offsetHeight;
  let x = evt.clientX + pad, y = evt.clientY + pad;
  if (x + w > innerWidth - 8) x = evt.clientX - w - pad;
  if (y + h > innerHeight - 8) y = evt.clientY - h - pad;
  t.style.left = x + "px"; t.style.top = y + "px";
}
const untip = () => $("#tooltip").classList.remove("show");
const rows = obj => Object.entries(obj).map(([k, v]) => `<div class="row"><span>${k}</span><span>${v}</span></div>`).join("");

// ------------------------------------------------- events (bar) chart --
function renderEventsChart() {
  const box = $("#chart-events"), tbox = $("#table-events");
  const ev = STATE.events.filter(e => e.kind !== "distribution" && e.verdict.total > 0);
  const th = STATE.thresholds;
  tbox.innerHTML = `<table><thead><tr><th>#</th><th>Event</th><th>Mismatch rate</th><th>Verdict</th></tr></thead><tbody>${
    ev.map(e => `<tr><td>${e.id}</td><td>${esc(e.label)}</td><td>${pct(e.verdict.rate, 2)}</td><td>${badge(e.verdict.threat)}</td></tr>`).join("")}</tbody></table>`;
  box.classList.toggle("hidden", showTable); tbox.classList.toggle("hidden", !showTable);
  if (!ev.length) { box.innerHTML = `<div class="empty">Distribute keys, sign, then verify or attack.</div>`; return; }
  const W = Math.max(box.clientWidth, 340), H = 260, m = { l: 40, r: 92, t: 12, b: 26 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b, ymax = 0.6;
  const y = v => m.t + ih * (1 - Math.min(v, ymax) / ymax);
  box.innerHTML = `<div class="legend"><span><i style="background:var(--good)"></i>Accepted</span><span><i style="background:var(--critical)"></i>Rejected (threat)</span><span><i style="background:var(--serious)"></i>Channel degradation</span><span><i class="line" style="background:var(--ink-2)"></i>Decision thresholds</span></div>`;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Mismatch rate per verification" }, box);
  for (const g of [0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6]) {
    el("line", { x1: m.l, x2: m.l + iw, y1: y(g), y2: y(g), class: g === 0 ? "axis" : "gridline" }, svg);
    el("text", { x: m.l - 6, y: y(g) + 4, "text-anchor": "end" }, svg).textContent = (g * 100).toFixed(0) + "%";
  }
  const refs = [];
  if (th) refs.push([th.s_a, "s_a accept"], [th.s_v, "s_v forwarded"]);
  refs.push([1 / 3, "forger ≈ 1/3"], [0.5, "random ≈ 1/2"]);
  let lastY = -99;
  refs.sort((a, b) => b[0] - a[0]).forEach(([v, lab]) => {
    el("line", { x1: m.l, x2: m.l + iw, y1: y(v), y2: y(v), class: "ref", stroke: css("--ink-2"), opacity: lab.startsWith("s_") ? 1 : 0.45 }, svg);
    let ly = y(v) + 4; if (ly - lastY < 12) ly = lastY + 12; lastY = ly;
    el("text", { x: m.l + iw + 6, y: ly, class: "reflabel" }, svg).textContent = lab;
  });
  const n = ev.length, slot = iw / Math.max(n, 6), bw = Math.min(28, slot * 0.7);
  ev.forEach((e, i) => {
    const v = e.verdict, cx = m.l + slot * (i + 0.5);
    const tone = v.accepted ? "--good" : v.threat === "CHANNEL_DEGRADATION" ? "--serious" : "--critical";
    const top = y(v.rate), h = Math.max(y(0) - top, 2);
    // rounded data-end (4px) anchored to baseline
    const r = Math.min(4, bw / 2, h);
    const x0 = cx - bw / 2, x1 = cx + bw / 2, yb = y(0);
    el("path", { d: `M${x0},${yb} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x1 - r} Q${x1},${top} ${x1},${top + r} V${yb} Z`, fill: css(tone) }, svg);
    if (n <= 14) el("text", { x: cx, y: H - 8, "text-anchor": "middle" }, svg).textContent = "#" + e.id;
    const hit = el("rect", { x: cx - slot / 2, y: m.t, width: slot, height: ih, class: "hit" }, svg);
    hit.addEventListener("mousemove", evt => tip(evt, `<b>#${e.id} ${esc(e.label)}</b>${rows({
      "Verdict": threatInfo(v.threat).label, "Mismatch rate": pct(v.rate, 2),
      "Mismatches": `${v.mismatches}/${v.total}`, "Threshold": pct(v.threshold, 2),
      "P(≥ this | honest)": sci(v.p_value_honest), "Verifier": esc(e.target) })}`));
    hit.addEventListener("mouseleave", untip);
  });
}
$("#btn-table").addEventListener("click", () => { showTable = !showTable; $("#btn-table").textContent = showTable ? "Chart view" : "Table view"; renderEventsChart(); });
addEventListener("resize", () => { renderEventsChart(); if (ANALYSIS) drawAnalysis(ANALYSIS); });

// ---------------------------------------------------------------- forms --
$("#f-reset").addEventListener("submit", e => {
  e.preventDefault(); const f = e.target;
  busy($("button", f), async () => {
    STATE = await api("/api/reset", { L: +f.L.value, n_slots: +f.n_slots.value, recipients: +f.recipients.value,
      fidelity: +f.fidelity.value, coalition_size: +f.coalition_size.value, symmetrize: f.symmetrize.checked });
    $("#atk-target").dataset.init = ""; render(); toast("New session created");
  });
});
$("#f-dist").addEventListener("submit", e => {
  e.preventDefault(); const f = e.target;
  busy($("#btn-dist"), async () => {
    const d = await api("/api/distribute", { attack: f.attack.value || null, target: f.target.value });
    await refresh(); toast(d.session.accepted ? "Keys distributed, all links secure" : "Distribution aborted: " + threatInfo(d.session.threat).label, !d.session.accepted);
  });
});
$("#f-sign").addEventListener("submit", e => {
  e.preventDefault();
  busy($("button", e.target), async () => { const g = await api("/api/sign", { message: e.target.message.value }); await refresh(); toast(`Signed “${g.message}” with ${g.bits.length} one-time keys`); });
});
$$("[data-attack]").forEach(b => b.addEventListener("click", () => busy(b, async () => {
  const kinds = b.dataset.attack === "all" ? ["forgery", "coalition", "impersonation", "tamper", "replay", "replay_nonce", "unauthorized"] : [b.dataset.attack];
  for (const kind of kinds) {
    const ev = await api("/api/attack", { kind, target: $("#atk-target").value, size: +$("#atk-size").value });
    lastEventId = ev.id;
  }
  await refresh();
  const last = STATE.events[STATE.events.length - 1];
  toast(kinds.length > 1 ? "Attack suite finished" : `${last.label}: ${threatInfo(last.verdict.threat).label}`);
})));

// -------------------------------------------------------------- ledger --
async function loadLedger() {
  const L = await api("/api/ledger");
  $("#chain-state").innerHTML = `<span class="dot" style="background:${L.valid ? "var(--good)" : "var(--critical)"}"></span>${L.valid ? "Chain verified: intact" : "Chain BROKEN at block #" + L.first_bad}`;
  const summary = ev => {
    const e = { ...ev }; const t = e.type; delete e.type;
    if (e.digest) e.digest = e.digest.slice(0, 10) + "…";
    if (e.nonce) e.nonce = e.nonce.slice(0, 8) + "…";
    return `<b>${esc(t)}</b> ` + esc(Object.entries(e).map(([k, v]) => `${k}=${Array.isArray(v) ? (v.length > 3 ? v[0] + "…" + v[v.length - 1] : v.join(",")) : v}`).join("  "));
  };
  let broken = false;
  $("#ledger-table tbody").innerHTML = L.blocks.slice().reverse().map(b => {
    return `<tr class="${b.valid ? "" : "bad"}"><td>${b.index}</td><td>${esc(b.event.type)}</td><td>${summary(b.event)}</td>
      <td class="mono">${b.prev_hash.slice(0, 10)}…</td><td class="mono">${b.hash.slice(0, 10)}…</td>
      <td>${b.valid ? badge("NONE").replace("Accepted", "Hash valid") : '<span class="badge"><span class="ico critical">✕</span>Hash mismatch</span>'}</td>
      <td>${b.index > 0 && b.valid ? `<button class="small ghost" data-tamper="${b.index}">Tamper</button>` : ""}</td></tr>`;
  }).join("");
  $$("[data-tamper]").forEach(btn => btn.addEventListener("click", () => busy(btn, async () => {
    await api("/api/ledger/tamper", { index: +btn.dataset.tamper }); await loadLedger(); await refresh(); toast("Block modified: chain verification now fails", true);
  })));
}
$("#btn-ledger-refresh").addEventListener("click", loadLedger);

// ------------------------------------------------------------ analysis --
let ANALYSIS = null;
async function loadAnalysis() {
  const f = $("#f-analysis");
  ANALYSIS = await api(`/api/analysis?e=${f.e.value}&k=${f.k.value}&L=${f.L.value}`);
  drawAnalysis(ANALYSIS);
}
$("#f-analysis").addEventListener("submit", e => { e.preventDefault(); busy($("button", e.target), loadAnalysis); });

function drawAnalysis(a) {
  const th = a.thresholds;
  $("#an-tiles").innerHTML = [
    ["Thresholds s<sub>a</sub> / s<sub>v</sub>", `${pct(th.s_a)} / ${pct(th.s_v)}`],
    ["Forger mismatch p<sub>f</sub>", pct(th.p_forge)],
    [`P(forgery) at L = ${a.L}`, sci(th.forgery_exact)],
    [`P(honest rejected) at L = ${a.L}`, sci(th.honest_fail_exact)],
    ["Minimum L for 10⁻⁶", a.min_L ?? "> 65 536"],
    [`Max safe coalition at L = ${a.L}`, a.max_safe_coalition],
  ].map(([l, v]) => `<div class="tile"><span class="tile-label">${l}</span><span class="tile-value small">${v}</span></div>`).join("");
  drawForgery(a); drawCoalition(a);
  $("#coal-table tbody").innerHTML = a.coalition.map(c => `<tr><td>${c.k}</td><td>${pct(c.p_forge)}</td><td>${c.min_L ?? "> 65 536"}</td></tr>`).join("");
}

function drawForgery(a) {
  const box = $("#chart-forgery"); box.innerHTML = "";
  const W = Math.max(box.clientWidth, 340), H = 330, m = { l: 56, r: 84, t: 12, b: 36 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const pts = a.curve, xs = pts.map(p => p.L);
  const lx = v => Math.log2(v), x0 = lx(xs[0]), x1 = lx(xs[xs.length - 1]);
  const X = v => m.l + iw * (lx(v) - x0) / (x1 - x0);
  const lows = pts.flatMap(p => [p.forgery_exact, p.forgery_hoeffding]).filter(v => v > 0);
  const step = Math.log10(Math.min(...lows)) < -60 ? 20 : 10;
  const ymin = Math.max(-200, Math.floor(Math.log10(Math.min(...lows)) / step) * step);
  const Y = v => m.t + ih * (Math.log10(Math.max(v, 10 ** ymin))) / ymin;
  box.innerHTML = `<div class="legend"><span><i class="line" style="background:var(--series-1)"></i>Exact binomial</span><span><i class="line" style="background:var(--series-2)"></i>Hoeffding bound</span></div>`;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Forgery probability versus signature length" }, box);
  for (let d = 0; d >= ymin; d -= step) {
    el("line", { x1: m.l, x2: m.l + iw, y1: Y(10 ** d), y2: Y(10 ** d), class: d === 0 ? "axis" : "gridline" }, svg);
    el("text", { x: m.l - 6, y: Y(10 ** d) + 4, "text-anchor": "end" }, svg).textContent = d === 0 ? "1" : "10" + sup(String(d));
  }
  el("line", { x1: m.l, x2: m.l + iw, y1: Y(1e-6), y2: Y(1e-6), class: "ref", stroke: css("--ink-2") }, svg);
  el("text", { x: m.l + iw + 6, y: Y(1e-6) + 4, class: "reflabel" }, svg).textContent = "target 10⁻⁶";
  for (const v of xs.filter((_, i) => i % 2 === 1 || i === xs.length - 1))
    el("text", { x: X(v), y: H - 16, "text-anchor": "middle" }, svg).textContent = v;
  el("text", { x: m.l + iw / 2, y: H - 2, "text-anchor": "middle" }, svg).textContent = "Signature length L (qubits per message bit, log scale)";
  el("line", { x1: X(a.L), x2: X(a.L), y1: m.t, y2: m.t + ih, class: "gridline", "stroke-dasharray": "2 3", stroke: css("--axis") }, svg);
  const series = [["forgery_exact", "--series-1", "exact"], ["forgery_hoeffding", "--series-2", "Hoeffding"]];
  const last = pts[pts.length - 1];
  const ly = series.map(([k]) => Y(last[k]) + 4);
  if (Math.abs(ly[0] - ly[1]) < 13) { const mid = (ly[0] + ly[1]) / 2; ly[0] = mid + 7; ly[1] = mid - 7; }
  series.forEach(([k, c, lab], si) => {
    const d = pts.map((p, i) => `${i ? "L" : "M"}${X(p.L)},${Y(p[k])}`).join(" ");
    el("path", { d, fill: "none", stroke: css(c), "stroke-width": 2, "stroke-linejoin": "round" }, svg);
    el("text", { x: X(last.L) + 6, y: ly[si] }, svg).textContent = lab;
  });
  const cross = el("line", { y1: m.t, y2: m.t + ih, stroke: css("--axis"), opacity: 0 }, svg);
  const dots = series.map(([, c]) => el("circle", { r: 4, fill: css(c), stroke: css("--surface"), "stroke-width": 2, opacity: 0 }, svg));
  const hit = el("rect", { x: m.l, y: m.t, width: iw, height: ih, class: "hit" }, svg);
  hit.addEventListener("mousemove", evt => {
    const r = svg.getBoundingClientRect(), px = (evt.clientX - r.left) * W / r.width;
    let best = pts[0]; for (const p of pts) if (Math.abs(X(p.L) - px) < Math.abs(X(best.L) - px)) best = p;
    cross.setAttribute("x1", X(best.L)); cross.setAttribute("x2", X(best.L)); cross.setAttribute("opacity", 1);
    dots.forEach((d, i) => { d.setAttribute("cx", X(best.L)); d.setAttribute("cy", Y(best[series[i][0]])); d.setAttribute("opacity", 1); });
    tip(evt, `<b>L = ${best.L}</b>${rows({ "Forgery (exact)": sci(best.forgery_exact), "Forgery (Hoeffding)": sci(best.forgery_hoeffding), "Honest rejected": sci(best.honest_fail_exact) })}`);
  });
  hit.addEventListener("mouseleave", () => { untip(); cross.setAttribute("opacity", 0); dots.forEach(d => d.setAttribute("opacity", 0)); });
}

function drawCoalition(a) {
  const box = $("#chart-coalition"); box.innerHTML = "";
  const W = Math.max(box.clientWidth, 300), H = 220, m = { l: 44, r: 70, t: 12, b: 34 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b, ymax = 0.4;
  const Y = v => m.t + ih * (1 - v / ymax);
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Forger mismatch rate by coalition size" }, box);
  for (const g of [0, 0.1, 0.2, 0.3, 0.4]) {
    el("line", { x1: m.l, x2: m.l + iw, y1: Y(g), y2: Y(g), class: g ? "gridline" : "axis" }, svg);
    el("text", { x: m.l - 6, y: Y(g) + 4, "text-anchor": "end" }, svg).textContent = g * 100 + "%";
  }
  el("line", { x1: m.l, x2: m.l + iw, y1: Y(a.e), y2: Y(a.e), class: "ref", stroke: css("--ink-2") }, svg);
  el("text", { x: m.l + iw + 6, y: Y(a.e) + 4, class: "reflabel" }, svg).textContent = "honest e";
  const n = a.coalition.length, slot = iw / n, bw = Math.min(26, slot * 0.66);
  a.coalition.forEach((c, i) => {
    const cx = m.l + slot * (i + 0.5), top = Y(c.p_forge), r = Math.min(4, bw / 2), x0 = cx - bw / 2, x1 = cx + bw / 2, yb = Y(0);
    el("path", { d: `M${x0},${yb} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x1 - r} Q${x1},${top} ${x1},${top + r} V${yb} Z`, fill: css("--series-1"), opacity: c.k === a.coalition_size ? 1 : 0.55 }, svg);
    el("text", { x: cx, y: H - 18, "text-anchor": "middle" }, svg).textContent = c.k;
    const hit = el("rect", { x: cx - slot / 2, y: m.t, width: slot, height: ih, class: "hit" }, svg);
    hit.addEventListener("mousemove", evt => tip(evt, `<b>${c.k} colluder${c.k > 1 ? "s" : ""}</b>${rows({ "Forger mismatch": pct(c.p_forge), "Required L (10⁻⁶)": c.min_L ?? "> 65 536" })}`));
    hit.addEventListener("mouseleave", untip);
  });
  el("text", { x: m.l + iw / 2, y: H - 2, "text-anchor": "middle" }, svg).textContent = "Colluding recipients k";
}

// ------------------------------------------------------------- circuit --
let QASM = null;
async function loadCircuit() {
  const [basis, bit] = $("#f-circuit").state.value.split(",");
  const c = await api(`/api/circuit?basis=${basis}&bit=${bit}`);
  QASM = c.qasm; drawCircuit(c.qasm);
  $("#qasm").textContent = c.qasm;
  $("#circ-table tbody").innerHTML = Object.entries(c.verification.success).map(([k, v]) =>
    `<tr><td>${k}</td><td>${v === 1 ? badge("NONE").replace("Accepted", pct(v, 0)) : pct(v)}</td></tr>`).join("");
  const b = c.verification.bell_outcomes;
  $("#circ-bell").textContent = `Bell outcomes (m1m2) across all runs: ${Object.entries(b).map(([k, v]) => `${k}: ${v}`).join(" · ")}. All four occur, and the Pauli correction makes each one deterministic.`;
  $("#circ-qiskit").innerHTML = c.qiskit ? "Qiskit detected: run <code>qdsguard circuit --qiskit</code> to execute on Qiskit." : "Qiskit isn't installed. The built-in gate-level simulator was used; the OpenQASM below runs on any Qiskit/OpenQASM stack (<code>pip install qdsguard[qiskit]</code>).";
}
$("#f-circuit").addEventListener("change", loadCircuit);

function drawCircuit(qasm) {
  const ops = qasm.split("\n").filter(l => /^(if|[a-z]+ q|measure)/.test(l) && !l.startsWith("qreg")).map(l => {
    const cond = (l.match(/^if\((\w+)==1\)\s*/) || [])[1];
    const s = l.replace(/^if\(\w+==1\)\s*/, "");
    if (s.startsWith("measure")) { const [, q, c] = s.match(/q\[(\d)\] -> (\w+)/); return { g: "M", qs: [+q], c, cond }; }
    const [g, args] = s.replace(";", "").split(" ");
    return { g, qs: args.split(",").map(a => +a.match(/\d/)[0]), cond };
  });
  const box = $("#circuit-svg"); box.innerHTML = "";
  const colW = 46, m = { l: 52, t: 30 }, rowH = 50, W = m.l + ops.length * colW + 30, H = m.t + rowH * 3 + 10;
  const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Teleportation circuit" }, box);
  const yq = q => m.t + rowH * q + rowH / 2;
  ["q0 |ψ⟩", "q1 |0⟩", "q2 |0⟩"].forEach((lab, q) => {
    el("text", { x: 4, y: yq(q) + 4, class: "qlabel" }, svg).textContent = lab;
    el("line", { x1: m.l - 6, x2: W - 10, y1: yq(q), y2: yq(q), class: "wire" }, svg);
  });
  const nprep = ops.findIndex(o => o.g === "h" && o.qs[0] === 1);
  const stages = [[0, nprep, "prepare"], [nprep, nprep + 2, "Bell pair"], [nprep + 2, nprep + 6, "Bell measurement"], [nprep + 6, nprep + 8, "correction"], [nprep + 8, ops.length, "measure in key basis"]];
  stages.forEach(([a, b, lab]) => { if (b > a) el("text", { x: m.l + colW * (a + b) / 2, y: 14, "text-anchor": "middle", class: "stage" }, svg).textContent = lab; });
  const names = { h: "H", x: "X", z: "Z", s: "S", sdg: "S†" };
  ops.forEach((o, i) => {
    const cx = m.l + colW * i + colW / 2;
    if (o.g === "cx") {
      const [c, t] = o.qs;
      el("line", { x1: cx, x2: cx, y1: yq(c), y2: yq(t), stroke: css("--series-1"), "stroke-width": 1.5 }, svg);
      el("circle", { cx, cy: yq(c), r: 4.5, class: "ctrl" }, svg);
      el("circle", { cx, cy: yq(t), r: 10, fill: css("--surface"), stroke: css("--series-1"), "stroke-width": 1.5 }, svg);
      el("line", { x1: cx - 10, x2: cx + 10, y1: yq(t), y2: yq(t), stroke: css("--series-1"), "stroke-width": 1.5 }, svg);
      el("line", { x1: cx, x2: cx, y1: yq(t) - 10, y2: yq(t) + 10, stroke: css("--series-1"), "stroke-width": 1.5 }, svg);
      return;
    }
    const q = o.qs[0];
    el("rect", { x: cx - 15, y: yq(q) - 15, width: 30, height: 30, rx: 5, class: "gate" + (o.g === "M" ? " meas" : "") + (o.cond ? " cond" : "") }, svg);
    el("text", { x: cx, y: yq(q) + 4.5, "text-anchor": "middle" }, svg).textContent = o.g === "M" ? "M" : names[o.g] || o.g;
    if (o.g === "M") el("text", { x: cx, y: yq(q) + 28, "text-anchor": "middle", class: "stage" }, svg).textContent = "→ " + o.c;
    if (o.cond) el("text", { x: cx, y: yq(q) - 20, "text-anchor": "middle", class: "stage" }, svg).textContent = "if " + o.cond;
  });
}

// ---------------------------------------------------------------- boot --
refresh().catch(e => toast("Cannot reach the QDS-Guard API: " + e.message, true));
