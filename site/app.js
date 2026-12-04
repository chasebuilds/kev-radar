/* kev-radar dashboard. Reads data/*.json written by `python -m kevradar export`. No build step, no libraries. */
"use strict";

const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const D = {};                       // loaded data
const HOV = [];                     // tooltip html registered by the current view
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const fmt = (n, d = 0) => n == null ? "n/a" : Number(n).toLocaleString("en-US", {minimumFractionDigits: d, maximumFractionDigits: d});
const pct = (n, d = 1) => n == null ? "n/a" : (n * 100).toFixed(d) + "%";
const reg = html => (HOV.push(html), `data-h="${HOV.length - 1}" tabindex="0"`);
const info = key => `<span class="i" data-tip="${key}" tabindex="0" aria-label="What does this mean?">?</span>`;
const nvdLink = id => `<button type="button" class="cvebtn mono" data-cve="${esc(id)}" aria-label="Details for ${esc(id)}">${esc(id)}</button>`;
const tierPill = t => `<span class="pill t-${esc(t)}">${t === "act-now" ? "act now" : esc(t)}</span>`;

const COMP = [
  {k: "kev", n: "In CISA KEV", c: "var(--c-kev)"},
  {k: "ransomware", n: "Ransomware use", c: "var(--c-rw)"},
  {k: "epss", n: "EPSS", c: "var(--c-epss)"},
  {k: "cvss", n: "CVSS", c: "var(--c-cvss)"},
  {k: "recency", n: "Exploit recency", c: "var(--c-rec)"},
  {k: "vendor", n: "Vendor history", c: "var(--c-ven)"},
];

const TIPS = {
  who: `<span class="t">What this is</span>A daily ranking of vulnerabilities that are known to be exploited (CISA KEV) or likely to be (FIRST EPSS), built only from public feeds.`,
  data: `<span class="t">Where the numbers come from</span>CISA Known Exploited Vulnerabilities catalog, FIRST EPSS daily scores, and NVD CVE API 2.0 for CVSS. Refreshed daily by a GitHub Actions job.`,
  score: `<span class="t">Priority score (0 to 100)</span>KEV 35, ransomware use 5, EPSS 25, CVSS 15, how recently it was added to KEV 10, and how often the vendor shows up in KEV lately 10. See the Method page.`,
  tiers: `<span class="t">Tiers</span>Act now: score 85+. Next: 70 to 85. Watch: below 70. A CVE not in KEV can reach 40 at most, so it is always Watch. Tiers sort a backlog; they are not deadlines.`,
  shift: `<span class="t">Feed-wide shift</span>A day when EPSS moved as a whole: the count of CVEs at 10% or more changed by 5% or more, or there were 10 times the usual number of jumps (and at least 200). That points to an upstream change, so those jumps do not add CVEs to the ranking.`,
  jumps: `<span class="t">EPSS jump</span>EPSS rose by at least 10 points of probability since the day before, or at least doubled and ended at 5% or higher.`,
  epssMedian: `<span class="t">Median EPSS percentile of KEV entries</span>Where the typical known-exploited CVE sits among all scored CVEs that day. Near 1.0 means EPSS agrees these are the risky ones.`,
  epss10: `<span class="t">CVEs with EPSS of 10% or more</span>How many CVEs EPSS gives at least a 10% chance of exploitation activity in the next 30 days.`,
  monthly: `<span class="t">KEV additions per month</span>Counted by the dateAdded field in the catalog, so it covers the whole history, not only the days this pipeline has run.`,
  recent: `<span class="t">Recent</span>KEV entries added in the last two years. This is the count that feeds the vendor-history part of the score.`,
  coverage: `<span class="t">CVSS coverage</span>Share of ranked CVEs that have a CVSS score from NVD. Missing CVSS counts as 5.0 and the row is flagged.`,
  quality: `<span class="t">Data-quality checks</span>Run after every refresh: schema, null rates, feed freshness and drift. The same table goes to the GitHub Actions run summary.`,
};

/* ---------- tooltips: hover with a mouse, focus with a keyboard, tap on a phone ---------- */
const SEL = "[data-tip],[data-h]";
let tipFor = null;
function tipHTML(el) {
  if (el.dataset.tip) return TIPS[el.dataset.tip] || "";
  if (el.dataset.h) return HOV[+el.dataset.h] || "";
  return "";
}
function showTip(el) {
  const html = tipHTML(el);
  if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => {
  if (e.pointerType !== "mouse") return;
  const el = e.target.closest(SEL);
  if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
});
document.addEventListener("click", e => {
  const el = e.target.closest(SEL);
  if (el && !e.target.closest("a,button:not(.cvebtn),input,select")) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) }
  else if (!el) hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});
addEventListener("resize", hideTip);

/* ---------- pieces ---------- */
function compTip(r) {
  const rows = COMP.map(c => `<div class="r"><span>${c.n}</span><span class="v">${fmt(r.c[c.k], 1)}</span></div>`).join("");
  const facts = [
    r.k ? `In KEV since ${r.a}${r.rw ? ", ransomware use known" : ""}` : "Not in KEV",
    `EPSS ${pct(r.e, 1)} (percentile ${fmt(r.pc, 3)})`,
    r.cv == null ? "CVSS unknown, counted as 5.0" : `CVSS ${fmt(r.cv, 1)} ${r.sv || ""} (v${r.cvv})`,
  ];
  return `<span class="t">${esc(r.id)} &middot; ${fmt(r.s, 1)}</span>${r.v ? esc(r.v + " " + (r.p || "")) + "<hr>" : ""}${rows}<hr>${facts.map(esc).join("<br>")}`;
}
function scoreBar(r) {
  return `<div class="sbar" ${reg(compTip(r))} aria-label="score ${fmt(r.s, 1)} of 100">${COMP.map(c => r.c[c.k] > 0 ? `<i style="width:${r.c[c.k]}%;--c:${c.c}"></i>` : "").join("")}</div>`;
}
function compLegend() {
  return `<div class="legend">${COMP.map(c => `<span><i class="sw" style="--c:${c.c}"></i>${c.n}</span>`).join("")}</div>`;
}

/* Vertical bars. series: [{key, name, color}], stacked bottom-up, 2px gaps. */
function barChart(items, series, {height = 180, labelEvery = 1, tipFn, label = x => x.x} = {}) {
  const W = 760, H = height, padL = 34, padB = 22, padT = 8;
  const max = Math.max(1, ...items.map(it => series.reduce((s, se) => s + (it[se.key] || 0), 0)));
  const nice = niceMax(max), plotW = W - padL, plotH = H - padB - padT;
  const bw = plotW / items.length, gap = Math.min(4, bw * 0.25);
  const ticks = [0, nice / 2, nice];
  let out = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="bar chart"><g class="grid">`;
  for (const t of ticks) { const y = padT + plotH - (t / nice) * plotH; out += `<line x1="${padL}" x2="${W}" y1="${y}" y2="${y}"/><text x="${padL - 6}" y="${y + 3}" text-anchor="end">${fmt(t)}</text>` }
  out += `</g>`;
  items.forEach((it, i) => {
    const x = padL + i * bw + gap / 2, w = Math.max(1, bw - gap);
    let y = padT + plotH;
    series.forEach((se, si) => {
      const v = it[se.key] || 0; if (!v) return;
      const h = (v / nice) * plotH, top = si === series.length - 1 || !series.slice(si + 1).some(s2 => it[s2.key]);
      const hh = Math.max(0, h - (si > 0 ? 2 : 0));
      y -= h;
      const r = top ? Math.min(4, w / 2, hh) : 0;
      out += r ? `<path d="M${x},${y + hh} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + hh} Z" fill="${se.color}"/>`
               : `<rect x="${x}" y="${y}" width="${w}" height="${hh}" fill="${se.color}"/>`;
    });
    if (i % labelEvery === 0) out += `<text x="${x + w / 2}" y="${H - 6}" text-anchor="middle">${esc(label(it))}</text>`;
    out += `<rect class="hit" x="${padL + i * bw}" y="${padT}" width="${bw}" height="${plotH}" ${reg(tipFn(it))}/>`;
  });
  return out + `</svg>`;
}
function niceMax(v) {
  const p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}
/* Single-series line with per-point hit columns. */
function lineChart(points, {width = 480, height = 170, color = "var(--c-epss)", yMin, yMax, yFmt = v => fmt(v), tipFn}) {
  if (points.length < 2) return `<p class="empty">Needs at least two days of data. The daily job adds one point per day.</p>`;
  const W = width, H = height, padL = 54, padB = 22, padT = 10, plotW = W - padL - 8, plotH = H - padB - padT;
  const vals = points.map(p => p.y);
  let lo = yMin ?? Math.min(...vals), hi = yMax ?? Math.max(...vals);
  if (hi === lo) { const pad = Math.abs(hi) * 0.01 || 1; lo -= pad; hi += pad }
  const span = hi - lo;
  const X = i => padL + (i / (points.length - 1)) * plotW, Y = v => padT + plotH - ((v - lo) / span) * plotH;
  let out = `<svg class="chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="line chart"><g class="grid">`;
  for (const t of [lo, lo + span / 2, hi]) out += `<line x1="${padL}" x2="${W - 8}" y1="${Y(t)}" y2="${Y(t)}"/><text x="${padL - 6}" y="${Y(t) + 3}" text-anchor="end">${yFmt(t)}</text>`;
  out += `</g><path class="ln" stroke="${color}" d="${points.map((p, i) => (i ? "L" : "M") + X(i).toFixed(1) + "," + Y(p.y).toFixed(1)).join(" ")}"/>`;
  const every = Math.ceil(points.length / 8);
  points.forEach((p, i) => { if ((i % every === 0 && points.length - 1 - i >= every / 2) || i === points.length - 1) out += `<text x="${X(i)}" y="${H - 6}" text-anchor="middle">${esc(p.x.slice(5))}</text>` });
  const last = points.length - 1;
  out += `<circle class="dot" cx="${X(last)}" cy="${Y(points[last].y)}" r="4.5" fill="${color}"/>`;
  const colW = plotW / (points.length - 1);
  points.forEach((p, i) => { out += `<rect class="hit" x="${X(i) - colW / 2}" y="${padT}" width="${colW}" height="${plotH}" ${reg(tipFn(p))}/>` });
  return out + `</svg>`;
}

/* ---------- views ---------- */
const shiftNote = d => d.shift ? `<hr><b>Feed-wide shift:</b> ${esc(d.shift)}` : "";
const prevDay = d => { const t = new Date(d + "T00:00:00Z"); t.setUTCDate(t.getUTCDate() - 1); return t.toISOString().slice(0, 10) };
function head(title, sub, tag) {
  return `<div class="head"><div><h1>${title}</h1><p class="sub">${sub}</p></div>${tag ? `<span class="tag">${tag}</span>` : ""}</div>`;
}

function overview() {
  const S = D.summary, T = D.trends;
  const q = S.quality || {};
  const months = T.kev_monthly.slice(-36).map(m => ({x: m.m, other: m.n - (m.rw || 0), rw: m.rw || 0, n: m.n}));
  const top5 = D.priority.slice(0, 8);
  const epssPts = T.epss_days.filter(d => d.kev_median_pct != null).map(d => ({x: d.d, y: d.kev_median_pct, d}));
  const e10 = T.epss_days.map(d => ({x: d.d, y: d.n_ge_10, d}));
  const cov = (T.daily.at(-1) || {}).cvss_coverage;
  const shiftDays = T.epss_days.filter(d => d.shift);
  return head("Which known-exploited CVEs to patch first",
      `${fmt(S.kev_total)} CVEs in CISA's KEV catalog and ${fmt(S.ranked - S.kev_total)} more with a top-1% EPSS score or a recent EPSS jump, ranked by one documented score. Updated daily from public feeds.`,
      `EPSS ${esc(S.epss_date)}`) + `
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Act now ${info("tiers")}</span><span class="big num">${fmt(S.tiers["act-now"])}</span><span class="note">score 85 or more</span></div>
    <div class="card lift tile"><span class="lbl">New in KEV, last 7 days</span><span class="big num">${fmt(S.kev_new_7d)}</span><span class="pill flat">${fmt(S.kev_new_30d)} in 30 days</span></div>
    <div class="card lift tile"><span class="lbl">EPSS jumps today ${info("jumps")}</span><span class="big num">${fmt(S.jumps_today)}</span><span class="pill ${S.jumps_today ? "warn" : "flat"}">vs the day before</span></div>
    <div class="card lift tile"><span class="lbl">Data checks ${info("quality")}</span><span class="big num">${fmt(q.pass)}<small>/${fmt((q.pass || 0) + (q.warn || 0) + (q.fail || 0))}</small></span><span class="pill ${q.fail ? "bad" : q.warn ? "warn" : "good"}">${q.fail ? q.fail + " failing" : q.warn ? q.warn + " warning" : "all pass"}</span></div>
  </div>
  <section class="card panel-card"><div class="row-head"><h2>Top of the list ${info("score")}</h2>${compLegend()}</div>
    ${top5.map((r, i) => topRow(r, i)).join("")}
    <p class="hint">Hover or tap a bar for the breakdown. Full list under Top and Search.</p></section>
  <section class="card panel-card"><div class="row-head"><h2>KEV additions per month, last 3 years ${info("monthly")}</h2>
    <div class="legend"><span><i class="sw" style="--c:var(--c-old)"></i>Other</span><span><i class="sw" style="--c:var(--c-new)"></i>Known ransomware use</span></div></div>
    ${barChart(months, [{key: "other", name: "Other", color: "var(--c-old)"}, {key: "rw", name: "Ransomware", color: "var(--c-new)"}],
      {labelEvery: 6, label: m => m.x, tipFn: m => `<span class="t">${esc(m.x)}${m.x === months.at(-1).x ? " (month so far)" : ""}</span><div class="r"><span>Added to KEV</span><span class="v">${m.n}</span></div><div class="r"><span>Known ransomware use</span><span class="v">${m.rw}</span></div>`})}
  </section>
  <div class="grid2">
    <section class="card panel-card"><h2>Median EPSS percentile of KEV entries ${info("epssMedian")}</h2>
      ${lineChart(epssPts, {yFmt: v => v.toFixed(4), color: "var(--c-kev)", tipFn: p => `<span class="t">${esc(p.x)}</span><div class="r"><span>Median percentile</span><span class="v">${p.y.toFixed(4)}</span></div><div class="r"><span>Rows scored</span><span class="v">${fmt(p.d.rows)}</span></div>${shiftNote(p.d)}`})}</section>
    <section class="card panel-card"><h2>CVEs with EPSS 10% or more ${info("epss10")}</h2>
      ${lineChart(e10, {color: "var(--c-epss)", tipFn: p => `<span class="t">${esc(p.x)}</span><div class="r"><span>EPSS &ge; 10%</span><span class="v">${fmt(p.y)}</span></div><div class="r"><span>EPSS &ge; 50%</span><span class="v">${fmt(p.d.n_ge_50)}</span></div>${shiftNote(p.d)}`})}</section>
  </div>
  ${shiftDays.length ? `<section class="card panel-card solid-read"><p><span class="pill warn">feed shift</span> EPSS moved as a whole on ${shiftDays.map(d => esc(d.d)).join(", ")}. Those days show as steps in the two charts above. Their jumps are listed but do not pull CVEs into the ranking. ${info("shift")}</p></section>` : ""}
  <div>
  </div>
  <p class="hint">CVSS coverage of ranked CVEs: ${pct(cov, 0)} ${info("coverage")}. Run finished ${esc(S.generated)} UTC. Read the Method page before acting on a number.</p>`;
}

function topRow(r, i) {
  const sub = r.v ? `${r.v} ${r.p || ""}` : (r.k ? "" : "not in KEV");
  return `<div class="top-row"><span class="num muted">${i + 1}</span>
    <div class="who2">${nvdLink(r.id)} ${tierPill(r.t)}${r.rw ? ` <span class="pill bad">ransomware</span>` : ""}<small>${esc(sub)}</small></div>
    ${scoreBar(r)}<span class="num" style="text-align:right">${fmt(r.s, 1)}</span></div>`;
}

let topState = {tier: "act-now", n: 50};
function topList() {
  const all = D.priority.filter(r => topState.tier === "all" || r.t === topState.tier), rows = all.slice(0, topState.n);
  const btn = (v, l) => `<button type="button" aria-pressed="${topState.tier === v}" data-tier="${v}">${l}</button>`;
  return head("Top priority", "The highest scores first. Each bar is the score split into its six parts, on a 0 to 100 scale.", `${fmt(D.summary.ranked)} ranked`) + `
  <div class="controls"><div class="seg" role="group" aria-label="Tier">${btn("act-now", "Act now")}${btn("next", "Next")}${btn("watch", "Watch")}${btn("all", "All")}</div>
    ${compLegend()}</div>
  <section class="card panel-card">${rows.length ? rows.map((r, i) => topRow(r, i)).join("") : `<p class="empty">Nothing in this tier.</p>`}
  ${all.length > topState.n ? `<div class="pager"><button type="button" id="more">Show 50 more</button></div>` : ""}</section>`;
}
function topBind() {
  stage.querySelectorAll("[data-tier]").forEach(b => b.addEventListener("click", () => { topState = {tier: b.dataset.tier, n: 50}; show("top", true) }));
  stage.querySelector("#more")?.addEventListener("click", () => { topState.n += 50; show("top", true) });
}

function changes() {
  const C = D.changes;
  const jumpsByDay = D.trends.jumps_by_day.slice(-30).map(j => ({x: j.d, n: j.n, shift: j.shift}));
  const events = C.events.filter(e => e.ev !== "changed");
  return head("What changed", `New KEV entries in the last 30 days, and CVEs whose EPSS score jumped on ${esc(C.epss_date)}.`, `since ${esc(C.since)}`) + `
  <div class="grid2">
    <section class="card panel-card solid-read"><h2>New in KEV (${C.new_kev.length})</h2><div class="scroll"><table>
      <thead><tr><th>CVE</th><th>Vendor / product</th><th>Added</th><th class="n">Score</th></tr></thead>
      <tbody>${C.new_kev.map(r => `<tr><td>${nvdLink(r.id)}${r.rw ? ` <span class="pill bad">ransomware</span>` : ""}</td><td>${esc(r.v)}<br><span class="muted">${esc(r.p)}</span></td><td class="num">${esc(r.a)}</td><td class="n num">${fmt(r.s, 1)}</td></tr>`).join("") || `<tr><td colspan="4" class="empty">None in the last 30 days.</td></tr>`}</tbody></table></div></section>
    <section class="card panel-card solid-read"><h2>EPSS jumps (${fmt(C.jumps_total)}) ${info("jumps")}</h2><div class="scroll"><table>
      <thead><tr><th>CVE</th><th class="n">Before</th><th class="n">Now</th><th class="n">Pctile</th><th>KEV</th></tr></thead>
      <tbody>${C.jumps.map(j => `<tr><td>${nvdLink(j.id)}${j.v ? `<br><span class="muted">${esc(j.v)}</span>` : ""}</td><td class="n num">${pct(j.pe)}</td><td class="n num"><b>${pct(j.e)}</b></td><td class="n num">${fmt(j.pc, 3)}</td><td>${j.pd && j.pd !== prevDay(C.epss_date) ? `<span class="pill warn" title="compared with ${esc(j.pd)}">gap</span> ` : ""}${j.k ? `<span class="pill bad">KEV</span>` : `<span class="muted">no</span>`}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No jumps on this day.</td></tr>`}</tbody></table></div>
      ${C.shift ? `<p class="hint"><span class="pill warn">feed shift</span> ${esc(C.shift)}. Most of these moves come from the feed, not from new attacker activity.</p>` : ""}
      ${C.jumps_total > C.jumps.length ? `<p class="hint">Showing the ${C.jumps.length} biggest of ${fmt(C.jumps_total)}.</p>` : ""}</section>
  </div>
  <section class="card panel-card"><h2>EPSS jumps per day</h2>
    ${jumpsByDay.length ? barChart(jumpsByDay, [{key: "n", name: "Jumps", color: "var(--c-epss)"}], {height: 150, labelEvery: Math.ceil(jumpsByDay.length / 8), label: j => j.x.slice(5), tipFn: j => `<span class="t">${esc(j.x)}</span><div class="r"><span>EPSS jumps</span><span class="v">${fmt(j.n)}</span></div>${shiftNote(j)}`}) : `<p class="empty">No days loaded yet.</p>`}
    <p class="hint">A tall bar on one day often follows an EPSS model update rather than a change in attacker activity.</p></section>
  ${events.length ? `<section class="card panel-card solid-read"><h2>Catalog events seen by this pipeline</h2><div class="scroll"><table><thead><tr><th>Run date</th><th>CVE</th><th>Event</th></tr></thead><tbody>${events.map(e => `<tr><td class="num">${esc(e.d)}</td><td>${nvdLink(e.id)}</td><td>${e.ev === "removed" ? `<span class="pill warn">removed</span>` : `<span class="pill flat">added</span>`}</td></tr>`).join("")}</tbody></table></div></section>` : ""}`;
}

let vendorPick = null;
function vendors() {
  const V = D.vendors, top = V.slice(0, 20);
  const pick = vendorPick && V.find(v => v.v === vendorPick);
  const list = pick ? D.priority.filter(r => r.v === pick.v) : [];
  return head("Vendors", "Who shows up in KEV most. The orange part of each bar is entries added in the last two years, which feeds the vendor part of the score.", `${fmt(V.length)} vendors`) + `
  <section class="card panel-card"><div class="row-head"><h2>Top 20 vendors by KEV entries ${info("recent")}</h2>
    <div class="legend"><span><i class="sw" style="--c:var(--c-old)"></i>Older</span><span><i class="sw" style="--c:var(--c-new)"></i>Last 2 years</span></div></div>
    <div class="fc">${top.map(v => `<div class="row" ${reg(`<span class="t">${esc(v.v)}</span><div class="r"><span>KEV entries</span><span class="v">${v.n}</span></div><div class="r"><span>Last 2 years</span><span class="v">${v.recent}</span></div><div class="r"><span>Ransomware use</span><span class="v">${v.rw}</span></div><div class="r"><span>Act now</span><span class="v">${v.act}</span></div><div class="r"><span>Mean score</span><span class="v">${fmt(v.mean, 1)}</span></div><hr>Most listed: ${esc(v.products.slice(0, 3).map(p => p.p).join(", "))}`)}>
      <div class="name">${esc(v.v)}<small>latest ${esc(v.last)}</small></div>
      <div class="ftrack" style="display:flex;gap:2px;align-items:center"><i style="position:static;display:block;height:12px;width:${(v.n - v.recent) / top[0].n * 100}%;background:var(--c-old);border-radius:4px 0 0 4px"></i><i style="position:static;display:block;height:12px;width:${v.recent / top[0].n * 100}%;background:var(--c-new);border-radius:0 4px 4px 0"></i></div>
      <div class="val num">${v.n} <span style="color:var(--ink-3)">${v.recent} new</span></div></div>`).join("")}</div></section>
  <section class="card panel-card"><h2>Pick a vendor</h2><div class="controls"><select id="vsel" aria-label="Vendor"><option value="">Choose one of ${fmt(V.length)}...</option>${V.map(v => `<option ${v.v === vendorPick ? "selected" : ""}>${esc(v.v)}</option>`).join("")}</select></div>
    ${pick ? `<div class="tiles">
      <div class="card tile"><span class="lbl">KEV entries</span><span class="big num">${pick.n}</span></div>
      <div class="card tile"><span class="lbl">Last 2 years</span><span class="big num">${pick.recent}</span></div>
      <div class="card tile"><span class="lbl">Ransomware use</span><span class="big num">${pick.rw}</span></div>
      <div class="card tile solid"><span class="lbl">Act now</span><span class="big num">${pick.act}</span></div></div>
      <div class="scroll" style="margin-top:12px">${table(list.slice(0, 200))}</div>` : `<p class="muted">The table shows every ranked CVE for that vendor.</p>`}</section>`;
}
function vendorsBind() {
  stage.querySelector("#vsel")?.addEventListener("change", e => { vendorPick = e.target.value || null; show("vendors", true) });
}

function table(rows) {
  return `<table><thead><tr><th>CVE</th><th>Vendor / product</th><th class="n">Score</th><th>Tier</th><th class="n">EPSS</th><th class="n">CVSS</th><th>In KEV</th></tr></thead><tbody>
    ${rows.map(r => `<tr><td>${nvdLink(r.id)}${r.rw ? ` <span class="pill bad">ransomware</span>` : ""}</td><td>${esc(r.v || "")}<br><span class="muted">${esc(r.p || r.cwe || "")}</span></td>
      <td class="n num" ${reg(compTip(r))}>${fmt(r.s, 1)}</td><td>${tierPill(r.t)}</td><td class="n num">${pct(r.e)}</td>
      <td class="n num">${r.cv == null ? `<span class="muted" title="unknown, counted as 5.0">?</span>` : fmt(r.cv, 1)}</td><td class="num">${r.k ? esc(r.a) : `<span class="muted">no</span>`}</td></tr>`).join("") || `<tr><td colspan="7" class="empty">No matches.</td></tr>`}</tbody></table>`;
}

let sq = {q: "", tier: "all", kev: "all", rw: false, sort: "s", dir: -1, page: 0};
const PAGE = 100;
const SORTS = {s: r => r.s, e: r => r.e ?? -1, cv: r => r.cv ?? -1, a: r => r.a || "", id: r => r.id};
function searchRows() {
  const q = sq.q.trim().toLowerCase();
  let rows = D.priority.filter(r =>
    (sq.tier === "all" || r.t === sq.tier) && (sq.kev === "all" || (sq.kev === "kev") === r.k) && (!sq.rw || r.rw) &&
    (!q || r.id.toLowerCase().includes(q) || (r.v || "").toLowerCase().includes(q) || (r.p || "").toLowerCase().includes(q) ||
      (r.n || "").toLowerCase().includes(q) || (r.cwe || "").toLowerCase().includes(q)));
  const f = SORTS[sq.sort];
  return rows.sort((a, b) => { const x = f(a), y = f(b); return (x < y ? -1 : x > y ? 1 : 0) * sq.dir || a.id.localeCompare(b.id) });
}
function search() {
  const sel = (id, v, opts) => `<select id="${id}">${opts.map(([val, l]) => `<option value="${val}" ${val === v ? "selected" : ""}>${l}</option>`).join("")}</select>`;
  return head("Search", `All ${fmt(D.priority.length)} ranked CVEs: every KEV entry plus the highest-scoring non-KEV ones. Search by CVE, vendor, product, name or CWE.`, "") + `
  <div class="controls"><input type="search" id="q" placeholder="CVE-2024-3400, fortinet, CWE-78..." value="${esc(sq.q)}" aria-label="Search">
    ${sel("ftier", sq.tier, [["all", "Any tier"], ["act-now", "Act now"], ["next", "Next"], ["watch", "Watch"]])}
    ${sel("fkev", sq.kev, [["all", "KEV or not"], ["kev", "In KEV"], ["nokev", "Not in KEV"]])}
    <label class="chip"><input type="checkbox" id="frw" ${sq.rw ? "checked" : ""}> Ransomware use</label>
    <button type="button" class="btn" id="csv">Download CSV</button></div>
  <section class="card panel-card solid-read"><div id="results"></div></section>`;
}
function renderResults() {
  HOV.length = 0;
  const rows = searchRows(), pages = Math.max(1, Math.ceil(rows.length / PAGE));
  sq.page = Math.min(sq.page, pages - 1);
  const slice = rows.slice(sq.page * PAGE, (sq.page + 1) * PAGE);
  const el = stage.querySelector("#results");
  el.innerHTML = `<div class="scroll">${table(slice)}</div><div class="pager"><span>${fmt(rows.length)} matches</span>
    <button type="button" data-p="-1" ${sq.page ? "" : "disabled"}>Previous</button><span>Page ${sq.page + 1} of ${pages}</span><button type="button" data-p="1" ${sq.page < pages - 1 ? "" : "disabled"}>Next</button></div>`;
  const ths = el.querySelectorAll("th"), keys = ["id", null, "s", null, "e", "cv", "a"];
  ths.forEach((th, i) => {
    if (!keys[i]) return;
    th.classList.add("sort"); th.tabIndex = 0;
    if (sq.sort === keys[i]) th.setAttribute("aria-sort", sq.dir < 0 ? "descending" : "ascending");
    const go = () => { sq.dir = sq.sort === keys[i] ? -sq.dir : -1; sq.sort = keys[i]; renderResults() };
    th.addEventListener("click", go); th.addEventListener("keydown", e => { if (e.key === "Enter") go() });
  });
  el.querySelectorAll("[data-p]").forEach(b => b.addEventListener("click", () => { sq.page += +b.dataset.p; renderResults() }));
}
function searchBind() {
  const upd = () => { sq.page = 0; renderResults() };
  const q = stage.querySelector("#q");
  let t; q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { sq.q = q.value; upd() }, 120) });
  stage.querySelector("#ftier").addEventListener("change", e => { sq.tier = e.target.value; upd() });
  stage.querySelector("#fkev").addEventListener("change", e => { sq.kev = e.target.value; upd() });
  stage.querySelector("#frw").addEventListener("change", e => { sq.rw = e.target.checked; upd() });
  stage.querySelector("#csv").addEventListener("click", () => {
    const cols = ["id", "s", "t", "k", "a", "rw", "v", "p", "e", "pc", "cv", "sv", "cwe"];
    const head = ["cve", "score", "tier", "in_kev", "kev_date_added", "ransomware", "vendor", "product", "epss", "epss_percentile", "cvss", "severity", "cwe"];
    const q = v => v == null ? "" : /[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v);
    const csv = [head.join(","), ...searchRows().map(r => cols.map(c => q(r[c])).join(","))].join("\n");
    const a = Object.assign(document.createElement("a"), {href: URL.createObjectURL(new Blob([csv], {type: "text/csv"})), download: `kev-radar-${D.summary.epss_date}.csv`});
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  renderResults();
}

function quality() {
  const Q = D.quality, run = D.summary.run || {};
  const order = {fail: 0, warn: 1, pass: 2};
  const checks = [...Q.checks].sort((a, b) => order[a.status] - order[b.status]);
  const nvd = run.nvd || {}, epss = run.epss || {};
  return head("Data quality", "Every refresh runs these checks before the site is built. Failures are written to the GitHub Actions run summary too.", `${Q.counts.pass} pass, ${Q.counts.warn} warn, ${Q.counts.fail} fail`) + `
  <div class="tiles">
    <div class="card tile"><span class="lbl">Requests this run</span><span class="big num">${fmt(run.requests)}</span><span class="note">to CISA, EPSS and NVD</span></div>
    <div class="card tile"><span class="lbl">NVD mode</span><span class="big num" style="font-size:20px">${esc(nvd.mode || "n/a")}</span><span class="note">${fmt(nvd.stored)} records, ${fmt(nvd.lookups)} single lookups</span></div>
    <div class="card tile"><span class="lbl">EPSS rows</span><span class="big num">${fmt(D.summary.epss_rows)}</span><span class="note">${esc((epss.loaded || []).join(", ") || "no new day")}</span></div>
    <div class="card tile"><span class="lbl">NVD rows stored</span><span class="big num">${fmt(D.summary.nvd_rows)}</span><span class="note">cursor ${esc((D.summary.nvd_cursor || "").slice(0, 16))}</span></div>
  </div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Status</th><th>Check</th><th>Value</th><th>Expected</th><th>Note</th></tr></thead>
    <tbody>${checks.map(c => `<tr><td><span class="pill ${c.status === "pass" ? "good" : c.status === "warn" ? "warn" : "bad"}">${c.status}</span></td><td>${esc(c.name)}</td><td class="num">${esc(c.value)}</td><td class="muted">${esc(c.expect)}</td><td class="muted">${esc(c.detail)}</td></tr>`).join("")}</tbody></table></div></section>`;
}


/* ---------- CVE detail panel ---------- */
const dlg = document.getElementById("detail");
function openDetail(id) {
  const r = D.priority.find(x => x.id === id);
  if (!r) return;
  hideTip();
  const hist = (D.history || {})[id] || [];
  const pts = hist.map(([d, e, p]) => ({x: d, y: e, p}));
  const saved = HOV.length;
  const fields = [
    ["In KEV", r.k ? `yes, added ${esc(r.a)}` : "no"],
    ["Ransomware use", r.k ? (r.rw ? "known" : "not known") : "n/a"],
    ["EPSS", `${pct(r.e, 2)} (percentile ${fmt(r.pc, 4)})`],
    ["CVSS", r.cv == null ? "not in NVD yet, counted as 5.0" : `${fmt(r.cv, 1)} ${esc(r.sv || "")}, v${esc(r.cvv)}`],
    ["CWE", esc(r.cwe || "n/a")],
    ["Published", esc(r.pub || "n/a")],
    ["SSVC automatable", esc(r.au || "n/a")],
    ["SSVC technical impact", esc(r.ti || "n/a")],
  ];
  dlg.innerHTML = `<div class="dhead"><div><h2 class="mono" style="font-size:20px;margin:0">${esc(id)}</h2>
      <p class="sub">${esc([r.v, r.p].filter(Boolean).join(" "))}${r.n ? `<br>${esc(r.n)}` : ""}</p></div>
      <button type="button" class="btn" id="dclose" aria-label="Close">Close</button></div>
    <div class="dscore"><span class="big num">${fmt(r.s, 1)}</span>${tierPill(r.t)}${r.f.length ? r.f.map(f => `<span class="pill warn">${esc(f)}</span>`).join("") : ""}</div>
    ${scoreBar(r)}
    <table style="margin-top:12px"><tbody>${COMP.map(c => `<tr><td><i class="sw" style="--c:${c.c};display:inline-block;width:12px;height:8px;border-radius:3px;background:var(--c);margin-right:8px"></i>${c.n}</td><td class="n num">${fmt(r.c[c.k], 2)}</td></tr>`).join("")}
      <tr class="total"><td>Total</td><td class="n num">${fmt(r.s, 2)}</td></tr></tbody></table>
    <h3>EPSS over time</h3>
    ${pts.length >= 2 ? lineChart(pts, {height: 150, yMin: 0, yMax: 1, yFmt: v => pct(v, 0), color: "var(--c-epss)", tipFn: q => `<span class="t">${esc(q.x)}</span><div class="r"><span>EPSS</span><span class="v">${pct(q.y, 2)}</span></div><div class="r"><span>Percentile</span><span class="v">${fmt(q.p, 4)}</span></div>`})
      : `<p class="muted">History is exported for the top ${300} CVEs and recent jumpers once two or more days are loaded.</p>`}
    <table style="margin-top:12px"><tbody>${fields.map(([k, v]) => `<tr><td class="muted">${k}</td><td>${v}</td></tr>`).join("")}</tbody></table>
    <p class="dlinks"><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}" target="_blank" rel="noopener">NVD record</a>
      ${r.k ? `<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${encodeURIComponent(id)}" target="_blank" rel="noopener">CISA KEV entry</a>` : ""}
      <a href="https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}&scope=time-series" target="_blank" rel="noopener">EPSS API</a></p>`;
  dlg.dataset.hovFrom = saved;
  dlg.querySelector("#dclose").addEventListener("click", () => dlg.close());
  if (!dlg.open) dlg.showModal();
  dlg.appendChild(tip);   // the dialog sits in the top layer, so the tooltip must live inside it
}
dlg.addEventListener("close", () => { hideTip(); document.body.appendChild(tip); HOV.length = +(dlg.dataset.hovFrom || HOV.length); if (location.hash.startsWith("#cve=")) try { history.replaceState(null, "", "#" + current) } catch (_) {} });
dlg.addEventListener("click", e => { if (e.target === dlg) dlg.close() });
document.addEventListener("click", e => {
  const b = e.target.closest("[data-cve]");
  if (!b) return;
  e.preventDefault();
  try { history.replaceState(null, "", "#cve=" + b.dataset.cve) } catch (_) {}
  openDetail(b.dataset.cve);
});

/* ---------- my stack: a vendor watchlist kept in this browser only ---------- */
const STACK_KEY = "kev-radar:stack";
function stackLoad() {
  const fromHash = new URLSearchParams(location.hash.split("?")[1] || "").get("v");
  if (fromHash) return fromHash.split(",").map(s => s.trim()).filter(Boolean);
  try { return JSON.parse(localStorage.getItem(STACK_KEY) || "[]") } catch (_) { return [] }
}
function stackSave(list) { try { localStorage.setItem(STACK_KEY, JSON.stringify(list)) } catch (_) {} }
let stackList = null;
function stack() {
  stackList ??= stackLoad();
  const names = new Set(stackList.map(v => v.toLowerCase()));
  const rows = D.priority.filter(r => r.v && names.has(r.v.toLowerCase()));
  const kev = rows.filter(r => r.k), act = rows.filter(r => r.t === "act-now");
  const fresh = D.changes.new_kev.filter(r => names.has((r.v || "").toLowerCase()));
  const share = `${location.origin}${location.pathname}#stack?v=${encodeURIComponent(stackList.join(","))}`;
  return head("My stack", "Pick the vendors you run. The list stays in this browser (localStorage); nothing is sent anywhere.", stackList.length ? `${stackList.length} vendors` : "") + `
  <div class="controls"><input type="search" id="vadd" list="vnames" placeholder="Add a vendor, e.g. Microsoft" aria-label="Add a vendor">
    <datalist id="vnames">${D.vendors.map(v => `<option value="${esc(v.v)}">`).join("")}</datalist>
    <button type="button" class="btn" id="vaddb">Add</button>
    ${stackList.length ? `<button type="button" class="btn" id="vcopy">Copy share link</button><button type="button" class="btn" id="vclear">Clear</button>` : ""}</div>
  ${stackList.length ? `<div class="controls">${stackList.map((v, i) => `<span class="chip">${esc(v)} <button type="button" class="cvebtn" data-rm="${i}" aria-label="Remove ${esc(v)}">x</button></span>`).join("")}</div>
  <div class="tiles">
    <div class="card tile solid"><span class="lbl">Act now</span><span class="big num">${act.length}</span><span class="note">in your stack</span></div>
    <div class="card tile"><span class="lbl">KEV entries</span><span class="big num">${kev.length}</span></div>
    <div class="card tile"><span class="lbl">New in KEV, 30 days</span><span class="big num">${fresh.length}</span></div>
    <div class="card tile"><span class="lbl">Ranked CVEs</span><span class="big num">${rows.length}</span></div></div>
  <section class="card panel-card solid-read"><div class="scroll">${table(rows.slice(0, 300))}</div>
    ${rows.length > 300 ? `<p class="hint">Showing the top 300 of ${rows.length}.</p>` : ""}
    <p class="hint" id="sharehint">Share link: <span class="mono">${esc(share)}</span></p></section>`
  : `<section class="card panel-card"><p class="muted">No vendors yet. Vendor names follow the KEV catalog (vendorProject), so pick from the suggestions.</p></section>`}`;
}
function stackBind() {
  const add = () => {
    const el = stage.querySelector("#vadd"), v = el.value.trim();
    if (!v) return;
    const match = D.vendors.find(x => x.v.toLowerCase() === v.toLowerCase());
    if (!stackList.some(x => x.toLowerCase() === v.toLowerCase())) stackList.push(match ? match.v : v);
    stackSave(stackList); show("stack", true);
  };
  stage.querySelector("#vaddb").addEventListener("click", add);
  stage.querySelector("#vadd").addEventListener("keydown", e => { if (e.key === "Enter") add() });
  stage.querySelectorAll("[data-rm]").forEach(b => b.addEventListener("click", () => { stackList.splice(+b.dataset.rm, 1); stackSave(stackList); show("stack", true) }));
  stage.querySelector("#vclear")?.addEventListener("click", () => { stackList = []; stackSave(stackList); show("stack", true) });
  stage.querySelector("#vcopy")?.addEventListener("click", e => {
    const link = stage.querySelector("#sharehint .mono").textContent;
    navigator.clipboard?.writeText(link).then(() => { e.target.textContent = "Copied" }, () => { e.target.textContent = "Copy failed" });
  });
}

/* ---------- routing ---------- */
const VIEWS = {overview, top: topList, changes, vendors, search, stack, quality};
const BIND = {top: topBind, vendors: vendorsBind, search: searchBind, stack: stackBind};
let current = "overview";
function show(name, keepScroll) {
  hideTip(); HOV.length = 0;
  name = String(name || "").split("?")[0];
  current = Object.hasOwn(VIEWS, name) ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  BIND[current]?.();
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!location.hash.startsWith("#" + current + "?")) try { history.replaceState(null, "", "#" + current) } catch (_) {}
  if (!keepScroll) scrollTo({top: 0});
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => { const h = location.hash.slice(1); if (h.startsWith("cve=")) openDetail(h.slice(4)); else if (h.split("?")[0] !== current) show(h, true) });

async function load() {
  const names = ["summary", "priority", "trends", "changes", "vendors", "quality"];
  try {
    const got = await Promise.all(names.map(n => fetch(`data/${n}.json`, {cache: "no-cache"}).then(r => { if (!r.ok) throw new Error(`${n}.json: HTTP ${r.status}`); return r.json() })));
    names.forEach((n, i) => D[n] = got[i]);
  } catch (e) {
    stage.innerHTML = `<div class="empty"><h1>Data did not load</h1><p>${esc(e.message)}</p><p>Run <code>python -m kevradar run</code> to build the data, then serve this folder over HTTP.</p></div>`;
    return;
  }
  const S = D.summary;
  document.getElementById("mid").textContent = `${fmt(S.tiers["act-now"])} to act on now, ${fmt(S.kev_new_7d)} new in KEV this week, ${fmt(S.jumps_today)} EPSS jumps`;
  document.getElementById("chip").textContent = `KEV ${S.kev_version} · EPSS ${S.epss_date}`;
  const h = location.hash.slice(1);
  show(h.startsWith("cve=") ? "overview" : h, true);
  // History is optional (older builds did not publish it), so it loads after the page is usable.
  D.history = await fetch("data/history.json", {cache: "no-cache"}).then(r => r.ok ? r.json() : {}).catch(() => ({}));
  if (h.startsWith("cve=")) openDetail(h.slice(4));
}
load();
