"use strict";
// All dynamic text is inserted with textContent. Log data is untrusted: never innerHTML.
const $ = (id) => document.getElementById(id);
const PAGE = 25;
const state = { severity: "low", ip: "", username: "", type: "", offset: 0 };
let chart = null;

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
const when = (iso) => iso.replace("T", " ").slice(0, 19);
const say = (msg, isError = false) => {
  $("status").textContent = msg;
  $("status").className = isError ? "err" : "";
};

async function api(path, params = {}) {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null));
  const res = await fetch(`/api/${path}?${q}`);
  if (!res.ok) throw new Error(`Request to /api/${path} failed (HTTP ${res.status})`);
  return res.json();
}

function row(cells, cls, onPick) {
  const tr = el("tr", cls);
  cells.forEach(([text, c]) => tr.appendChild(el("td", c, text)));
  if (onPick) {
    tr.classList.add("pick");
    tr.tabIndex = 0;
    tr.addEventListener("click", onPick);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") onPick(); });
  }
  return tr;
}

function filterByIp(ip) {
  Object.assign(state, { ip, offset: 0 });
  $("f-ip").value = ip;
  loadEvents();
  $("h-events").scrollIntoView({ behavior: "smooth" });
}

function renderSummary(s) {
  const box = $("summary");
  box.replaceChildren();
  const top = s.top_source_ips[0];
  const hi = (s.alerts_by_severity.critical || 0) + (s.alerts_by_severity.high || 0);
  [[s.total_events, "events analysed"], [s.total_alerts, "alerts"], [hi, "critical or high"],
   [top ? top.failures : 0, top ? `failed logins from ${top.ip}` : "failed logins from top IP"]]
    .forEach(([n, label]) => {
      const d = el("div");
      d.append(el("b", "", String(n)), el("span", "", label));
      box.appendChild(d);
    });
}

function renderChart(points) {
  const labels = points.map((p) => p.hour.slice(5, 10) + " " + p.hour.slice(11, 13) + ":00");
  const data = points.map((p) => p.count);
  if (chart) chart.destroy();
  chart = new Chart($("chart"), {
    type: "bar",
    data: { labels, datasets: [{ label: "Failed logins", data, backgroundColor: "#ff9a4d", borderRadius: 2 }] },
    options: {
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: "#8b97a8", maxRotation: 0, autoSkip: true }, grid: { display: false } },
        y: { beginAtZero: true, ticks: { color: "#8b97a8", precision: 0 }, grid: { color: "#2a3340" } },
      },
    },
  });
}

function renderIps(list) {
  const ol = $("ips");
  ol.replaceChildren();
  const max = Math.max(1, ...list.map((i) => i.failures));
  list.forEach((i) => {
    const bar = el("i");
    bar.style.width = `${(i.failures / max) * 100}%`;
    const b = el("button");
    b.type = "button";
    b.title = `Show events from ${i.ip}`;
    b.append(el("span", "", i.ip), bar, el("span", "", String(i.failures)));
    b.addEventListener("click", () => filterByIp(i.ip));
    const li = el("li");
    li.appendChild(b);
    ol.appendChild(li);
  });
  if (!list.length) ol.appendChild(el("li", "empty", "No failed logins yet."));
}

async function loadAlerts() {
  const page = await api("alerts", { min_severity: state.severity, limit: 100 });
  const body = $("alerts");
  body.replaceChildren();
  page.items.forEach((a) => {
    const tr = row(
      [[a.severity, "sev"], [a.rule, ""], [a.source_ip, "mono"], [String(a.event_count), ""],
       [when(a.first_seen), "mono"], [a.description, ""]],
      `sev-${a.severity}`, () => filterByIp(a.source_ip));
    body.appendChild(tr);
  });
  if (!page.items.length) {
    const tr = el("tr"), td = el("td", "empty", "No alerts. Upload an auth log to get started.");
    td.colSpan = 6; tr.appendChild(td); body.appendChild(tr);
  }
}

async function loadEvents() {
  const page = await api("events", {
    ip: state.ip, username: state.username, event_type: state.type, limit: PAGE, offset: state.offset,
  });
  const body = $("events");
  body.replaceChildren();
  page.items.forEach((e) => {
    const tr = row([[when(e.timestamp), "mono"], [e.event_type.replace("_", " "), ""], [e.username, ""],
      [e.source_ip, "mono"], [e.auth_method || "", ""]]);
    tr.title = e.raw;
    body.appendChild(tr);
  });
  if (!page.items.length) {
    const tr = el("tr"), td = el("td", "empty", "No events match these filters.");
    td.colSpan = 5; tr.appendChild(td); body.appendChild(tr);
  }
  const from = page.total ? state.offset + 1 : 0;
  $("range").textContent = `${from}–${state.offset + page.items.length} of ${page.total}`;
  $("prev").disabled = state.offset === 0;
  $("next").disabled = state.offset + PAGE >= page.total;
}

async function refresh() {
  try {
    const stats = await api("stats");
    renderSummary(stats);
    renderChart(stats.failures_per_hour);
    renderIps(stats.top_source_ips);
    await Promise.all([loadAlerts(), loadEvents()]);
  } catch (err) {
    say(`${err.message}. Is the server running?`, true);
  }
}

async function upload(file) {
  const headers = $("key").value ? { "X-API-Key": $("key").value } : {};
  const body = new FormData();
  body.append("file", file);
  say(`Uploading ${file.name}…`);
  const res = await fetch(`/api/ingest?year=${encodeURIComponent($("year").value)}`, { method: "POST", body, headers });
  if (res.status === 401) return say("The server requires an API key. Enter it above and upload again.", true);
  if (res.status === 413) return say("File is larger than 10 MB.", true);
  if (!res.ok) return say(`Upload failed (HTTP ${res.status}). Check that the year is between 2000 and 2100.`, true);
  const r = await res.json();
  say(`Ingested ${r.source}: ${r.events_parsed} events, ${r.alerts_total} alerts.`);
  state.offset = 0;
  await refresh();
}

function bind() {
  $("year").value = new Date().getFullYear();
  $("file").addEventListener("change", (e) => { if (e.target.files[0]) upload(e.target.files[0]); e.target.value = ""; });
  $("sev").addEventListener("change", (e) => { state.severity = e.target.value; loadAlerts(); });
  const apply = () => {
    Object.assign(state, { ip: $("f-ip").value.trim(), username: $("f-user").value.trim(), type: $("f-type").value, offset: 0 });
    loadEvents();
  };
  ["f-ip", "f-user"].forEach((id) => $(id).addEventListener("change", apply));
  $("f-type").addEventListener("change", apply);
  $("clear").addEventListener("click", () => {
    ["f-ip", "f-user", "f-type"].forEach((id) => { $(id).value = ""; });
    apply();
  });
  $("prev").addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE); loadEvents(); });
  $("next").addEventListener("click", () => { state.offset += PAGE; loadEvents(); });
}

bind();
refresh();
