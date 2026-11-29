import { backend, renderIndicator } from "./backend.js";
import { newContext } from "./context.js";
import { dnsCheck, exitCheck, ipv6Check, udpCheck, webrtcCheck } from "./checks/network.js";
import { h2Check, headersCheck, mtuCheck, rttCheck, tcpCheck, tlsCheck } from "./checks/proxy.js";
import { languageCheck, timezoneCheck, uaCheck } from "./checks/browser.js";

const CHECKS = [
  exitCheck, ipv6Check, webrtcCheck, dnsCheck, udpCheck,
  headersCheck, rttCheck, tcpCheck, mtuCheck, tlsCheck, h2Check,
  timezoneCheck, languageCheck, uaCheck,
];

const LABEL = { pass: "No signal", warn: "Signal", fail: "Leak", info: "Info", skip: "Skipped", error: "Error", running: "Running" };
const ORDER = ["fail", "warn", "pass", "info", "skip", "error"];

const $ = (sel) => document.querySelector(sel);
const cards = new Map();
const results = new Map();
let runId = 0;

function buildCards() {
  const tpl = $("#card-tpl");
  for (const check of CHECKS) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    node.dataset.id = check.id;
    node.querySelector(".card-title").textContent = check.title;
    node.querySelector(".why").textContent = check.why;
    const head = node.querySelector(".card-head");
    const body = node.querySelector(".card-body");
    head.addEventListener("click", () => {
      const open = head.getAttribute("aria-expanded") !== "true";
      head.setAttribute("aria-expanded", String(open));
      body.hidden = !open;
    });
    document.querySelector(`[data-section="${check.section}"] .cards`).append(node);
    cards.set(check.id, node);
  }
}

function renderCard(check, r) {
  const node = cards.get(check.id);
  node.dataset.status = r.status;
  const badge = node.querySelector(".badge");
  badge.className = `badge ${r.status}`;
  badge.textContent = LABEL[r.status];
  node.querySelector(".card-summary").textContent = r.summary || "";
  const tbody = node.querySelector(".kv tbody");
  tbody.replaceChildren();
  for (const [k, v] of r.rows || []) {
    if (v === undefined || v === null || v === "") continue;
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    const td = document.createElement("td");
    th.textContent = k;
    td.textContent = String(v);
    tr.append(th, td);
    tbody.append(tr);
  }
  const raw = node.querySelector(".raw");
  raw.hidden = r.raw === undefined;
  raw.querySelector("pre").textContent = r.raw === undefined ? "" : JSON.stringify(r.raw, null, 2);
}

function skipReason(check) {
  const needsBackend = check.backend || (check.needs && check.needs.length);
  if (!needsBackend) return "";
  if (!backend.connected) {
    return backend.url ? "Needs the backend, which is not reachable" : "Needs the backend, which is not configured";
  }
  const missing = (check.needs || []).filter((f) => !backend.feature(f));
  if (missing.length) return `The backend does not offer this (${missing.join(", ")})`;
  return "";
}

function renderSummary() {
  const counts = Object.fromEntries(ORDER.map((s) => [s, 0]));
  let running = 0;
  for (const check of CHECKS) {
    const r = results.get(check.id);
    if (!r || r.status === "running") running++;
    else counts[r.status]++;
  }
  const box = $("#counts");
  box.replaceChildren();
  const verdict = document.createElement("span");
  verdict.className = "verdict";
  verdict.textContent = running
    ? `Running ${CHECKS.length - running}/${CHECKS.length}…`
    : counts.fail ? "Your real network or location is exposed"
      : counts.warn ? "No leaks, but a proxy or VPN is detectable"
        : "Nothing detectable found";
  box.append(verdict);
  for (const s of ORDER) {
    if (!counts[s]) continue;
    const b = document.createElement("span");
    b.className = `badge ${s}`;
    b.textContent = `${counts[s]} ${LABEL[s]}`;
    box.append(b);
  }
}

async function runOne(check, ctx, id) {
  const skip = skipReason(check);
  let r;
  if (skip) {
    r = { status: "skip", summary: skip, rows: [] };
  } else {
    try {
      r = await check.run(ctx);
    } catch (e) {
      r = { status: "error", summary: `The check failed: ${e.message || e}`, rows: [] };
    }
  }
  if (id !== runId) return;
  results.set(check.id, r);
  renderCard(check, r);
  renderSummary();
}

async function runAll() {
  const id = ++runId;
  const btn = $("#run");
  btn.disabled = true;
  results.clear();
  for (const check of CHECKS) {
    results.set(check.id, { status: "running" });
    renderCard(check, { status: "running", summary: "Measuring…", rows: [] });
  }
  renderSummary();
  const ctx = newContext();
  // The latency check measures the connection; run it before the others load it.
  await runOne(rttCheck, ctx, id);
  await Promise.all(CHECKS.filter((c) => c !== rttCheck).map((c) => runOne(c, ctx, id)));
  if (id === runId) btn.disabled = false;
}

function report() {
  return {
    tool: "pasadizo-check",
    page: location.origin + location.pathname,
    time: new Date().toISOString(),
    backend: backend.connected ? { url: backend.url, version: backend.health.version } : null,
    browser: { userAgent: navigator.userAgent, languages: navigator.languages, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone },
    results: CHECKS.map((c) => {
      const r = results.get(c.id) || {};
      return { id: c.id, title: c.title, status: r.status, summary: r.summary, details: Object.fromEntries((r.rows || []).filter(([, v]) => v !== undefined && v !== null && v !== "")) };
    }),
  };
}

async function copyReport() {
  const btn = $("#copy");
  const text = JSON.stringify(report(), null, 2);
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "Copied";
  } catch {
    const blob = new Blob([text], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: "pasadizo-check-report.json" });
    a.click();
    URL.revokeObjectURL(a.href);
    btn.textContent = "Downloaded";
  }
  setTimeout(() => { btn.textContent = "Copy report"; }, 1800);
}

function renderCLI() {
  const pre = $("#cli-cmds");
  if (!backend.connected) {
    pre.textContent = "Connect a backend to see the commands.";
    return;
  }
  const lines = [
    "# What any program on this path looks like (address, TLS, HTTP/2, TCP):",
    `curl -s ${backend.api("/api/info")}`,
    "",
    "# Only the address and its network:",
    `curl -s ${backend.api("/api/ip")}`,
  ];
  const ep = backend.health.endpoints || {};
  if (ep.ipv4) lines.push("", "# IPv4 and IPv6 separately:", `curl -s ${ep.ipv4}/api/ip`);
  if (ep.ipv6) lines.push(`curl -s ${ep.ipv6}/api/ip`);
  if (ep.http3) lines.push("", "# Over UDP (needs a curl built with HTTP/3):", `curl -s --http3-only ${ep.http3}/api/info`);
  pre.textContent = lines.join("\n");
}

function setupDialog() {
  const pill = $("#backend-pill");
  const dialog = $("#backend-dialog");
  const form = $("#backend-form");
  const input = $("#backend-url");
  const update = renderIndicator(pill, dialog);

  let wasConnected = false;
  backend.listeners.add((b) => {
    update(b);
    renderCLI();
    // A backend that comes back after the first run: run again, so that the
    // skipped checks get their results.
    if (b.connected && !wasConnected && results.size && [...results.values()].some((r) => r.status === "skip")) runAll();
    wasConnected = b.connected;
  });

  pill.addEventListener("click", () => dialog.showModal());
  form.addEventListener("submit", async (ev) => {
    const action = ev.submitter && ev.submitter.value;
    if (action === "save") backend.set(input.value);
    if (action === "reset") backend.set("");
    if (action === "save" || action === "reset" || action === "retry") {
      wasConnected = true; // runAll below covers it
      await backend.check();
      runAll();
    }
  });
}

async function main() {
  buildCards();
  setupDialog();
  $("#run").addEventListener("click", runAll);
  $("#copy").addEventListener("click", copyReport);
  backend.resolve();
  await backend.check();
  backend.startPolling();
  runAll();
}

main();
