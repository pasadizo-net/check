import { backend, renderIndicator } from "./backend.js";
import { gatherCandidates, newContext } from "./context.js";
import { dnsCheck, exitCheck, ipv6Check, udpCheck, webrtcCheck } from "./checks/network.js";
import { h2Check, headersCheck, mtuCheck, rttCheck, tcpCheck, tlsCheck } from "./checks/proxy.js";
import { languageCheck, timezoneCheck, uaCheck } from "./checks/browser.js";
import { LABEL, ORDER, hostOf, parseUA, sleep, textReport, verdict, withDeadline } from "./util.js";

const CHECKS = [
  exitCheck, ipv6Check, webrtcCheck, dnsCheck, udpCheck,
  headersCheck, rttCheck, tcpCheck, mtuCheck, tlsCheck, h2Check,
  timezoneCheck, languageCheck, uaCheck,
];

// Checks that never touch the network run at once, while the page connects
// to the backend and the latency check measures the connection.
const EARLY = [uaCheck];
// The latency check measures the main connection and the others load it, so
// they wait for it, but never longer than this.
const RTT_HOLD_MS = 8000;
const DEFAULT_BUDGET_MS = 15000;
const SHOW_ELAPSED_AFTER_S = 3;
const THEME_KEY = "pasadizo-check.theme";

const $ = (sel) => document.querySelector(sel);
const cards = new Map();
const results = new Map(); // the latest finished result of each check
const pending = new Set(); // the checks the current run still waits for
let runId = 0;

// --- cards -------------------------------------------------------------------

function setOpen(node, open) {
  node.classList.toggle("expanded", open);
  node.querySelector(".card-head").setAttribute("aria-expanded", String(open));
  node.querySelector(".card-panel").inert = !open;
}

function buildCards() {
  const tpl = $("#card-tpl");
  for (const check of CHECKS) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    const id = check.id;
    node.id = `card-${id}`;
    node.dataset.id = id;
    const head = node.querySelector(".card-head");
    const panel = node.querySelector(".card-panel");
    const badge = node.querySelector(".badge");
    const title = node.querySelector(".card-title");
    const summary = node.querySelector(".card-summary");
    badge.id = `badge-${id}`;
    title.id = `title-${id}`;
    summary.id = `summary-${id}`;
    panel.id = `panel-${id}`;
    // The button's name is the status and the title; the summary describes it.
    head.setAttribute("aria-labelledby", `${badge.id} ${title.id}`);
    head.setAttribute("aria-describedby", summary.id);
    head.setAttribute("aria-controls", panel.id);
    title.textContent = check.title;
    node.querySelector(".why-text").textContent = check.why;
    head.addEventListener("click", () => {
      node.dataset.touched = "";
      setOpen(node, !node.classList.contains("expanded"));
    });
    document.querySelector(`[data-section="${check.section}"] .cards`).append(node);
    cards.set(id, node);
    markRunning(check);
  }
  for (const section of document.querySelectorAll(".group[data-section] .cards:not(.static)")) {
    section.before(buildNotice());
  }
}

// The notice that stands for a section whose checks all need a backend.
function buildNotice() {
  const box = document.createElement("div");
  box.className = "group-skip";
  const text = document.createElement("p");
  text.className = "group-skip-text";
  const btn = document.createElement("button");
  btn.className = "btn";
  btn.type = "button";
  btn.textContent = "Connect a backend";
  btn.addEventListener("click", () => $("#backend-dialog").showModal());
  box.append(text, btn);
  return box;
}

function badgeOf(node, status) {
  const badge = node.querySelector(".badge");
  badge.className = `badge ${status}`;
  badge.textContent = LABEL[status];
}

// markRunning shows a check as waiting. A card with an earlier result keeps
// it, dimmed, until the new one arrives, so nothing jumps.
function markRunning(check) {
  const node = cards.get(check.id);
  node.dataset.status = "running";
  badgeOf(node, "running");
  if (results.has(check.id)) node.dataset.stale = "";
  else node.querySelector(".card-summary").textContent = "Waiting…";
}

function renderCard(check, r) {
  const node = cards.get(check.id);
  delete node.dataset.stale;
  node.dataset.status = r.status;
  badgeOf(node, r.status);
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
  // Leaks and signals open by themselves, unless the reader opened or closed
  // this card.
  if (!("touched" in node.dataset)) setOpen(node, r.status === "fail" || r.status === "warn");
}

// --- summary -----------------------------------------------------------------

function tally() {
  const counts = Object.fromEntries(ORDER.map((s) => [s, 0]));
  for (const check of CHECKS) {
    if (!pending.has(check.id) && results.has(check.id)) counts[results.get(check.id).status]++;
  }
  return counts;
}

// The link of a count badge: the first card with that status, or its
// section's notice when the section is folded into one.
function anchorFor(status) {
  const check = CHECKS.find((c) => !pending.has(c.id) && results.get(c.id)?.status === status);
  const node = check && cards.get(check.id);
  if (!node) return "";
  const group = node.closest(".group");
  return group.hasAttribute("data-all-skipped") ? `#${group.id}` : `#${node.id}`;
}

function renderSummary() {
  const box = $("#summary");
  const counts = tally();
  const done = CHECKS.length - pending.size;
  const running = pending.size > 0;
  const v = verdict(counts, CHECKS.length);
  box.dataset.status = running ? "running" : v.status;
  box.style.setProperty("--done", String(done / CHECKS.length));

  let text = v.text;
  if (running && backend.state === "checking") text = "Connecting to the backend…";
  else if (running) text = `Running the checks: ${done} of ${CHECKS.length} done…`;
  $("#verdict-text").textContent = text;
  const note = $("#verdict-note");
  note.textContent = running ? "" : v.note;
  note.hidden = running || !v.note;

  const list = $("#counts");
  list.replaceChildren();
  for (const s of ORDER) {
    if (!counts[s]) continue;
    const a = document.createElement("a");
    a.className = `badge ${s}`;
    const href = anchorFor(s);
    if (href) a.href = href;
    a.textContent = `${counts[s]} ${LABEL[s]}`;
    list.append(a);
  }
}

// A section whose checks were all skipped for want of a backend shows one
// notice instead of a column of grey cards.
function renderSections() {
  for (const group of document.querySelectorAll(".group[data-section]")) {
    const ids = CHECKS.filter((c) => c.section === group.dataset.section).map((c) => c.id);
    if (!ids.length) continue;
    if (ids.some((id) => pending.has(id))) {
      // A backend is back and these checks run again: show their cards.
      if (backend.connected) group.removeAttribute("data-all-skipped");
      continue;
    }
    const folded = ids.every((id) => results.get(id)?.skipKind === "offline");
    group.toggleAttribute("data-all-skipped", folded);
    if (folded) {
      group.querySelector(".group-skip-text").textContent = backend.url
        ? `These ${ids.length} checks need the backend, which does not answer from this network.`
        : `These ${ids.length} checks need a backend, and this page has none configured.`;
    }
  }
}

const announce = (text) => { $("#live").textContent = text; };

function finalLine() {
  const counts = tally();
  const v = verdict(counts, CHECKS.length);
  return `${v.text}. ${counts.fail} leaks, ${counts.warn} signals${v.note ? `; ${v.note}` : ""}.`;
}

// --- running -----------------------------------------------------------------

function skipReason(check, b) {
  const needsBackend = check.backend || (check.needs && check.needs.length);
  if (!needsBackend) return null;
  if (!b.connected) {
    return { kind: "offline", text: b.url ? "Needs the backend, which is not reachable" : "Needs the backend, which is not configured" };
  }
  const missing = (check.needs || []).filter((f) => !b.feature(f));
  if (missing.length) return { kind: "feature", text: `The backend does not offer this (${missing.join(", ")})` };
  return null;
}

async function measure(check, ctx, id) {
  const node = cards.get(check.id);
  const summary = node.querySelector(".card-summary");
  const t0 = performance.now();
  let message = "Measuring…";
  let finished = false; // a check past its deadline may still report progress
  // A card with an earlier result keeps showing it; a new one shows what the
  // check waits for, and for how long.
  const show = () => {
    if (finished || id !== runId || "stale" in node.dataset) return;
    const s = Math.floor((performance.now() - t0) / 1000);
    summary.textContent = s >= SHOW_ELAPSED_AFTER_S ? `${message} ${s} s` : message;
  };
  const progress = (text) => { message = text; show(); };
  show();
  const tick = setInterval(show, 1000);
  const budget = check.budget || DEFAULT_BUDGET_MS;
  try {
    return await withDeadline(check.run({ ...ctx, progress }), budget, `no answer within ${budget / 1000} s`);
  } catch (e) {
    const summaryText = e.dependency && e.dependency !== check.id
      ? "Needs your exit address, which could not be found (see the first card)"
      : `The check could not finish: ${e.message || e}`;
    return { status: "error", summary: summaryText, rows: [] };
  } finally {
    finished = true;
    clearInterval(tick);
  }
}

async function runOne(check, ctx, id) {
  const skip = skipReason(check, ctx.backend);
  const r = skip ? { status: "skip", summary: skip.text, rows: [], skipKind: skip.kind } : await measure(check, ctx, id);
  if (id !== runId) return;
  pending.delete(check.id);
  results.set(check.id, r);
  renderCard(check, r);
  renderSections();
  renderSummary();
}

function setBusy(on) {
  backend.busy = on;
  const run = $("#run");
  run.disabled = on;
  run.textContent = on ? "Running…" : "Run again";
  for (const btn of document.querySelectorAll("[data-report]")) btn.disabled = on;
  $("main").setAttribute("aria-busy", String(on));
}

// runChecks runs list once `ready` (the backend's health check) settles.
// The checks that need no network start at once.
async function runChecks(list, ready = Promise.resolve()) {
  const id = ++runId;
  setBusy(true);
  pending.clear();
  for (const check of list) {
    pending.add(check.id);
    markRunning(check);
  }
  renderSummary();
  announce(`Running ${list.length} checks`);

  const browser = parseUA();
  // The STUN answers come in while the rest waits.
  const candidates = list.includes(webrtcCheck) ? gatherCandidates() : undefined;
  const early = list.filter((c) => EARLY.includes(c)).map((c) => runOne(c, newContext({ browser, candidates }), id));
  await ready;
  if (id !== runId) return;
  renderSections();

  const ctx = newContext({ browser, candidates });
  const rtt = list.includes(rttCheck) ? runOne(rttCheck, ctx, id) : null;
  if (rtt) await Promise.race([rtt, sleep(RTT_HOLD_MS)]);
  const rest = list.filter((c) => c !== rttCheck && !EARLY.includes(c)).map((c) => runOne(c, ctx, id));
  await Promise.all([...early, rtt, ...rest]);
  if (id !== runId) return;
  setBusy(false);
  announce(finalLine());
}

const runAll = (ready) => runChecks(CHECKS, ready);

// A backend that comes back: run only the checks that were skipped because it
// was away, and leave every other result where it is.
function rerunSkipped() {
  if (backend.busy) return;
  const redo = CHECKS.filter((c) => results.get(c.id)?.skipKind === "offline");
  if (redo.length) runChecks(redo);
}

// --- reports -----------------------------------------------------------------

function report() {
  return {
    tool: "pasadizo-check",
    page: location.origin + location.pathname,
    time: new Date().toISOString(),
    complete: pending.size === 0,
    backend: backend.connected ? { url: backend.url, version: backend.health.version } : null,
    browser: { userAgent: navigator.userAgent, languages: navigator.languages, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone },
    results: CHECKS.map((c) => {
      const r = results.get(c.id) || {};
      return { id: c.id, title: c.title, status: r.status, summary: r.summary, details: Object.fromEntries((r.rows || []).filter(([, v]) => v !== undefined && v !== null && v !== "")) };
    }),
  };
}

function summaryText() {
  return textReport({
    time: new Date(),
    verdict: verdict(tally(), CHECKS.length),
    backend: backend.connected ? hostOf(backend.url) : "",
    page: location.origin + location.pathname,
    results: CHECKS.filter((c) => results.has(c.id)).map((c) => ({ title: c.title, ...results.get(c.id) })),
  });
}

function flash(btn, text) {
  btn.textContent = text;
  announce(text);
  clearTimeout(btn.flashTimer);
  btn.flashTimer = setTimeout(() => { btn.textContent = btn.dataset.label; }, 1800);
}

async function copy(btn, text, file, type) {
  try {
    await navigator.clipboard.writeText(text);
    flash(btn, "Copied");
  } catch {
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([text], { type })), download: file });
    document.body.append(a);
    a.click();
    a.remove();
    // Safari and some Firefox versions cancel the download when the URL goes at once.
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    flash(btn, "Downloaded");
  }
}

function setupReports() {
  const text = $("#copy-text");
  const json = $("#copy-json");
  const share = $("#share");
  for (const btn of [text, json, share]) btn.dataset.label = btn.textContent;
  text.addEventListener("click", () => copy(text, summaryText(), "pasadizo-check.txt", "text/plain"));
  json.addEventListener("click", () => copy(json, JSON.stringify(report(), null, 2), "pasadizo-check-report.json", "application/json"));
  // Phones share straight to a chat; elsewhere copying is simpler.
  if (navigator.share && matchMedia("(pointer: coarse)").matches) {
    share.hidden = false;
    share.addEventListener("click", () => navigator.share({ title: "Pasadizo Check", text: summaryText() }).catch(() => {}));
  }
}

function renderCLI() {
  const pre = $("#cli-cmds");
  if (!backend.connected) {
    pre.textContent = "Connect a backend to see the commands.";
    return;
  }
  const lines = [
    "# What any program on this path looks like (address, TLS, HTTP/2, TCP):",
    `curl -s ${backend.api("/api/info")}?pretty`,
    "",
    "# Only the address and its network:",
    `curl -s ${backend.api("/api/ip")}?pretty`,
  ];
  const ep = backend.health.endpoints || {};
  if (ep.ipv4) lines.push("", "# IPv4 and IPv6 separately:", `curl -s ${ep.ipv4}/api/ip?pretty`);
  if (ep.ipv6) lines.push(`curl -s ${ep.ipv6}/api/ip?pretty`);
  if (ep.http3) lines.push("", "# Over UDP (needs a curl built with HTTP/3):", `curl -s --http3-only ${ep.http3}/api/info?pretty`);
  pre.textContent = lines.join("\n");
}

// --- backend dialog and theme -------------------------------------------------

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
    if (pending.size) renderSummary();
    if (b.connected && !wasConnected) rerunSkipped();
    wasConnected = b.connected;
  });

  pill.addEventListener("click", () => dialog.showModal());
  form.addEventListener("submit", (ev) => {
    const action = ev.submitter && ev.submitter.value;
    if (action === "save") backend.set(input.value);
    if (action === "reset") backend.set("");
    if (action === "save" || action === "reset" || action === "retry") runAll(backend.check());
  });
}

function setupTheme() {
  const btn = $("#theme");
  const root = document.documentElement;
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const system = () => (dark.matches ? "dark" : "light");
  const current = () => root.dataset.theme || system();
  const label = () => {
    const text = current() === "dark" ? "Switch to the light theme" : "Switch to the dark theme";
    btn.setAttribute("aria-label", text);
    btn.title = text;
  };
  btn.addEventListener("click", () => {
    const next = current() === "dark" ? "light" : "dark";
    // Back on the system's own choice: follow the system again.
    try {
      if (next === system()) {
        delete root.dataset.theme;
        localStorage.removeItem(THEME_KEY);
      } else {
        root.dataset.theme = next;
        localStorage.setItem(THEME_KEY, next);
      }
    } catch { /* private mode: the choice lasts for this page view */ }
    label();
  });
  dark.addEventListener("change", label);
  label();
}

function main() {
  setupTheme();
  buildCards();
  setupDialog();
  setupReports();
  $("#run").addEventListener("click", () => runAll());
  backend.resolve();
  runAll(backend.check()).then(() => backend.startPolling());
}

main();
