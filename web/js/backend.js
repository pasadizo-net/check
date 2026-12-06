// Finds the backend, keeps its health current, and drives the header indicator.
import config from "../config.js";
import { fetchJSON } from "./util.js";

const STORAGE_KEY = "pasadizo-check.backend";
const POLL_MS = 30000;
// The first contact needs TCP, TLS and a request, and one lost SYN alone
// costs a second: it gets more time and one retry before "unreachable".
const FIRST_TIMEOUT_MS = 9000;
const POLL_TIMEOUT_MS = 5000;
// Polls that must fail in a row before a connected backend counts as gone.
const MAX_FAILS = 2;

function stored() {
  try { return localStorage.getItem(STORAGE_KEY) || ""; } catch { return ""; }
}

function store(v) {
  try {
    if (v) localStorage.setItem(STORAGE_KEY, v);
    else localStorage.removeItem(STORAGE_KEY);
  } catch { /* private mode: keep it for this page view only */ }
}

function clean(url) {
  return (url || "").trim().replace(/\/+$/, "");
}

export const backend = {
  url: "",
  source: "",
  state: "none", // none | checking | connected | offline | error
  health: null,
  error: "",
  fails: 0,
  lastOk: 0, // performance.now() of the last good health check
  busy: false, // a run is going on: no polls, they would disturb it
  listeners: new Set(),

  get connected() { return this.state === "connected"; },
  feature(name) { return Boolean(this.connected && this.health.features && this.health.features[name]); },
  api(path) { return `${this.url}${path}`; },

  resolve() {
    const q = new URLSearchParams(location.search).get("backend");
    if (q) { this.url = clean(q); this.source = "link"; return; }
    const s = stored();
    if (s) { this.url = clean(s); this.source = "saved"; return; }
    this.url = clean(config.backend);
    this.source = this.url ? "default" : "";
  },

  set(url) {
    store(clean(url));
    const params = new URLSearchParams(location.search);
    if (params.has("backend")) {
      params.delete("backend");
      history.replaceState(null, "", `${location.pathname}${params.size ? "?" + params : ""}`);
    }
    this.resolve();
    this.state = this.url ? "checking" : "none";
    this.health = null;
    this.error = "";
    this.fails = 0;
    this.emit();
  },

  emit() { for (const fn of this.listeners) fn(this); },

  async check() {
    if (!this.url) {
      this.state = "none"; this.health = null; this.error = "";
      this.emit();
      return this;
    }
    const first = this.state !== "connected";
    if (first && this.state !== "checking") { this.state = "checking"; this.emit(); }
    let health = null;
    let err = null;
    for (let attempt = 0; attempt < (first ? 2 : 1); attempt++) {
      try {
        health = await fetchJSON(this.api("/api/health"), { timeout: first ? FIRST_TIMEOUT_MS : POLL_TIMEOUT_MS });
        err = health.service === "pasadizo-check" ? null : new Error("this URL is not a pasadizo-check backend");
        break;
      } catch (e) {
        err = e;
        if (e.kind !== "timeout" && e.kind !== "network") break;
      }
    }
    if (!err) {
      this.health = health; this.state = "connected"; this.error = ""; this.fails = 0;
      this.lastOk = performance.now();
    } else {
      // One lost probe on a lossy link is not an outage.
      if (!first && ++this.fails < MAX_FAILS) return this;
      this.health = null; this.fails = 0;
      this.state = err.kind === "timeout" || err.kind === "network" ? "offline" : "error";
      this.error = err.message;
    }
    this.emit();
    return this;
  },

  startPolling() {
    const poll = () => { if (document.visibilityState === "visible" && !this.busy) this.check(); };
    setInterval(poll, POLL_MS);
    document.addEventListener("visibilitychange", poll);
  },
};

const FEATURE_LABELS = {
  tls_fingerprint: "TLS fingerprint",
  http2: "HTTP/2 fingerprint",
  http3: "HTTP/3 (UDP)",
  tcp_syn: "TCP SYN fingerprint",
  tcp_info: "TCP round trip",
  dns_leak: "DNS leak test",
  geo: "IP network database",
};

export function renderIndicator(pill, dialog) {
  const label = pill.querySelector(".pill-label");
  const hostEl = pill.querySelector(".pill-host");
  const status = dialog.querySelector("#backend-status");
  const statusText = status.querySelector(".status-text");
  const feats = dialog.querySelector("#backend-features");
  const input = dialog.querySelector("#backend-url");

  return (b) => {
    pill.dataset.state = b.state;
    status.dataset.state = b.state;
    const host = b.url ? b.url.replace(/^https?:\/\//, "") : "";
    label.textContent = {
      none: "Backend: not configured",
      checking: "Backend: connecting…",
      connected: "Backend connected",
      offline: "Backend unreachable",
      error: "Backend error",
    }[b.state];
    // Touch screens never show a title: the host is in the pill itself.
    hostEl.textContent = host ? ` · ${host}` : "";
    pill.title = b.url ? `${host}${b.error ? " — " + b.error : ""}` : "No backend: some checks are skipped";

    statusText.textContent = {
      none: "No backend is configured. The checks that need a server (DNS, TLS, HTTP/2, TCP, latency, UDP) are skipped; the rest use public services.",
      checking: `Connecting to ${host}…`,
      connected: `Connected to ${host}${b.health && b.health.version ? ` (version ${b.health.version})` : ""}.`,
      offline: `${b.error || `Cannot reach ${host}`}. The server may be down or blocked on your network, or the browser blocked the request.`,
      error: `${host} answered, but: ${b.error}.`,
    }[b.state];

    feats.replaceChildren();
    if (b.connected && b.health.features) {
      for (const [k, on] of Object.entries(b.health.features)) {
        const li = document.createElement("li");
        li.className = `badge ${on ? "pass" : "skip"}`;
        const state = document.createElement("span");
        state.className = "sr-only";
        state.textContent = on ? " (available)" : " (not available)";
        li.append(FEATURE_LABELS[k] || k, state);
        feats.append(li);
      }
    }
    if (document.activeElement !== input) input.value = b.source === "default" ? "" : b.url;
    input.placeholder = config.backend || "https://check.example.org";
  };
}
