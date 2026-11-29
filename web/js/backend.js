// Finds the backend, keeps its health current, and drives the header indicator.
import config from "../config.js";
import { fetchJSON } from "./util.js";

const STORAGE_KEY = "pasadizo-check.backend";
const POLL_MS = 30000;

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
  },

  emit() { for (const fn of this.listeners) fn(this); },

  async check() {
    if (!this.url) {
      this.state = "none"; this.health = null; this.error = "";
      this.emit();
      return this;
    }
    const before = this.state;
    if (before !== "connected") { this.state = "checking"; this.emit(); }
    try {
      const h = await fetchJSON(this.api("/api/health"), { timeout: 5000 });
      if (h.service !== "pasadizo-check") throw new Error("this URL is not a pasadizo-check backend");
      this.health = h; this.state = "connected"; this.error = "";
    } catch (e) {
      this.health = null;
      this.state = e.name === "AbortError" || e instanceof TypeError ? "offline" : "error";
      this.error = e.name === "AbortError" ? "timed out" : e.message;
    }
    this.emit();
    return this;
  },

  startPolling() {
    setInterval(() => { if (document.visibilityState === "visible") this.check(); }, POLL_MS);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") this.check();
    });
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
  const text = pill.querySelector(".pill-text");
  const status = dialog.querySelector("#backend-status");
  const feats = dialog.querySelector("#backend-features");
  const input = dialog.querySelector("#backend-url");

  return (b) => {
    pill.dataset.state = b.state;
    const host = b.url ? b.url.replace(/^https?:\/\//, "") : "";
    const label = {
      none: "Backend: not configured",
      checking: `Backend: connecting…`,
      connected: `Backend connected`,
      offline: "Backend unreachable",
      error: "Backend error",
    }[b.state];
    text.textContent = label;
    pill.title = b.url ? `${host}${b.error ? " — " + b.error : ""}` : "No backend: some checks are skipped";

    status.textContent = {
      none: "No backend is configured. The checks that need a server (DNS, TLS, HTTP/2, TCP, latency, UDP) are skipped; the rest use public services.",
      checking: `Connecting to ${host}…`,
      connected: `Connected to ${host}${b.health && b.health.version ? ` (version ${b.health.version})` : ""}.`,
      offline: `Cannot reach ${host}${b.error ? ` (${b.error})` : ""}. The server may be down or blocked on your network, or the browser blocked the request.`,
      error: `${host} answered, but: ${b.error}.`,
    }[b.state];

    feats.replaceChildren();
    if (b.connected && b.health.features) {
      for (const [k, on] of Object.entries(b.health.features)) {
        const li = document.createElement("li");
        li.className = `badge ${on ? "pass" : "skip"}`;
        li.textContent = `${on ? "✓" : "–"} ${FEATURE_LABELS[k] || k}`;
        feats.append(li);
      }
    }
    if (document.activeElement !== input) input.value = b.source === "default" ? "" : b.url;
    input.placeholder = config.backend || "https://check.example.org";
  };
}
