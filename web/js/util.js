// Small helpers shared by the checks.

const seconds = (msec) => `${Number((msec / 1000).toFixed(1))} s`;

export function hostOf(url) {
  try {
    return new URL(url, globalThis.location?.href).host || url;
  } catch {
    return url;
  }
}

function fetchError(kind, message, status) {
  return Object.assign(new Error(message), { kind, status });
}

// fetchJSON fetches url and parses the JSON answer. A failure is a sentence a
// person can read, naming the host, with `kind` for the code: timeout,
// network (blocked, offline, refused or CORS), http (the backend's own
// {"error"} message when it sent one) or parse.
export async function fetchJSON(url, { timeout = 6000 } = {}) {
  const host = hostOf(url);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  const late = () => fetchError("timeout", `${host} did not answer within ${seconds(timeout)}`);
  try {
    let res;
    try {
      res = await fetch(url, { cache: "no-store", credentials: "omit", signal: ctrl.signal });
    } catch (e) {
      if (ctrl.signal.aborted || e.name === "AbortError") throw late();
      throw fetchError("network", `${host} could not be reached (blocked, offline or refused)`);
    }
    if (!res.ok) {
      let msg = "";
      try {
        msg = (await res.json()).error || "";
      } catch { /* not JSON: an HTTP/2 answer has no status text either */ }
      throw fetchError("http", msg || `${host} answered HTTP ${res.status}`, res.status);
    }
    try {
      return await res.json();
    } catch {
      if (ctrl.signal.aborted) throw late();
      throw fetchError("parse", `${host} did not answer with JSON`);
    }
  } finally {
    clearTimeout(timer);
  }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// withDeadline settles like promise, or rejects with message after ms.
export function withDeadline(promise, ms, message) {
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => reject(fetchError("timeout", message)), ms);
  });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}

export function randomHex(bytes) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

// Hosting/cloud keywords, the same list as the backend's netinfo package.
const HOSTING = [
  "akamai", "alibaba", "amazon", "aws", "azure", "choopa", "cloudflare", "contabo", "datacamp",
  "datacenter", "data center", "digitalocean", "fastly", "gcore", "g-core", "google cloud", "hetzner",
  "host", "ionos", "leaseweb", "linode", "m247", "microsoft", "oracle", "ovh", "scaleway", "server",
  "tencent", "vultr", "worldstream", "colocrossing", "psychz", "quadranet", "packet", "equinix",
  "zenlayer", "cogent", "upcloud", "kamatera", "netcup", "aeza", "stark industries", "pq hosting",
  "hostinger", "vps", "cloud", "frantech", "buyvm", "racknerd", "dmit", "bandwagon",
];

export function isHosting(org) {
  const o = (org || "").toLowerCase();
  return o !== "" && HOSTING.some((k) => o.includes(k));
}

export function describeGeo(g) {
  if (!g) return "unknown network";
  const parts = [];
  if (g.country_name || g.country) parts.push(g.country_name || g.country);
  if (g.asn) parts.push(`AS${g.asn}`);
  if (g.org) parts.push(g.org);
  return parts.join(" · ") || "unknown network";
}

export function sameNetwork(a, b) {
  if (!a || !b) return null;
  if (a.asn && b.asn) return a.asn === b.asn;
  if (a.country && b.country) return a.country === b.country;
  return null;
}

// --- public fallbacks, used only without a backend -------------------------

function normalizeIpwho(d) {
  if (!d || d.success === false) return null;
  const c = d.connection || {};
  return {
    country: d.country_code || "",
    country_name: d.country || "",
    city: d.city || "",
    time_zone: (d.timezone && d.timezone.id) || "",
    asn: c.asn || 0,
    org: c.org || c.isp || "",
    hosting: isHosting(c.org || c.isp),
    source: "ipwho.is",
  };
}

function normalizeIpapi(d) {
  if (!d || d.error) return null;
  return {
    country: d.country_code || "",
    country_name: d.country_name || "",
    city: d.city || "",
    time_zone: d.timezone || "",
    asn: parseInt(String(d.asn || "").replace(/^AS/i, ""), 10) || 0,
    org: d.org || "",
    hosting: isHosting(d.org),
    source: "ipapi.co",
  };
}

// Both services are often filtered in Iran: short timeouts keep a blocked one
// from holding every check that needs the exit's network.
export async function publicGeo(ip) {
  try {
    const g = normalizeIpwho(await fetchJSON(`https://ipwho.is/${encodeURIComponent(ip)}`, { timeout: 4000 }));
    if (g) return g;
  } catch { /* try the next service */ }
  try {
    return normalizeIpapi(await fetchJSON(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, { timeout: 4000 }));
  } catch {
    return null;
  }
}

export async function publicIP(family) {
  const host = { 4: "api.ipify.org", 6: "api6.ipify.org", 0: "api64.ipify.org" }[family];
  const d = await fetchJSON(`https://${host}?format=json`, { timeout: 5000 });
  return d.ip;
}

// --- user agent --------------------------------------------------------------

export function parseUA() {
  const ua = navigator.userAgent;
  const touch = navigator.maxTouchPoints > 1;
  let os = "Unknown";
  if (/Windows NT/.test(ua)) os = "Windows";
  else if (/iPhone|iPad|iPod/.test(ua)) os = "iOS";
  else if (/Macintosh|Mac OS X/.test(ua)) os = touch ? "iOS" : "macOS";
  else if (/Android/.test(ua)) os = "Android";
  else if (/CrOS/.test(ua)) os = "ChromeOS";
  else if (/Linux/.test(ua)) os = "Linux";

  let browser = "Unknown";
  let version = "";
  const m = (re) => { const r = ua.match(re); return r ? r[1] : ""; };
  if (/Edg\//.test(ua)) { browser = "Edge"; version = m(/Edg\/(\d+)/); }
  else if (/OPR\//.test(ua)) { browser = "Opera"; version = m(/OPR\/(\d+)/); }
  else if (/SamsungBrowser\//.test(ua)) { browser = "Samsung Internet"; version = m(/SamsungBrowser\/(\d+)/); }
  else if (/FxiOS\//.test(ua)) { browser = "Firefox"; version = m(/FxiOS\/(\d+)/); }
  else if (/Firefox\//.test(ua)) { browser = "Firefox"; version = m(/Firefox\/(\d+)/); }
  else if (/CriOS\//.test(ua)) { browser = "Chrome"; version = m(/CriOS\/(\d+)/); }
  else if (/Chrome\//.test(ua)) { browser = "Chrome"; version = m(/Chrome\/(\d+)/); }
  else if (/Safari\//.test(ua)) { browser = "Safari"; version = m(/Version\/(\d+)/); }

  // Every browser on iOS uses Apple's WebKit and network stack.
  let engine = "unknown";
  if (os === "iOS") engine = "webkit";
  else if (browser === "Firefox") engine = "gecko";
  else if (["Chrome", "Edge", "Opera", "Samsung Internet"].includes(browser)) engine = "chromium";
  else if (browser === "Safari") engine = "webkit";

  // The TCP/IP stack family the SYN fingerprint should show.
  const stack = { Windows: "Windows", macOS: "macOS/iOS", iOS: "macOS/iOS", Android: "Linux/Android",
    Linux: "Linux/Android", ChromeOS: "Linux/Android" }[os] || "Unknown";

  return { ua, os, browser, version, engine, stack };
}

export function tzOffsetMinutes(timeZone, date = new Date()) {
  try {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    }).formatToParts(date);
    const v = Object.fromEntries(parts.map((p) => [p.type, p.value]));
    const asUTC = Date.UTC(+v.year, +v.month - 1, +v.day, +v.hour, +v.minute, +v.second);
    return Math.round((asUTC - date.getTime()) / 60000);
  } catch {
    return null;
  }
}

export function fmtOffset(min) {
  if (min === null || min === undefined) return "?";
  const sign = min >= 0 ? "+" : "−";
  const a = Math.abs(min);
  return `UTC${sign}${Math.floor(a / 60)}${a % 60 ? ":" + String(a % 60).padStart(2, "0") : ""}`;
}

export const ms = (v) => (v === null || v === undefined || Number.isNaN(v) ? "?" : `${v.toFixed(1)} ms`);

// --- results -----------------------------------------------------------------

export const LABEL = { pass: "No signal", warn: "Signal", fail: "Leak", info: "Info", skip: "Skipped", error: "Error", running: "Running" };
export const GLYPH = { pass: "✓", warn: "!", fail: "✕", info: "i", skip: "–", error: "⚠" };
// Severity order, for the counts and the text report.
export const ORDER = ["fail", "warn", "pass", "info", "skip", "error"];

// verdict sums up the counts of finished checks. It never claims more than
// the checks that ran: skipped and failed checks are named, not counted as
// clean.
export function verdict(counts, total) {
  const missed = (counts.skip || 0) + (counts.error || 0);
  const ran = total - missed;
  const note = missed ? `${missed} of ${total} checks could not run` : "";
  if (counts.fail) return { status: "fail", text: "Your real network or location is exposed", note };
  if (counts.warn) {
    return { status: "warn", text: missed ? "No leaks found, but a proxy or VPN is detectable" : "No leaks, but a proxy or VPN is detectable", note };
  }
  if (!ran) return { status: "partial", text: `None of the ${total} checks could run`, note: "" };
  if (missed) return { status: "partial", text: `No problems in ${ran} of ${total} checks; ${missed} could not run`, note: "" };
  return { status: "pass", text: "Nothing detectable found", note: "" };
}

// textReport is the plain-text summary for a chat message: the verdict, then
// one line per check, worst first.
export function textReport({ time, verdict: v, backend, page, results }) {
  const when = time.toISOString().slice(0, 16).replace("T", " ");
  const lines = [`Pasadizo Check, ${when} UTC`, v.note ? `${v.text} (${v.note})` : v.text, `Backend: ${backend || "none"}`, ""];
  for (const status of ORDER) {
    for (const r of results.filter((x) => x.status === status)) {
      lines.push(`${GLYPH[status]} ${LABEL[status]} · ${r.title}${r.summary ? `: ${r.summary}` : ""}`);
    }
  }
  if (page) lines.push("", page);
  return lines.join("\n");
}
