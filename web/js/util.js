// Small helpers shared by the checks.

export async function fetchJSON(url, { timeout = 6000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { cache: "no-store", credentials: "omit", signal: ctrl.signal });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function withTimeout(promise, ms, value) {
  return Promise.race([promise, sleep(ms).then(() => value)]);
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

export async function publicGeo(ip) {
  try {
    const g = normalizeIpwho(await fetchJSON(`https://ipwho.is/${encodeURIComponent(ip)}`));
    if (g) return g;
  } catch { /* try the next service */ }
  try {
    return normalizeIpapi(await fetchJSON(`https://ipapi.co/${encodeURIComponent(ip)}/json/`));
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
