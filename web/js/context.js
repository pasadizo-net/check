// Shared, memoized measurements. Several checks need the exit address or the
// backend's view of the connection; each is fetched once per run.
import { backend } from "./backend.js";
import { fetchJSON, publicGeo, publicIP, parseUA } from "./util.js";

const STUN = ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"];

// gatherCandidates collects the ICE candidates of a throwaway peer connection
// against public STUN servers. It never rejects: it resolves { lines }, or
// { disabled } without WebRTC, or { error } when the browser refuses.
export function gatherCandidates(timeoutMs = 6000) {
  if (typeof RTCPeerConnection === "undefined") return Promise.resolve({ disabled: true, lines: [] });
  return new Promise((resolve) => {
    let pc;
    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: STUN }] });
    } catch (error) {
      resolve({ error, lines: [] });
      return;
    }
    const lines = [];
    const done = () => { try { pc.close(); } catch { /* closed */ } resolve({ lines }); };
    const timer = setTimeout(done, timeoutMs);
    pc.onicecandidate = (ev) => {
      if (!ev.candidate) { clearTimeout(timer); done(); return; }
      if (ev.candidate.candidate) lines.push(ev.candidate.candidate);
    };
    pc.createDataChannel("probe");
    pc.createOffer().then((o) => pc.setLocalDescription(o)).catch((error) => {
      clearTimeout(timer);
      try { pc.close(); } catch { /* closed */ }
      resolve({ error, lines: [] });
    });
  });
}

// The backend as it was when the run started. A health poll that fails in
// the middle of a run must not change what the checks see.
function snapshot() {
  const { connected, health, url, lastOk } = backend;
  return {
    connected,
    health,
    url,
    lastOk,
    feature: (name) => Boolean(connected && health && health.features && health.features[name]),
    api: (path) => `${url}${path}`,
  };
}

export function newContext({ browser = parseUA(), candidates } = {}) {
  const memo = new Map();
  const once = (key, fn) => {
    if (!memo.has(key)) memo.set(key, fn());
    return memo.get(key);
  };
  const b = snapshot();

  // An address's network: the backend's database already answered when it
  // has one, so asking again, or asking a third party, gains nothing.
  const geoOf = (g, ip) => g || (b.feature("geo") ? null : ctx.geo(ip));

  const ctx = {
    backend: b,
    browser,

    // A measurement another check already made, such as the /api/info that
    // the latency check fetches on the connection it measured.
    seed: (key, value) => { if (!memo.has(key)) memo.set(key, Promise.resolve(value)); },

    // The ICE candidates; runAll starts gathering them before anything else.
    candidates: () => once("candidates", () => candidates || gatherCandidates()),

    // The backend's full view of this connection (main origin, TCP).
    info: () => once("info", () => (b.connected ? fetchJSON(b.api("/api/info")) : Promise.resolve(null))),

    // Geo of any address: the backend's database when it has one (a leaked
    // address must not go to a third party), public services otherwise.
    geo: (ip) => once(`geo:${ip}`, async () => {
      if (b.feature("geo")) {
        try {
          return (await fetchJSON(b.api(`/api/geo/${encodeURIComponent(ip)}`), { timeout: 4000 })).geo;
        } catch {
          return null;
        }
      }
      return publicGeo(ip);
    }),

    // The address and network the internet sees for this browser. Its error
    // names the dependency, so the checks that only need it say so briefly.
    exit: () => once("exit", async () => {
      try {
        if (b.connected) {
          const info = await ctx.info();
          return { ip: info.ip, version: info.ip_version, geo: await geoOf(info.geo, info.ip), source: "backend" };
        }
        const ip = await publicIP(0);
        return { ip, version: ip.includes(":") ? 6 : 4, geo: await ctx.geo(ip), source: "ipify.org" };
      } catch (e) {
        throw Object.assign(new Error(e.message), { kind: e.kind, dependency: "exit" });
      }
    }),

    // The exit address per IP family; null when the family does not work.
    family: (v) => once(`family:${v}`, async () => {
      const ep = b.connected && b.health.endpoints ? b.health.endpoints[v === 4 ? "ipv4" : "ipv6"] : "";
      if (ep) {
        try {
          const d = await fetchJSON(`${ep}/api/ip`, { timeout: 5000 });
          return { ip: d.ip, geo: await geoOf(d.geo, d.ip), source: new URL(ep).host };
        } catch { /* the name may be blocked or unresolvable; ask a public service */ }
      }
      try {
        const ip = await publicIP(v);
        return { ip, geo: await ctx.geo(ip), source: v === 4 ? "api.ipify.org" : "api6.ipify.org" };
      } catch {
        return null;
      }
    }),
  };
  return ctx;
}
