// Shared, memoized measurements. Several checks need the exit address or the
// backend's view of the connection; each is fetched once per run.
import { backend } from "./backend.js";
import { fetchJSON, publicGeo, publicIP, parseUA } from "./util.js";

export function newContext() {
  const memo = new Map();
  const once = (key, fn) => {
    if (!memo.has(key)) memo.set(key, fn());
    return memo.get(key);
  };

  const ctx = {
    backend,
    browser: parseUA(),

    // The backend's full view of this connection (main origin, TCP).
    info: () => once("info", () => (backend.connected ? fetchJSON(backend.api("/api/info")) : Promise.resolve(null))),

    // Geo of any address: the backend's database first, public services second.
    geo: (ip) => once(`geo:${ip}`, async () => {
      if (backend.feature("geo")) {
        try {
          const d = await fetchJSON(backend.api(`/api/geo/${encodeURIComponent(ip)}`));
          if (d.geo) return d.geo;
        } catch { /* fall back */ }
      }
      return publicGeo(ip);
    }),

    // The address and network the internet sees for this browser.
    exit: () => once("exit", async () => {
      if (backend.connected) {
        const info = await ctx.info();
        const geo = info.geo || (await ctx.geo(info.ip));
        return { ip: info.ip, version: info.ip_version, geo, source: "backend" };
      }
      const ip = await publicIP(0);
      return { ip, version: ip.includes(":") ? 6 : 4, geo: await ctx.geo(ip), source: "ipify.org" };
    }),

    // The exit address per IP family; null when the family does not work.
    family: (v) => once(`family:${v}`, async () => {
      const ep = backend.connected && backend.health.endpoints ? backend.health.endpoints[v === 4 ? "ipv4" : "ipv6"] : "";
      if (ep) {
        try {
          const d = await fetchJSON(`${ep}/api/ip`, { timeout: 5000 });
          return { ip: d.ip, geo: d.geo || (await ctx.geo(d.ip)), source: new URL(ep).host };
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
