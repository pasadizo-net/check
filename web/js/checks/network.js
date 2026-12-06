// Leaks around the tunnel: exit network, IPv4/IPv6 split, WebRTC, DNS, UDP.
import { describeGeo, fetchJSON, randomHex, sameNetwork, sleep } from "../util.js";

const PUBLIC_DNS_ASNS = {
  13335: "Cloudflare", 15169: "Google", 19281: "Quad9", 36692: "Cisco OpenDNS", 42: "PCH (Quad9)",
  30607: "AdGuard", 212772: "AdGuard", 20940: "Akamai", 16509: "Amazon", 8075: "Microsoft",
};

const isPrivateV4 = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.)/.test(ip);
const isLocalV6 = (ip) => /^(fe80:|fc|fd)/i.test(ip);

export const exitCheck = {
  id: "exit",
  section: "exit",
  title: "Your exit address and network",
  why: "Every server you connect to sees this address. Commercial databases mark addresses of hosting and cloud networks, where VPN and proxy servers live, and many sites block or challenge them.",
  async run(ctx) {
    const e = await ctx.exit();
    const g = e.geo;
    const rows = [
      ["Address", e.ip],
      ["Network", describeGeo(g)],
      ["City", g && g.city],
      ["Measured by", e.source === "backend" ? "the backend" : `${e.source} and ${g ? g.source || "the backend" : "–"}`],
    ];
    if (!g) return { status: "info", summary: `${e.ip} (network unknown)`, rows, raw: e };
    if (g.hosting) {
      return {
        status: "warn",
        summary: `${e.ip} is in a hosting network (${g.org || "AS" + g.asn}): sites can tell it is a server, not a home or mobile line`,
        rows, raw: e,
      };
    }
    return { status: "pass", summary: `${e.ip} · ${describeGeo(g)}`, rows, raw: e };
  },
};

export const ipv6Check = {
  id: "ipv6",
  section: "exit",
  title: "IPv4 and IPv6 take the same path",
  why: "Many tunnels carry only IPv4. If the device also has IPv6, sites that support IPv6 receive your real address directly, outside the tunnel.",
  async run(ctx) {
    const [v4, v6, exit] = await Promise.all([ctx.family(4), ctx.family(6), ctx.exit()]);
    const rows = [
      ["IPv4 exit", v4 ? `${v4.ip} · ${describeGeo(v4.geo)}` : "no IPv4 connectivity"],
      ["IPv6 exit", v6 ? `${v6.ip} · ${describeGeo(v6.geo)}` : "no IPv6 connectivity"],
      ["Measured by", [v4 && v4.source, v6 && v6.source].filter(Boolean).join(", ") || "–"],
    ];
    const raw = { v4, v6 };
    if (!v4 && !v6) return { status: "error", summary: "Neither family answered", rows, raw };
    if (!v4 || !v6) {
      return { status: "pass", summary: `Only IPv${v4 ? 4 : 6} works, so nothing can leak over the other family`, rows, raw };
    }
    const same = sameNetwork(v4.geo, v6.geo);
    if (same === false) {
      const odd = sameNetwork(exit.geo, v4.geo) === false ? v4 : v6;
      return {
        status: "fail",
        summary: `IPv4 and IPv6 leave from different networks: ${odd === v6 ? "IPv6" : "IPv4"} goes around the tunnel (${describeGeo(odd.geo)})`,
        rows, raw,
      };
    }
    if (same === null) return { status: "info", summary: "Both families work; their networks could not be compared", rows, raw };
    return { status: "pass", summary: "Both families leave from the same network", rows, raw };
  },
};

function parseCandidate(line) {
  const f = line.replace(/^candidate:/, "").split(" ");
  const typ = f.indexOf("typ");
  return { protocol: (f[2] || "").toLowerCase(), address: f[4] || "", port: f[5] || "", type: typ >= 0 ? f[typ + 1] : "" };
}

export const webrtcCheck = {
  id: "webrtc",
  section: "exit",
  title: "WebRTC does not reveal another address",
  why: "WebRTC asks a STUN server over UDP which address it sees, and any page can read the answer without permission. If the tunnel does not carry UDP, or the browser sends WebRTC around the proxy, the answer is your real address.",
  async run(ctx) {
    ctx.progress("Asking the STUN servers…");
    const got = await ctx.candidates();
    if (got.disabled) return { status: "pass", summary: "WebRTC is disabled in this browser, so it cannot leak", rows: [] };
    if (got.error) return { status: "pass", summary: `The browser blocks WebRTC (${got.error.message}), so it cannot leak`, rows: [] };
    const lines = got.lines;
    const cands = lines.map(parseCandidate);
    const exit = await ctx.exit().catch(() => null);
    const [v4, v6] = await Promise.all([ctx.family(4), ctx.family(6)]);
    const known = new Set([exit && exit.ip, v4 && v4.ip, v6 && v6.ip].filter(Boolean));

    const local = cands.filter((c) => c.type === "host" && !c.address.endsWith(".local") && (isPrivateV4(c.address) || isLocalV6(c.address)));
    const hostPublic = cands.filter((c) => c.type === "host" && !c.address.endsWith(".local") && !isPrivateV4(c.address) && !isLocalV6(c.address));
    const mdns = cands.filter((c) => c.address.endsWith(".local"));
    const srflx = cands.filter((c) => c.type === "srflx" || c.type === "prflx");
    const publicSeen = [...new Set([...srflx, ...hostPublic].map((c) => c.address))];
    const foreign = publicSeen.filter((ip) => !known.has(ip));

    const rows = [
      ["Public addresses seen", publicSeen.join(", ") || "none"],
      ["Local addresses exposed", [...new Set(local.map((c) => c.address))].join(", ") || "none"],
      ["Local addresses hidden by the browser (mDNS)", mdns.length ? `${mdns.length} candidate(s)` : "none"],
      ["Your exit address", [...known].join(", ") || "unknown"],
    ];
    const raw = { candidates: lines };

    if (foreign.length) {
      const geos = await Promise.all(foreign.map((ip) => ctx.geo(ip)));
      foreign.forEach((ip, i) => rows.push([`Leaked ${ip}`, describeGeo(geos[i])]));
      return {
        status: "fail",
        summary: `WebRTC shows ${foreign.join(", ")}, which is not your exit address (${describeGeo(geos[0])})`,
        rows, raw,
      };
    }
    if (local.length) {
      return { status: "warn", summary: `Your real address stays hidden, but pages can see your address inside your home or office network (${local[0].address})`, rows, raw };
    }
    if (!srflx.length) {
      return { status: "pass", summary: "The public STUN servers did not answer (UDP is blocked or not carried), so nothing leaks", rows, raw };
    }
    return { status: "pass", summary: `WebRTC shows only your exit address (${publicSeen.join(", ")})`, rows, raw };
  },
};

const DNS_WAIT_S = 4; // the backend's long-poll for the first query
const DNS_ATTEMPTS = 3;
const DNS_POLL_MS = 9000; // no new attempt after this
const DNS_GAP_MS = 1200; // the least time between two attempts

export const dnsCheck = {
  id: "dns",
  section: "exit",
  title: "DNS goes through the tunnel",
  needs: ["dns_leak"],
  budget: 18000,
  why: "Before every connection the device asks a DNS resolver for the address of the name. If those questions go to your ISP's resolver instead of through the tunnel, the ISP sees every site you visit, and sites can see which country's resolver asked. Some public resolvers also forward part of your address (EDNS Client Subnet).",
  async run(ctx) {
    const zone = ctx.backend.health.dns_zone;
    const token = randomHex(8);
    const names = [1, 2, 3, 4, 5].map((i) => `${token}-${i}.${zone}`);
    ctx.progress("Resolving five test names…");
    // The requests fail (no certificate for these names); resolving them is the point.
    for (const n of names) fetch(`https://${n}/`, { mode: "no-cors", cache: "no-store" }).catch(() => {});
    // The backend answers as soon as the first query arrives (?wait=). One
    // that does not know ?wait= answers at once: give the resolvers a moment.
    const start = performance.now();
    let data = null;
    let lastErr = null;
    for (let attempt = 1; attempt <= DNS_ATTEMPTS && performance.now() - start < DNS_POLL_MS; attempt++) {
      ctx.progress(attempt === 1 ? "Waiting for the backend's DNS server…" : `Waiting for the backend's DNS server (try ${attempt} of ${DNS_ATTEMPTS})…`);
      const t0 = performance.now();
      try {
        data = await fetchJSON(ctx.backend.api(`/api/dns/${token}?wait=${DNS_WAIT_S}`), { timeout: (DNS_WAIT_S + 3) * 1000 });
        if (data.queries.length) break;
      } catch (e) {
        lastErr = e; // one lost answer on a lossy link: ask again
      }
      const left = DNS_GAP_MS - (performance.now() - t0);
      if (left > 0) await sleep(left);
    }
    if (!data) throw lastErr;
    const exit = await ctx.exit();
    const byResolver = new Map();
    for (const q of data.queries) {
      const r = byResolver.get(q.resolver) || { ...q, count: 0 };
      r.count++;
      if (q.ecs) r.ecs = q.ecs;
      byResolver.set(q.resolver, r);
    }
    const resolvers = [...byResolver.values()];
    const rows = resolvers.map((r) => [
      r.resolver,
      `${describeGeo(r.resolver_geo)}${r.ecs ? ` · forwards your subnet ${r.ecs}` : ""} · ${r.count} quer${r.count > 1 ? "ies" : "y"}`,
    ]);
    rows.push(["Your exit", `${exit.ip} · ${describeGeo(exit.geo)}`]);
    const raw = data;

    if (!resolvers.length) {
      return { status: "error", summary: "No DNS query reached the backend's DNS server (DNS is blocked, or the zone is not delegated)", rows, raw };
    }

    const ecsLeak = resolvers.find((r) => r.ecs && r.ecs_geo && sameNetwork(r.ecs_geo, exit.geo) === false);
    if (ecsLeak) {
      return {
        status: "fail",
        summary: `The resolver forwarded part of your real address: ${ecsLeak.ecs} (${describeGeo(ecsLeak.ecs_geo)})`,
        rows, raw,
      };
    }

    const outside = resolvers.filter((r) => {
      const g = r.resolver_geo;
      if (!g || PUBLIC_DNS_ASNS[g.asn]) return false;
      return sameNetwork(g, exit.geo) === false && g.country && exit.geo && g.country !== exit.geo.country;
    });
    if (outside.length) {
      return {
        status: "fail",
        summary: `DNS goes to a resolver in another network and country: ${describeGeo(outside[0].resolver_geo)}`,
        rows, raw,
      };
    }

    const publicOnes = resolvers.filter((r) => r.resolver_geo && PUBLIC_DNS_ASNS[r.resolver_geo.asn]);
    if (publicOnes.length === resolvers.length) {
      const names2 = [...new Set(publicOnes.map((r) => PUBLIC_DNS_ASNS[r.resolver_geo.asn]))].join(", ");
      return { status: "pass", summary: `DNS goes to a public resolver (${names2}), not to your ISP`, rows, raw };
    }
    return { status: "pass", summary: "DNS is resolved in the same network or country as your exit", rows, raw };
  },
};

const UDP_TRIES = 6;
const UDP_LIMIT_MS = 11000; // no new try after this

export const udpCheck = {
  id: "udp",
  section: "exit",
  title: "UDP (HTTP/3) takes the same path",
  needs: ["http3"],
  budget: 16000,
  why: "Browsers use HTTP/3 over UDP when a site offers it. Many proxies carry only TCP; then UDP is either dropped or, worse, sent directly. A different address over HTTP/3 is a leak. A path that never allows QUIC is also unusual, since most of the web offers it.",
  async run(ctx) {
    const ep = ctx.backend.health.endpoints && ctx.backend.health.endpoints.http3;
    if (!ep) return { status: "skip", summary: "The backend did not publish an HTTP/3 address", rows: [] };
    const exit = await ctx.exit();
    const seen = [];
    const until = performance.now() + UDP_LIMIT_MS;
    for (let i = 0; i < UDP_TRIES && performance.now() < until; i++) {
      ctx.progress(i ? `Waiting for the browser to switch to HTTP/3 (try ${i + 1} of ${UDP_TRIES})…` : "Reaching the HTTP/3 test port…");
      let r;
      try {
        r = await fetchJSON(`${ep}/api/info?n=${i}`, { timeout: i ? 3000 : 6000 });
      } catch (e) {
        seen.push({ error: e.message });
        // Filters often drop non-standard ports: when even TCP never
        // answered, more tries only make the page wait.
        if (!seen.some((x) => x.protocol)) break;
        continue;
      }
      seen.push(r);
      if (r.protocol === "HTTP/3.0") break;
      await sleep(400);
    }
    const h3 = seen.find((s) => s.protocol === "HTTP/3.0");
    const tcp = seen.find((s) => s.protocol && s.protocol !== "HTTP/3.0");
    const rows = [
      ["Protocols seen", seen.map((s) => s.protocol || `error: ${s.error}`).join(", ")],
      ["Address over TCP", tcp ? tcp.ip : "–"],
      ["Address over UDP", h3 ? `${h3.ip} · ${describeGeo(h3.geo)}` : "–"],
    ];
    if (h3 && h3.tls_fingerprint) rows.push(["QUIC JA4", h3.tls_fingerprint.ja4]);
    if (h3 && h3.quic) rows.push(["QUIC round trip", `${h3.quic.min_rtt_ms.toFixed(1)} ms`]);
    const raw = seen;

    if (h3 && h3.ip !== exit.ip && (!tcp || h3.ip !== tcp.ip)) {
      return {
        status: "fail",
        summary: `UDP leaves from ${h3.ip} (${describeGeo(h3.geo)}), not from your exit ${exit.ip}: UDP goes around the tunnel`,
        rows, raw,
      };
    }
    if (h3) return { status: "pass", summary: "HTTP/3 works and uses the same exit: UDP is carried by the tunnel", rows, raw };
    if (!tcp) {
      const port = new URL(ep).port || "443";
      return {
        status: "info",
        summary: `The HTTP/3 test port (${port}) cannot be reached from this network, so UDP could not be tested. Filters often block ports like this one`,
        rows, raw,
      };
    }
    return {
      status: "info",
      summary: "HTTP/3 never connected: UDP is blocked or not carried, or this browser has not tried it yet (run the page again)",
      rows, raw,
    };
  },
};
