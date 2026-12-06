// Proxy and VPN fingerprints: headers, latency, TCP/IP stack, MTU, TLS, HTTP/2.
import { fetchJSON, ms } from "../util.js";

export const headersCheck = {
  id: "headers",
  section: "proxy",
  title: "No proxy headers in your requests",
  backend: true,
  why: "HTTP proxies, corporate filters and some VPN products add headers such as Via or X-Forwarded-For. Browsers never send them, so a server that sees one knows a proxy is there, and X-Forwarded-For often carries your real address.",
  async run(ctx) {
    const info = await ctx.info();
    const exit = await ctx.exit();
    const found = info.proxy_headers || [];
    const rows = found.map((h) => [h.name, h.value]);
    rows.push(["Headers received", (info.headers || []).map((h) => h.name).join(", ")]);
    const raw = { proxy_headers: found, headers: info.headers };
    if (!found.length) return { status: "pass", summary: "The server received only headers that a browser sends", rows, raw };
    const ips = found.flatMap((h) => h.value.match(/\b\d{1,3}(\.\d{1,3}){3}\b|\b[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}\b/gi) || []);
    const foreign = ips.filter((ip) => ip !== exit.ip);
    if (foreign.length) {
      return { status: "fail", summary: `${found[0].name} carries another address: ${foreign.join(", ")}`, rows, raw };
    }
    return { status: "warn", summary: `A proxy added headers that browsers never send (${found.map((h) => h.name).join(", ")})`, rows, raw };
  },
};

function timingOf(url) {
  const e = performance.getEntriesByName(url).at(-1);
  if (!e || !e.requestStart) return null; // no Timing-Allow-Origin
  return e.responseStart - e.requestStart;
}

const PINGS = 5; // the best of a few is enough
const PING_TIMEOUT_MS = 3000;
const WARM_MS = 60000;

export const rttCheck = {
  id: "rtt",
  section: "proxy",
  title: "Your latency matches the connection's own round trip",
  needs: ["tcp_info"],
  why: "The server's kernel measures the round trip of the TCP connection it has. Behind a proxy, that connection starts at the proxy, so the kernel sees a short round trip while your requests take much longer. The difference is the hidden part of the path. This works even when nothing leaks, and against whole-network tunnels.",
  async run(ctx) {
    const b = ctx.backend;
    const base = b.api("/api/ping");
    ctx.progress("Timing requests to the backend…");
    // The health check opened this connection moments ago; warm it only when
    // it may have closed since (conn_id below tells if it was reused).
    if (!(b.lastOk > 0 && performance.now() - b.lastOk < WARM_MS)) await fetchJSON(`${base}?warm`, { timeout: PING_TIMEOUT_MS });
    const samples = [];
    const conns = new Set();
    let lastErr = null;
    for (let i = 0; i < PINGS; i++) {
      const url = `${base}?n=${i}-${Date.now()}`;
      const t0 = performance.now();
      try {
        const d = await fetchJSON(url, { timeout: PING_TIMEOUT_MS });
        conns.add(d.conn_id);
        samples.push(timingOf(url) ?? performance.now() - t0);
      } catch (e) {
        lastErr = e; // a lost request on a lossy link: the best sample counts anyway
      }
    }
    if (!samples.length) throw lastErr;
    const info = await fetchJSON(b.api("/api/info"));
    ctx.seed("info", info); // the other checks read this connection's view from here
    const stats = info.tcp && info.tcp.stats;
    if (!stats) return { status: "skip", summary: info.tcp && info.tcp.stats_error ? info.tcp.stats_error : "No TCP statistics", rows: [] };

    const app = Math.min(...samples);
    const kernel = stats.min_rtt_ms || stats.rtt_ms;
    const gap = app - kernel;
    const rows = [
      ["Your request round trip", `${ms(app)} (best of ${samples.length})`],
      ["Server's TCP round trip", `${ms(kernel)} (smoothed ${ms(stats.rtt_ms)})`],
      ["Hidden part of the path", ms(gap)],
      ["Protocol", info.protocol],
      ["Same connection", conns.size === 1 && conns.has(info.conn_id) ? "yes" : "no (results less exact)"],
    ];
    const raw = { samples, stats };

    if (gap > 50 && app > kernel * 1.8) {
      return {
        status: "warn",
        summary: `Your requests travel about ${ms(gap)} further than the server's own connection: something sits in between, such as a proxy or a tunnel`,
        rows, raw,
      };
    }
    if (gap > 25 && app > kernel * 1.4) {
      return { status: "warn", summary: `A small hidden part of the path (${ms(gap)}): possibly a proxy close to you`, rows, raw };
    }
    return { status: "pass", summary: `Your requests take as long as the server's own connection (${ms(app)} and ${ms(kernel)}): nothing hidden in between`, rows, raw };
  },
};

export const tcpCheck = {
  id: "tcp",
  section: "proxy",
  title: "Network packets match your device",
  needs: ["tcp_syn"],
  why: "Each operating system opens TCP connections with its own initial TTL and its own option order. The server reads them from your first packet (passive OS fingerprinting, as p0f does). When a Windows or iPhone browser arrives in a packet made by Linux, the connection was made by another machine: a proxy or VPN server.",
  async run(ctx) {
    const info = await ctx.info();
    const syn = info.tcp && info.tcp.syn;
    if (!syn) return { status: "skip", summary: (info.tcp && info.tcp.syn_error) || "No SYN data", rows: [] };
    const b = ctx.browser;
    const rows = [
      ["Your browser says", `${b.os} (${b.browser} ${b.version})`],
      ["The packet says", syn.os_guess],
      ["TTL", `${syn.ttl} (started at ${syn.initial_ttl}, ${syn.hops} hops)`],
      ["Window / scale", `${syn.window} / ${syn.wscale}`],
      ["Options", syn.layout],
      ["Signature", syn.signature],
    ];
    const raw = syn;
    const guess = syn.os_guess;
    if (guess === "Unknown" || b.stack === "Unknown") {
      const summary = guess === "Unknown"
        ? `The packets could not be matched to a known system, so there is nothing to compare with ${b.os}`
        : `Your browser's system could not be identified, so the packets (${guess}) have nothing to compare with`;
      return { status: "info", summary, rows, raw };
    }
    if (guess === "Unix-like") {
      return b.stack === "Windows"
        ? { status: "warn", summary: "Your browser says Windows, but the connection was opened by a Linux or Unix machine: a proxy or VPN server made it", rows, raw }
        : { status: "pass", summary: `The packets fit ${b.os}`, rows, raw };
    }
    if (guess === "Network device") {
      return { status: "warn", summary: `The connection looks like it was opened by a router or a proxy, not by ${b.os}`, rows, raw };
    }
    if (guess !== b.stack) {
      return { status: "warn", summary: `Your browser says ${b.os}, but the connection was opened by a ${guess} machine: a proxy or VPN server made it`, rows, raw };
    }
    return { status: "pass", summary: `The packets fit ${b.os}`, rows, raw };
  },
};

const MTU_NAMES = [
  [1500, "Ethernet, no tunnel"],
  [1492, "PPPoE (DSL/fiber lines; not a VPN)"],
  [1480, "IP-in-IP or 6in4"],
  [1476, "GRE"],
  [1460, "some mobile networks and clamped routers"],
  [1440, "WireGuard over IPv4 path or a mobile network"],
  [1420, "WireGuard's default"],
  [1400, "IPsec or a VPN with conservative settings"],
  [1380, "OpenVPN or nested tunnels"],
  [1280, "the IPv6 minimum: tunnel over tunnel"],
];

export const mtuCheck = {
  id: "mtu",
  section: "proxy",
  title: "Packet size looks normal",
  needs: ["tcp_syn"],
  why: "A tunnel wraps every packet in its own header, so the room left for data (the MSS in your first packet) gets smaller. An MSS of 1460 means a plain 1500-byte Ethernet path; values like 1380 (MTU 1420) are the default of WireGuard. Mobile and PPPoE lines also lower it, so a small value is a hint, not a proof.",
  async run(ctx) {
    const info = await ctx.info();
    const syn = info.tcp && info.tcp.syn;
    if (!syn || !syn.mss) return { status: "skip", summary: (info.tcp && info.tcp.syn_error) || "No MSS in the SYN", rows: [] };
    const mtu = syn.mtu;
    const [, name] = MTU_NAMES.find(([v]) => mtu >= v) || [0, "smaller than any common link"];
    const rows = [
      ["MSS", `${syn.mss} bytes`],
      ["Path MTU", `${mtu} bytes (IPv${syn.ip_version})`],
      ["Typical of", name],
    ];
    if (mtu >= 1492) return { status: "pass", summary: "Your packets have the normal size: no sign of a tunnel", rows, raw: syn };
    return { status: "warn", summary: `Your packets are smaller than normal, which is typical of a tunnel (${name})`, rows, raw: syn };
  },
};

function hasExt(fp, hex) {
  return fp.extensions.some((e) => e.startsWith(hex));
}

export const tlsCheck = {
  id: "tls",
  section: "proxy",
  title: "TLS handshake matches your browser",
  needs: ["tls_fingerprint"],
  why: "Every TLS library sends its own list of ciphers and extensions; JA3 and JA4 turn that list into a fingerprint. Chrome, Firefox and Safari each have a known shape. A different shape means something else made the encrypted connection: a TLS-intercepting proxy, antivirus, a corporate filter, or a tool that only pretends to be a browser.",
  async run(ctx) {
    const info = await ctx.info();
    const fp = info.tls_fingerprint;
    if (!fp) return { status: "skip", summary: "No ClientHello captured", rows: [] };
    const b = ctx.browser;
    const t = info.tls || {};
    const rows = [
      ["JA4", fp.ja4],
      ["JA3 hash", fp.ja3_hash],
      ["Negotiated", `${t.version} · ${t.cipher} · ${t.alpn || "no ALPN"}`],
      ["GREASE", fp.grease ? "yes" : "no"],
      ["ALPN offered", fp.alpn.join(", ") || "none"],
      ["Encrypted Client Hello", t.ech ? "accepted" : hasExt(fp, "fe0d") ? "offered" : "not offered"],
      ["Ciphers / extensions", `${fp.ciphers.length} / ${fp.extensions.length}`],
    ];
    const raw = { tls: info.tls, fingerprint: fp };
    const problems = [];

    if (b.engine === "chromium") {
      if (!fp.grease) problems.push("no GREASE values (Chrome always sends them)");
      if (!hasExt(fp, "001b")) problems.push("no certificate compression (Chrome sends it)");
      if (!hasExt(fp, "44cd") && !hasExt(fp, "4469")) problems.push("no ALPS extension (Chrome sends it)");
    } else if (b.engine === "gecko") {
      if (fp.grease) problems.push("GREASE values (Firefox does not send them)");
      if (!hasExt(fp, "001c")) problems.push("no record_size_limit (Firefox sends it)");
    } else if (b.engine === "webkit") {
      if (!fp.grease) problems.push("no GREASE values (Safari sends them)");
      if (hasExt(fp, "44cd") || hasExt(fp, "4469")) problems.push("an ALPS extension (Safari does not send it)");
    }
    if (!fp.alpn.includes("h2")) problems.push("HTTP/2 not offered (every current browser offers it)");
    if (t.version && t.version !== "TLS 1.3") problems.push(`${t.version} negotiated (browsers use TLS 1.3)`);

    if (b.engine === "unknown") {
      return { status: "info", summary: "Your browser could not be identified, so its encrypted handshake has nothing to compare with", rows, raw };
    }
    if (problems.length) {
      rows.push(["Does not match", problems.join("; ")]);
      return {
        status: "warn",
        summary: `The encrypted handshake does not look like ${b.browser}'s: ${problems[0]}`,
        rows, raw,
      };
    }
    return { status: "pass", summary: `The encrypted handshake looks like ${b.browser}'s`, rows, raw };
  },
};

const PSEUDO = {
  "m,a,s,p": "Chromium",
  "m,p,a,s": "Firefox",
  "m,s,p,a": "Safari",
  "m,s,a,p": "curl or Safari 17+",
  "a,m,p,s": "Go",
  "m,a,p,s": "OkHttp or Python",
};

export const h2Check = {
  id: "h2",
  section: "proxy",
  title: "HTTP/2 settings match your browser",
  needs: ["http2"],
  why: "The first frames of an HTTP/2 connection (SETTINGS, the window update and the order of :method, :authority, :scheme and :path) differ between browsers and libraries, and they are hard to fake. A mismatch, or a fall back to HTTP/1.1, shows that something between you and the server ended your encrypted connection and opened its own.",
  async run(ctx) {
    const info = await ctx.info();
    const b = ctx.browser;
    if (info.protocol !== "HTTP/2.0") {
      return {
        status: "warn",
        summary: `The connection used ${info.protocol}, which current browsers avoid here: a proxy that opens your encrypted connection may be in the way`,
        rows: [["Protocol", info.protocol], ["Header order", (info.header_order || []).join(", ")]],
        raw: info.header_order,
      };
    }
    const h2 = info.http2;
    if (!h2) return { status: "skip", summary: "The first HTTP/2 frames were not captured", rows: [] };
    const label = PSEUDO[h2.pseudo_order] || "unknown";
    const rows = [
      ["Akamai fingerprint", h2.akamai],
      ["Pseudo-header order", `${h2.pseudo_order} (${label})`],
      ["Settings", h2.settings.map((s) => `${s.name}=${s.value}`).join(", ")],
      ["Window update", String(h2.window_update)],
      ["Header order", h2.header_order.join(", ")],
    ];
    const expected = { chromium: ["m,a,s,p"], gecko: ["m,p,a,s"], webkit: ["m,s,p,a", "m,s,a,p"] }[b.engine];
    if (!expected) return { status: "info", summary: `Your browser could not be identified, so its first HTTP/2 messages have nothing to compare with (they look like ${label})`, rows, raw: h2 };
    if (!expected.includes(h2.pseudo_order)) {
      return {
        status: "warn",
        summary: `The first HTTP/2 messages do not look like ${b.browser}'s (they look like ${label}): another program made this connection`,
        rows, raw: h2,
      };
    }
    return { status: "pass", summary: `The first HTTP/2 messages look like ${b.browser}'s`, rows, raw: h2 };
  },
};

