<p align="center"><img src="web/assets/logo.svg" width="96" alt=""></p>

<h1 align="center">Pasadizo Check</h1>

<p align="center">What can websites, anti-fraud systems and network filters see about your connection?<br><a href="https://pasadizo-net.github.io/check/"><strong>pasadizo-net.github.io/check</strong></a></p>

Pasadizo Check is a web page that runs the checks used to spot a proxy or VPN, or to find the real network behind one. It answers two questions:

1. **Does anything leak around the tunnel?** WebRTC, DNS, IPv6 and UDP can each take a different path from the rest of your traffic and show your real address or ISP.
2. **Is the tunnel detectable even when nothing leaks?** The TLS handshake, the HTTP/2 settings, the TCP packet and the latency of a proxied connection all look different from a direct one.

Every result says what was measured, what the page concluded, and why it matters, with the raw data one click away. The page is static and served by GitHub Pages. A small Go backend measures what only a server can see; the page's header shows whether that backend is connected, and without it the page still runs every check it can do alone.

## Contents

- [How it works](#how-it-works)
- [Reading the results](#reading-the-results)
- [The checks](#the-checks)
- [What a web page cannot test](#what-a-web-page-cannot-test)
- [Using the page](#using-the-page)
- [The backend](#the-backend)
- [Deploying the backend](#deploying-the-backend)
- [Configuration reference](#configuration-reference)
- [API reference](#api-reference)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [Privacy](#privacy)
- [License](#license)

## How it works

```mermaid
flowchart LR
    subgraph Browser
        P[Page<br>pasadizo-net.github.io/check]
    end
    subgraph Backend["Backend (your server)"]
        M["Main origin :443 TCP<br>TLS, HTTP/1.1, HTTP/2<br>SYN + TCP_INFO capture"]
        H["HTTP/3 origin :8443<br>TCP (Alt-Svc) + UDP (QUIC)"]
        D["Authoritative DNS :53<br>leak zone, v4. and v6. names"]
    end
    R[(DNS resolver<br>used by the device)]
    X[Public services<br>ipify, ipwho.is, ipapi.co,<br>Google/Cloudflare STUN]
    P -- "fetch /api/*" --> M
    P -- "fetch /api/info" --> H
    P -- "resolves random names" --> R --> D
    P -. "without a backend, and for WebRTC" .-> X
```

- **The page** (`web/`) is plain HTML, CSS and ES modules with no build step. It runs every check in the browser and decides the verdicts itself, so the backend only reports facts.
- **The main origin** does the TLS handshake itself instead of handing it to `net/http`. That lets it keep the ClientHello (for JA3/JA4) and the first decrypted bytes (for the HTTP/2 fingerprint and the header order). On Linux the kernel also keeps each connection's SYN (`TCP_SAVE_SYN`), and the backend reads the connection's round-trip time from `TCP_INFO`. The main origin never advertises HTTP/3, so the latency check always measures a TCP connection.
- **The HTTP/3 origin** is the same server on another port. Its TCP side answers with `Alt-Svc: h3=":8443"`, so the browser switches to QUIC on the next request; the address seen over QUIC is then compared with the address seen over TCP.
- **The DNS server** is authoritative for a zone delegated to it. The page resolves random names under the zone; the server records which resolvers asked and which client subnet they forwarded (EDNS Client Subnet), and the page reads that list back.

## Reading the results

| Badge | Meaning |
| --- | --- |
| **No signal** | Nothing detectable was found by this check. |
| **Signal** | Something that tells a server a proxy or VPN is in use. Your real network stays hidden, but you can be detected, blocked or challenged. |
| **Leak** | Something that shows your real network, address or location. |
| **Info** | A measurement without a verdict, for example when there is nothing to compare with. |
| **Skipped** | The check needs the backend, or a backend feature that is not available. The card says which. |
| **Error** | The check could not finish, or gave no answer within its time limit (15 seconds for most checks); the card says why. |

Each badge also has a glyph (✕ Leak, ! Signal, ✓ No signal, i Info, – Skipped, ⚠ Error), so colour is not the only cue; **What the badges mean** under the summary repeats this table.

The box above the cards sums it up, coloured by the worst result: "Your real network or location is exposed" when there is at least one leak, "No leaks, but a proxy or VPN is detectable" when there are only signals, and "Nothing detectable found" when every check ran and found nothing. The verdict never counts a check that could not run as clean: with skipped or failed checks it says "No problems in 6 of 14 checks; 8 could not run", and next to a leak or a signal it adds how many checks could not run. The counts under it link to the first card with that result.

Cards with a leak or a signal open by themselves; the others open with a click. While the checks run, a bar fills under the summary, and a card that waits for an answer says what it waits for and, after three seconds, for how long. **Run again** keeps the old results on the page, dimmed, and replaces each one when its new result arrives.

To share the results, **Copy summary** copies one line per check, worst first, as plain text for a chat; **Copy JSON** copies every result with its details as JSON, which is the easiest way to share results in an issue. Where the clipboard is not available, both download a file instead. On a phone, **Share** sends the summary straight to another app. The buttons wait until the run ends.

## The checks

Each check below lists what it measures, how it decides, what it needs, and where it can be wrong.

### Leaks around the tunnel

#### Your exit address and network

- **Measures:** the address servers see, its country and autonomous system (AS).
- **Decides:** **Signal** when the AS name looks like a hosting or cloud provider (Hetzner, OVH, DigitalOcean, AWS, …). VPN and proxy exits almost always live in such networks, and many sites block or challenge them. Otherwise **No signal**.
- **Needs:** nothing. With a backend, the address and network come from the backend and its local database; without one, from `api64.ipify.org` and `ipwho.is` (or `ipapi.co`).
- **Limits:** the hosting test is a keyword list, not a commercial reputation database (see [limits](#what-a-web-page-cannot-test)).

#### IPv4 and IPv6 take the same path

- **Measures:** the IPv4 address and the IPv6 address, each fetched over its own family: from the backend's `v4.<zone>` (A record only) and `v6.<zone>` (AAAA record only) names, or from `api.ipify.org` and `api6.ipify.org`.
- **Decides:** **Leak** when the two families leave from different networks, which happens when a tunnel carries only IPv4 and the device also has IPv6. **No signal** when they match or only one family works.
- **Needs:** nothing; the backend names avoid a third party.

#### WebRTC does not reveal another address

- **Measures:** the ICE candidates of an `RTCPeerConnection` against Google's and Cloudflare's STUN servers. A STUN server answers over UDP with the address it sees, and any page can read that answer without asking for permission.
- **Decides:** **Leak** when a public address appears that is not your exit address (for both families); the card names that address's network. **Signal** when no public address leaks but a local address (192.168.x.x, fd00::/8, …) is exposed instead of an mDNS `.local` name. **No signal** when WebRTC sees only the exit, when STUN gets no answer (UDP blocked or not carried), or when WebRTC is disabled.
- **Needs:** nothing.

#### DNS goes through the tunnel

- **Measures:** which resolvers ask the backend's DNS server for five random names that the page tries to load, and whether they forward an EDNS Client Subnet. The page asks the backend once (`?wait=`), and the backend answers as soon as the first query arrives.
- **Decides:** **Leak** when a resolver forwards a client subnet from a network other than the exit (that subnet is part of your real address), or when a resolver sits in another network *and* another country than the exit and is not a known public resolver. **No signal** when DNS goes only to public resolvers (Cloudflare, Google, Quad9, OpenDNS, AdGuard, …) or is resolved in the exit's network or country. **Error** when no query arrives, which usually means the zone is not delegated yet.
- **Needs:** the backend with `dns.enabled`.
- **Limits:** a browser with its own encrypted DNS (DoH) shows only that resolver, which says nothing about the operating system's DNS. Check other apps with the commands in the [last section of the page](#using-the-page).

#### UDP (HTTP/3) takes the same path

- **Measures:** up to six requests to the HTTP/3 origin in about eleven seconds, until one arrives over QUIC; the address over QUIC against the address over TCP. It also shows the QUIC JA4 and the QUIC round trip.
- **Decides:** **Leak** when the QUIC request comes from another address: UDP goes around the tunnel. **No signal** when HTTP/3 works through the same exit. **Info** when HTTP/3 never connects: UDP is blocked or not carried, or the browser has not tried QUIC yet. Most of the web offers HTTP/3, so a path that never allows it is itself unusual. Also **Info**, after the first request, when the HTTP/3 port does not answer at all, not even over TCP: filters often block such ports, and then UDP cannot be tested.
- **Needs:** the backend with a certificate and `http3.enabled`, and UDP open on the HTTP/3 port.
- **Limits:** browsers decide on their own when to switch to QUIC. Chrome usually does on the second or third request; Firefox and Safari are less predictable. Run the page again before trusting an "Info".

### Proxy and VPN fingerprints

#### No proxy headers in your requests

- **Measures:** the request headers that reach the server.
- **Decides:** **Leak** when a proxy header (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `Client-IP`, …) carries an address other than the exit. **Signal** for any other proxy header (`Via`, `Proxy-Connection`, …): browsers never send them. **No signal** otherwise.
- **Needs:** the backend.

#### Your latency matches the connection's own round trip

- **Measures:** five requests on one warm connection, timed with the Resource Timing API (`responseStart − requestStart`, the best sample counts), against the round trip that the server's kernel measured for that TCP connection (`tcpi_min_rtt`). This check runs first, because the others load the same connection; they wait for it for eight seconds at most.
- **Why it works:** behind a proxy, the server's TCP connection starts at the proxy, so the kernel sees a short round trip while your requests travel the whole way. The difference is the hidden part of the path. This works even when nothing leaks, and against tunnels that carry a whole network.
- **Decides:** **Signal** when the gap is more than 50 ms and your latency is more than 1.8 times the kernel's, or more than 25 ms and 1.4 times (a proxy close to you). **No signal** otherwise.
- **Needs:** the backend on Linux.

#### Network packets match your device

- **Measures:** the SYN packet that opened the connection: the initial TTL (64 for Linux, Android, macOS and iOS; 128 for Windows; 255 for routers), the window, and the order of the TCP options (p0f-style passive fingerprinting).
- **Decides:** **Signal** when the packet's operating system family differs from the one your browser claims: a Windows or iPhone browser in a packet made by Linux means another machine opened the connection. **No signal** when they match.
- **Needs:** the backend on Linux.
- **Limits:** the guess is coarse by design (Windows, Linux/Android, macOS/iOS, Unix-like, network device). Telling Linux from macOS depends on the option order and can say "Unix-like", which counts as consistent with any non-Windows system.

#### Packet size looks normal

- **Measures:** the maximum segment size (MSS) in the SYN, and the path MTU it implies (MSS + 40 for IPv4, + 60 for IPv6).
- **Decides:** **No signal** for an MTU of 1492 or more (Ethernet, PPPoE). **Signal** for less, with the usual cause named: 1420 is WireGuard's default, 1400 is common for IPsec, 1380 for OpenVPN, 1280 for a tunnel inside a tunnel.
- **Needs:** the backend on Linux.
- **Limits:** mobile networks and some ISPs also lower the MSS, so a small value is a hint, not a proof. Behind a proxy the server sees the proxy's MSS, usually 1460.

#### TLS handshake matches your browser

- **Measures:** the ClientHello: ciphers, extensions, groups, signature algorithms and ALPN, as JA3 and JA4 fingerprints. The full lists are in the raw data.
- **Decides:** **Signal** when the handshake does not have the shape of the browser the User-Agent claims: Chromium always sends GREASE values, certificate compression and the ALPS extension; Firefox sends no GREASE and sends `record_size_limit`; Safari sends GREASE and no ALPS. Also when HTTP/2 is not offered or the connection is not TLS 1.3. Such a mismatch means something else made the encrypted connection: a TLS-intercepting proxy, antivirus, a corporate filter, or a tool that only pretends to be a browser. **No signal** when it fits.
- **Needs:** the backend with a certificate.

#### HTTP/2 settings match your browser

- **Measures:** the client's first HTTP/2 frames: SETTINGS, the connection window update, PRIORITY frames and the order of the pseudo-headers, as an Akamai-format fingerprint.
- **Decides:** **Signal** when the pseudo-header order does not belong to the claimed browser (Chromium `m,a,s,p`, Firefox `m,p,a,s`, Safari `m,s,p,a`), or when the connection fell back to HTTP/1.1, which every current browser avoids. **No signal** when it fits.
- **Needs:** the backend with a certificate.

### Browser consistency

#### Time zone matches your exit

- **Measures:** the device's time zone (`Intl`) against the exit's time zone, or against every time zone of the exit's country, which the browser knows itself (`Intl.Locale.getTimeZones`).
- **Decides:** **Leak** when the offsets do not fit: a clock set to Asia/Tehran on a German address says where the user really is. **No signal** when they fit.

#### Languages match your exit

- **Measures:** `navigator.languages`, which the browser also sends as `Accept-Language`.
- **Decides:** **Signal** when a region tag names another country (`fa-IR` on a German address) or a language is mostly spoken elsewhere (Persian, Russian, Chinese, Turkish, Arabic, …). English never counts. **No signal** otherwise.

#### Browser describes itself consistently

- **Measures:** the User-Agent string against `navigator.platform`, User-Agent Client Hints (platform, brands and versions), and `navigator.webdriver`.
- **Decides:** **Signal** when they disagree (a typical sign of a user-agent switcher) or when the browser is under automation. **No signal** otherwise.

## What a web page cannot test

The page says this too, in its last section:

- **Deep packet inspection of the tunnel itself.** Filters classify tunnels by packet sizes and timing, entropy, TLS-in-TLS patterns, SNI, and by actively probing the server. That happens on the network path or against the server, and a browser cannot open raw sockets to check it.
- **Commercial reputation lists.** The databases that mark VPN and proxy addresses are private. The hosting-network check is an approximation.
- **Traffic from other apps.** The page sees only the browser. Apps use their own network stacks and can take another path. The page prints `curl` commands against the same backend for checking them; every device behind a Pasadizo gateway should show the same exit as the page.
- **Fingerprints that need no network.** Canvas, font and audio fingerprints identify a browser, not a proxy, and other tools cover them.

## Using the page

Open [pasadizo-net.github.io/check](https://pasadizo-net.github.io/check/). The checks start at once.

The pill in the header shows the backend's state:

| Indicator | Meaning |
| --- | --- |
| 🟢 Backend connected | Every check can run. Click it to see which features the backend offers. |
| 🟡 Backend: connecting… | The first health check is in progress. |
| ⚪ Backend: not configured | No backend URL is set. Server-side checks are skipped; the rest use public services. |
| 🔴 Backend unreachable | The URL does not answer: the server is down or blocked on your network, or the browser refused the request. |

The pill also names the backend's host. The checks that need no backend start at once, while the page connects; the first contact gets nine seconds and one retry before the backend counts as unreachable. When every check of a section needs the backend and there is none, the section shows one notice with a **Connect a backend** button instead of its cards.

The page checks the backend every 30 seconds, when the tab is visible and no run is going on. A connected backend counts as unreachable only after two failed checks in a row, so one lost packet does not turn the pill red. When a backend comes back, the page runs again only the checks that were skipped because it was away, and leaves the other results in place.

The sun and moon button next to the pill switches between the light and the dark theme; the choice stays in the browser's local storage. Choosing the theme the system already uses follows the system again.

To use another backend, click the pill and enter its URL, or open the page with `?backend=https://check.example.org`. The choice is kept in the browser's local storage; **Use default** clears it.

## The backend

`pasadizo-check` is one static Go binary with two commands:

```console
$ pasadizo-check serve --config /etc/pasadizo-check/config.toml
$ pasadizo-check config --config /etc/pasadizo-check/config.toml   # print the loaded configuration as JSON
```

What each feature needs:

| Feature | Requirement | Checks it enables |
| --- | --- | --- |
| HTTP API | always | exit network, proxy headers, IPv4/IPv6 endpoints |
| TLS and HTTP/2 fingerprints | `http.cert_file` and `http.key_file` | TLS, HTTP/2 |
| HTTP/3 | a certificate and `http3.enabled` | UDP / HTTP/3 |
| SYN and TCP_INFO | Linux | latency, TCP/IP stack, MTU |
| DNS leak test | `dns.enabled` and a delegated zone | DNS, `v4.`/`v6.` names |
| Network database | `geo.country_db` and/or `geo.asn_db` | country and network names without third parties |

Without a certificate the backend speaks plaintext HTTP/1.1 and allows any origin. That mode is for local development only: a page on HTTPS cannot call a plaintext backend.

The backend must receive client connections **directly**. A CDN or reverse proxy in front would replace the fingerprints, the SYN and the round trip with its own.

## Deploying the backend

The example below uses `check.example.org` for the main name, `leak.example.org` for the DNS zone, `ns-check.example.org` for the name server, and documentation addresses. Replace them with your own.

### 1. Server

- Linux, any distribution, with a public IPv4 address and preferably IPv6. Linux is needed for the SYN and `TCP_INFO` checks.
- Open these ports in the server's and the provider's firewall:

| Port | Protocol | Use |
| --- | --- | --- |
| 443 | TCP | main origin |
| 8443 | TCP and UDP | HTTP/3 origin (configurable) |
| 53 | TCP and UDP | DNS for the leak zone |
| 80 | TCP | only while certbot renews the certificate |

If something else already uses port 53 (systemd-resolved's stub listens on 127.0.0.53 only, which does not conflict with a public address), set `dns.listen` to the public address, for example `203.0.113.10:53`.

### 2. DNS records

In the zone of `example.org`, at your DNS provider:

```dns
check.example.org.       A     203.0.113.10
check.example.org.       AAAA  2001:db8::10
ns-check.example.org.    A     203.0.113.10
ns-check.example.org.    AAAA  2001:db8::10
leak.example.org.        NS    ns-check.example.org.
```

The last record delegates `leak.example.org` to the backend, which then answers for every name under it:

- `<token>-<n>.leak.example.org` → the server's addresses, TTL 0 (the test names)
- `v4.leak.example.org` → A only, `v6.leak.example.org` → AAAA only (the IPv4/IPv6 check)
- `leak.example.org` → SOA and NS

Once the backend runs, check the delegation from outside:

```console
$ dig +short v4.leak.example.org A
203.0.113.10
$ dig +short v6.leak.example.org A          # empty on purpose
$ dig +trace 0123456789abcdef-1.leak.example.org | tail -3
```

### 3. Certificate

One certificate must cover the main name and the two family names. HTTP-01 works because all three point at the server:

```console
$ sudo certbot certonly --standalone \
    -d check.example.org -d v4.leak.example.org -d v6.leak.example.org \
    --deploy-hook "systemctl restart pasadizo-check"
```

Run this after step 6, so that the DNS server answers for the `v4.` and `v6.` names. Without IPv6 on the server, leave out `-d v6.leak.example.org` and `dns.ipv6`, because Let's Encrypt checks an AAAA-only name over IPv6.

### 4. Network database (optional, recommended)

Without a database the page asks `ipwho.is` for the networks of addresses it finds. With one, nothing leaves the backend. Any MaxMind-format (`.mmdb`) file works:

| Database | Account | Notes |
| --- | --- | --- |
| [DB-IP Lite](https://db-ip.com/db/lite.php) country + ASN | none | Two files: `dbip-country-lite-YYYY-MM.mmdb` and `dbip-asn-lite-YYYY-MM.mmdb`, monthly. No time zones; the page then compares with every time zone of the country. |
| [IPinfo Lite](https://ipinfo.io/lite) | free token | One file with country and AS. |
| [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) City + ASN | free account | City has time zones. |

```console
$ sudo install -d /var/lib/pasadizo-check
$ curl -sL https://download.db-ip.com/free/dbip-country-lite-2026-11.mmdb.gz | gunzip | sudo tee /var/lib/pasadizo-check/country.mmdb >/dev/null
$ curl -sL https://download.db-ip.com/free/dbip-asn-lite-2026-11.mmdb.gz | gunzip | sudo tee /var/lib/pasadizo-check/asn.mmdb >/dev/null
```

### 5. Binary

Download a build from the [CI artifacts](https://github.com/pasadizo-net/check/actions/workflows/test.yaml), or build it (Go 1.27):

```console
$ just release                      # dist/pasadizo-check-linux-amd64 and -arm64
$ sudo install -m 0755 dist/pasadizo-check-linux-amd64 /usr/local/bin/pasadizo-check
```

### 6. Configuration and service

```console
$ sudo install -d /etc/pasadizo-check
$ sudo install -m 0644 configs/config.example.toml /etc/pasadizo-check/config.toml
$ sudoedit /etc/pasadizo-check/config.toml
$ sudo install -m 0644 deployments/pasadizo-check.service /etc/systemd/system/
$ sudoedit /etc/systemd/system/pasadizo-check.service   # the certificate paths in LoadCredential
$ sudo systemctl daemon-reload && sudo systemctl enable --now pasadizo-check
```

The unit runs as a dynamic user with only `CAP_NET_BIND_SERVICE` and a read-only system. systemd copies the root-only certificate files in with `LoadCredential` and points the backend at the copies through `PASADIZO_CHECK_HTTP__CERT_FILE`/`KEY_FILE`. The copy is made at start, which is why the certbot command above restarts the service after a renewal. For the first certificate, start once without `LoadCredential` (plaintext), get the certificate, then enable it.

### 7. Verify

```console
$ curl -s https://check.example.org/api/health?pretty
{
  "status": "ok",
  "service": "pasadizo-check",
  "features": { "tls_fingerprint": true, "http2": true, "http3": true, "tcp_syn": true, "tcp_info": true, "dns_leak": true, "geo": true },
  "endpoints": { "ipv4": "https://v4.leak.example.org", "ipv6": "https://v6.leak.example.org", "http3": "https://check.example.org:8443" },
  "dns_zone": "leak.example.org",
  ...
}
$ curl -s https://check.example.org/api/info?pretty | head -30
$ curl -s --http3-only https://check.example.org:8443/api/ip     # needs a curl with HTTP/3
$ journalctl -u pasadizo-check -f
```

Then open `https://pasadizo-net.github.io/check/?backend=https://check.example.org`. Every feature should be green in the backend dialog.

### 8. Point the page at it

Set the default backend in [`web/config.js`](web/config.js) and push; the Pages workflow publishes it:

```js
export default {
  backend: "https://check.example.org",
};
```

If the page is served from another origin (a fork, a custom domain), add that origin to `http.allowed_origins`.

### Self-hosting with the page, as a container

The image `ghcr.io/pasadizo-net/check` (amd64 and arm64, built from `main` and from tags) carries the backend with the page embedded. With `http.serve_page = true`, `https://<host>:<port>/` opens the page, already pointed at that backend, so no GitHub Pages and no `?backend=` are needed. This is the way to run a private instance: browsers block a public page from calling a private address, but a page served by the backend itself has no such problem.

The backend must still receive client connections directly, so publish its ports on the host (Docker Swarm: `mode: host`), never behind a reverse proxy. Next to Traefik it can use Traefik's certificates: mount Traefik's `acme.json` read-only, set `http.acme_json` to it, and give the backend's name a Traefik router (a redirect to the backend's port is enough), so that Traefik obtains and renews the certificate. Reading a root-only `acme.json` needs the container to run as root (`--user 0`).

```console
$ docker run -d --name pasadizo-check --user 0 \
    -p 8444:8444/tcp -p 8445:8445/tcp -p 8445:8445/udp \
    -v /srv/traefik/certs/acme.json:/acme.json:ro \
    -e PASADIZO_CHECK_HTTP__LISTEN=:8444 -e PASADIZO_CHECK_HTTP3__LISTEN=:8445 \
    -e PASADIZO_CHECK_HTTP__ACME_JSON=/acme.json -e PASADIZO_CHECK_HTTP__ACME_DOMAIN=check.example.org \
    -e PASADIZO_CHECK_HTTP__SERVE_PAGE=true \
    ghcr.io/pasadizo-net/check
```

### Behind a TCP proxy (Traefik passthrough)

When the backend cannot have port 443 to itself, put it behind a TCP proxy that does not open the TLS: the browser's ClientHello and HTTP/2 frames then still reach the backend unchanged, so the TLS and HTTP/2 fingerprints stay the browser's. With Traefik that is a TCP router with `tls.passthrough=true` for the backend's name, and a service with `proxyProtocol.version=2`, so the backend learns the client's address from the PROXY protocol (`http.proxy_protocol_from` set to the proxy's network). For the certificate, give the TCP router the resolver as well (`tls.certresolver`): Traefik obtains and renews a certificate for a passthrough router's name all the same, and the backend reads it with `http.acme_json`. `http.autocert` does not work here when Traefik has a TLS-ALPN-01 resolver of its own: Traefik answers every `acme-tls/1` handshake itself, before routing, unless the entrypoint sets `allowACMEByPass`. Behind a plain TCP proxy, or when Traefik has no TLS challenge resolver, `http.autocert` works through the passthrough.

What a proxy costs: the SYN, the kernel's round trip and the packet size belong to the proxy's connection, so the TCP/IP stack, latency and MTU checks are skipped. HTTP/3 cannot pass through a TCP proxy; give its port (`http3.listen`) to the backend directly, and the page uses it by itself.

## Configuration reference

The configuration is layered: built-in defaults, then the TOML file, then environment variables. An environment variable is the key in upper case with the prefix `PASADIZO_CHECK_` and a double underscore between levels: `http.cert_file` is `PASADIZO_CHECK_HTTP__CERT_FILE`. Lists take a TOML file. [`configs/config.example.toml`](configs/config.example.toml) is a complete example.

| Key | Default | Meaning |
| --- | --- | --- |
| `log.level` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON on stderr and never contain visitors' addresses. |
| `http.listen` | `:443` | Main origin (TCP). |
| `http.cert_file`, `http.key_file` | empty | Certificate chain and key (PEM). Both or neither. Without them: plaintext development mode. The files are re-read when they change. |
| `http.acme_json`, `http.acme_domain` | empty | Read the certificates from a Traefik `acme.json` instead of `cert_file`/`key_file`, picked by the name the client asks for (wildcards too); `acme_domain` is the name for a client without SNI. The file is re-read when it changes, so Traefik's renewals need no restart. Excludes `cert_file`. |
| `http.autocert.domains`, `http.autocert.cache_dir`, `http.autocert.email` | empty, `/var/lib/pasadizo-check/autocert`, empty | Get the certificate from Let's Encrypt by itself, with the TLS-ALPN-01 challenge on the main listener, and renew it. `domains` turns it on; the cache directory must be writable and kept across restarts. Excludes `cert_file` and `acme_json`. |
| `http.proxy_protocol_from` | empty | Addresses or networks of a TCP proxy in front of the main listener. A connection from one of them must start with a PROXY protocol v1 or v2 header, and the header's client address stands for the connection. The SYN and `TCP_INFO` of such a connection are the proxy's, so they are not reported and `/api/health` shows `tcp_syn` and `tcp_info` as off. Other sources are served as before. |
| `http.serve_page` | `false` | Serve the page itself at `/`, with a `config.js` that points it at this backend, so one origin carries the page and the API. The page's own HTTP/3 request is allowed from any port of the same host. |
| `http.allowed_origins` | `["https://pasadizo-net.github.io"]` | Page origins that may read the API (CORS and `Timing-Allow-Origin`). `"*"` allows any. |
| `http3.enabled` | `true` | Serve the HTTP/3 origin. Needs a certificate. |
| `http3.listen` | `:8443` | HTTP/3 origin, TCP and UDP. It must differ from `http.listen`. |
| `dns.enabled` | `false` | Run the DNS server. |
| `dns.listen` | `:53` | DNS address, UDP and TCP. |
| `dns.zone` | empty | The delegated zone, for example `leak.example.org`. Required when enabled. |
| `dns.ipv4`, `dns.ipv6` | empty | The server's public addresses; names in the zone answer with them. At least one is required. |
| `dns.ns` | empty | Name server names for the zone's NS and SOA records. |
| `geo.country_db`, `geo.asn_db` | empty | `.mmdb` files. Either or both; one file may hold both kinds. |
| `endpoints.ipv4`, `endpoints.ipv6` | derived | URLs of the IPv4-only and IPv6-only names. Derived as `https://v4.<zone>` and `https://v6.<zone>` when DNS is enabled. |
| `endpoints.http3` | derived | URL of the HTTP/3 origin. Derived from the request's host name and `http3.listen`. |

## API reference

Every endpoint is `GET`, returns compact JSON with `Cache-Control: no-store`, and works with `curl`, which makes the backend useful for checking any program's path, not only browsers. Add `?pretty` to any endpoint to indent the JSON. An error is `{"error": "…"}` with a 4xx status, and the page shows its message as it is; an unknown path under `/api/` answers 404 the same way.

| Endpoint | Returns |
| --- | --- |
| `/api/health` | Status, version, `features`, `endpoints` and `dns_zone`. The page's indicator reads this. |
| `/api/info` | Everything about this connection (below). |
| `/api/ip` | `ip`, `ip_version`, `protocol` and `geo`. |
| `/api/ping` | `conn_id` and `protocol`, for the latency samples. |
| `/api/dns/{token}` | The queries recorded for a 16-hex-digit token, each with `resolver`, `ecs`, `type`, `proto`, `name`, `time`, `resolver_geo` and `ecs_geo`. Kept ten minutes. With `?wait=N` (seconds, at most 5), it waits for the first query when there is none yet, then a moment longer for the other resolvers, so one request replaces polling. |
| `/api/geo/{ip}` | `geo` of any address from the local database, or `null`. |

An `/api/info` answer from Firefox over HTTP/2 (shortened):

```json
{
  "conn_id": 7,
  "ip": "198.51.100.7",
  "port": 51234,
  "ip_version": 4,
  "geo": { "country": "DE", "country_name": "Germany", "asn": 64500, "org": "Example Hosting GmbH", "hosting": true },
  "protocol": "HTTP/2.0",
  "tls": { "version": "TLS 1.3", "cipher": "TLS_AES_128_GCM_SHA256", "alpn": "h2", "sni": "check.example.org", "ech": false, "key_group": "X25519MLKEM768" },
  "tls_fingerprint": {
    "ja3": "771,4865-4867-4866-...", "ja3_hash": "…",
    "ja4": "t13d1717h2_…_…", "ja4_r": "t13d1717h2_002f,0035,…",
    "grease": false, "alpn": ["h2", "http/1.1"], "versions": ["TLS 1.3", "TLS 1.2"],
    "ciphers": ["1301", "1303", "..."], "extensions": ["0000 server_name", "0017 extended_master_secret", "..."],
    "curves": ["11ec", "001d", "..."], "sig_algs": ["0403", "..."]
  },
  "http2": {
    "akamai": "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s",
    "settings": [{ "id": 1, "name": "HEADER_TABLE_SIZE", "value": 65536 }, "..."],
    "window_update": 12517377, "priorities": null, "pseudo_order": "m,p,a,s",
    "header_order": ["user-agent", "accept", "accept-language", "..."]
  },
  "header_order": ["user-agent", "accept", "accept-language", "..."],
  "headers": [{ "name": "Accept", "value": "*/*" }, "..."],
  "proxy_headers": null,
  "tcp": {
    "syn": { "ip_version": 4, "ttl": 52, "initial_ttl": 64, "hops": 12, "df": true, "window": 65535, "mss": 1380, "wscale": 6, "layout": "mss,nop,ws,nop,nop,ts,sok,eol+1", "mtu": 1420, "os_guess": "macOS/iOS", "signature": "4:64:1380:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1" },
    "stats": { "rtt_ms": 41.2, "rttvar_ms": 3.1, "min_rtt_ms": 39.8, "snd_mss": 1368, "rcv_mss": 1368, "pmtu": 1500 }
  },
  "quic": null,
  "server_time": "2026-11-29T15:04:05Z"
}
```

Over HTTP/3 (the `:8443` origin) the answer has `quic` (`smoothed_rtt_ms`, `min_rtt_ms`, `latest_rtt_ms`) instead of `tcp`, and a JA4 that starts with `q`.

## Development

```text
cmd/pasadizo-check/         entry point
internal/cmd/               command line (urfave/cli): serve, config
internal/domain/            pure logic, no I/O
  fingerprint/              JA3 and JA4 from ClientHello fields
  tcpsyn/                   SYN parser and OS guess
  netinfo/                  hosting keywords, proxy header list
internal/infra/             adapters
  capture/                  listener, own TLS handshake, byte recorder, SYN/TCP_INFO, HTTP/2 frame parser
  httpapi/                  API, HTTP/3 origin, CORS, certificate reload
  dnsleak/                  authoritative DNS server and query store
  geo/                      .mmdb lookups (GeoLite2 and IPinfo layouts)
  config/                   koanf: defaults → TOML → environment
web/                        the page (GitHub Pages)
  config.js                 default backend URL
  js/app.js                 cards, run order, summary, report
  js/backend.js             backend discovery, health polling, indicator
  js/context.js             shared measurements (exit, per-family exits, geo, /api/info)
  js/checks/                network.js, proxy.js, browser.js
  tests/                    node --test for the pure helpers
deployments/                systemd unit
configs/                    example configuration
```

A check is an object with `id`, `section`, `title`, `why`, optional `backend: true` or `needs: [feature, …]`, an optional `budget` (milliseconds, 15 000 by default; past it the check is an **Error**), and `async run(ctx)` that returns `{ status, summary, rows, raw }`. The summary says the conclusion in everyday words; the technical values go in the rows. `ctx.progress(text)` shows what a slow check waits for. Register it in `CHECKS` in `web/js/app.js`; the page skips it with a reason when the backend or a feature is missing. The context takes a snapshot of the backend when the run starts, so a health check that fails in the middle of a run changes nothing for the checks.

Commands (with [just](https://github.com/casey/just)):

```console
$ just dev        # plaintext backend on :8080 and the page on http://localhost:8000/?backend=http://127.0.0.1:8080
$ just test       # go test -race with coverage
$ just lint       # golangci-lint (default: all)
$ just build      # ./pasadizo-check
$ just release    # Linux amd64 and arm64 binaries in dist/
$ node --test web/tests/*.test.mjs
```

`just dev` has no TLS, so the TLS, HTTP/2 and HTTP/3 checks are skipped there. To work on them, make a self-signed certificate for `127.0.0.1`, set `http.cert_file`/`key_file`, and open the backend URL in the browser once to accept the certificate. The SYN and `TCP_INFO` checks need Linux; on other systems the backend reports them as unsupported.

CI (`.github/workflows/test.yaml`) runs golangci-lint, the Go tests with the race detector on Linux (including a test of the SYN and `TCP_INFO` capture), a syntax check and the tests of the page's modules, and builds the Linux binaries as artifacts. `.github/workflows/pages.yaml` publishes `web/` on every push to `main` that changes it.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| 🔴 Backend unreachable, but `curl` works | The page's origin is not in `http.allowed_origins` (the browser console shows a CORS error), or the browser does not trust the certificate. |
| 🔴 Backend unreachable when the backend is on `localhost` or a LAN address | Browsers block a public page (`github.io`) from calling private addresses (Local Network Access in Firefox, Private Network Access in Chrome), silently. Serve the page locally too (`just dev`), or give the backend a public address. |
| 🔴 Backend unreachable, `curl` fails too | Port 443 closed, service down (`systemctl status pasadizo-check`), or the server is blocked on your network. |
| DNS: "No DNS query reached the backend's DNS server" | The zone is not delegated, or port 53 is closed. `dig +trace <name>.leak.example.org` shows where it stops. |
| UDP: "HTTP/3 never connected" every time | UDP on the HTTP/3 port is closed, or the network drops QUIC. `curl --http3-only https://check.example.org:8443/api/ip` tells them apart. |
| UDP: "The HTTP/3 test port (8443) cannot be reached" | The port is closed in a firewall, or the network blocks it, for TCP as well. |
| Latency, TCP/IP stack and MTU skipped | The backend does not run on Linux. |
| TLS and HTTP/2 skipped | No certificate configured. |
| IPv4/IPv6 check uses `ipify.org` with a backend | `v4.`/`v6.` names are not configured, did not resolve, or are not in the certificate. The page falls back to public services. |
| Networks show as "unknown network" | No database configured and `ipwho.is`/`ipapi.co` unreachable from your network. |

## Privacy

- The checks run in the browser; verdicts are computed there.
- The backend writes no access logs and never logs visitors' addresses. DNS test queries stay in memory for ten minutes, keyed by a random token, and are then deleted.
- Without a backend, the page asks public services that then see your address: `ipify.org` (address), `ipwho.is` and `ipapi.co` (network). WebRTC always contacts Google's and Cloudflare's STUN servers.
- The backend URL you choose stays in your browser's local storage.

## License

Free software under the GNU General Public License, version 3 or later, like the rest of [Pasadizo](https://github.com/pasadizo-net). See [LICENSE](LICENSE).
