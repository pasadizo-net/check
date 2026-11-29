<p align="center"><img src="web/assets/logo.svg" width="96" alt=""></p>

# Pasadizo Check

A page that shows what websites, anti-fraud systems and network filters can learn about a connection: whether traffic leaks around a tunnel, and whether a proxy or VPN is detectable even when nothing leaks. Every result says what was measured and why it matters.

The page is static and lives on GitHub Pages (`web/`). A small Go backend (`cmd/pasadizo-check`) measures what only a server can see. The header of the page shows whether the backend is connected; without it, the page runs the checks it can do alone and skips the rest.

## Checks

| Check | What it detects | Needs the backend |
| --- | --- | --- |
| Exit address and network | Address, country, AS; whether the AS is a hosting network | no (public services as fallback) |
| IPv4 and IPv6 path | IPv6 (or IPv4) going around the tunnel | no (better with `v4.`/`v6.` names) |
| WebRTC | STUN answers with an address other than the exit; exposed LAN addresses | no |
| DNS | Resolver in another network or country; EDNS Client Subnet carrying your real subnet | yes, DNS zone |
| UDP / HTTP/3 | QUIC leaving from another address (UDP not carried by the tunnel) | yes, HTTP/3 |
| Proxy headers | `Via`, `X-Forwarded-For`, `Proxy-Connection` and friends | yes |
| Latency mismatch | Request round trip much longer than the server's TCP round trip (kernel `TCP_INFO`) | yes, Linux |
| TCP/IP stack | SYN TTL and option layout (p0f-style) against the OS the browser claims | yes, Linux |
| MTU / MSS | Packet size lowered by a tunnel (WireGuard, OpenVPN, IPsec, …) | yes, Linux |
| TLS fingerprint | JA3/JA4 against the claimed browser: GREASE, ALPS, record_size_limit, … | yes, TLS |
| HTTP/2 fingerprint | Akamai fingerprint and pseudo-header order against the claimed browser | yes, TLS |
| Time zone | Device time zone against the exit's location | no |
| Languages | `navigator.languages` region and language against the exit country | no |
| Browser consistency | User-Agent against Client Hints, `navigator.platform`, `webdriver` | no |

What a web page cannot test, and the page says so: deep packet inspection of the tunnel itself (packet sizes, timing, entropy, TLS-in-TLS, active probing), private reputation databases, and traffic from apps that are not the browser. For the last, the page prints `curl` commands against the same backend.

## Backend

```console
$ just build
$ ./pasadizo-check serve --config configs/config.example.toml
```

The API is plain JSON and works with `curl` too:

| Endpoint | Returns |
| --- | --- |
| `GET /api/health` | Status, version, enabled features and public endpoints (the page's indicator reads this) |
| `GET /api/info` | Everything about this connection: address and network, TLS summary, JA3/JA4, HTTP/2 fingerprint, header order, proxy headers, SYN fingerprint, TCP or QUIC round trip |
| `GET /api/ip` | Address and network only |
| `GET /api/ping` | Connection id, for latency samples |
| `GET /api/dns/{token}` | DNS queries recorded for a test token, with resolver networks and ECS |
| `GET /api/geo/{ip}` | Network of an address, from the local database |

The backend keeps no logs of visitors. DNS test answers stay in memory for ten minutes.

### What the server needs

- A Linux host with a public IPv4 address, and IPv6 if possible. SYN capture (`TCP_SAVED_SYN`) and `TCP_INFO` are Linux-only; on other systems those checks report "not supported".
- Direct connections from clients: no CDN or reverse proxy in front, since the fingerprints are of the connection itself.
- Ports: TCP 443 (main origin), TCP and UDP 8443 (HTTP/3 test origin), TCP and UDP 53 (DNS).
- DNS records, for a main name such as `check.example.org` and a leak zone such as `leak.example.org`:
  - `check.example.org` A/AAAA to the server
  - `ns-check.example.org` A/AAAA to the server
  - `leak.example.org` NS `ns-check.example.org` (delegation; the backend answers for the zone, including `v4.` with only A and `v6.` with only AAAA)
- A certificate for `check.example.org`, `v4.leak.example.org` and `v6.leak.example.org`. HTTP-01 works because those names point at the server. The backend reloads the files when they change.
- Optionally a MaxMind-format database for networks and countries: [IPinfo Lite](https://ipinfo.io/lite) (one free file) or GeoLite2 Country/City plus ASN.
- `deployments/pasadizo-check.service` is a hardened systemd unit.

Then set `backend` in `web/config.js` to `https://check.example.org` and add the page's origin to `http.allowed_origins`.

## Page

`web/` is plain HTML, CSS and ES modules with no build step; `.github/workflows/pages.yaml` publishes it. A visitor can point it at another backend with `?backend=https://…` or in the backend dialog.

For local work, `just dev` runs a plaintext backend and serves the page at `http://localhost:8000/?backend=http://127.0.0.1:8080`. Plaintext mode has no TLS, HTTP/2 or HTTP/3 checks.

## License

Free software under the GNU General Public License, version 3 or later, like the rest of [Pasadizo](https://github.com/pasadizo-net).
