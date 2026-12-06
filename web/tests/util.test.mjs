// Tests of the page's pure helpers: node --test web/tests/
import assert from "node:assert/strict";
import test from "node:test";
import {
  describeGeo, fetchJSON, fmtOffset, hostOf, isHosting, randomHex, sameNetwork, textReport, tzOffsetMinutes, verdict, withDeadline,
} from "../js/util.js";

test("time zone offsets", () => {
  assert.equal(tzOffsetMinutes("Asia/Tehran", new Date("2026-01-15T12:00:00Z")), 210);
  assert.equal(tzOffsetMinutes("Europe/Berlin", new Date("2026-07-15T12:00:00Z")), 120);
  assert.equal(tzOffsetMinutes("Not/AZone"), null);
  assert.equal(fmtOffset(210), "UTC+3:30");
  assert.equal(fmtOffset(-300), "UTC−5");
});

test("hosting keywords", () => {
  assert.ok(isHosting("Hetzner Online GmbH"));
  assert.ok(isHosting("DigitalOcean, LLC"));
  assert.ok(!isHosting("Iran Cell Service and Communication Company"));
  assert.ok(!isHosting(""));
});

test("network comparison", () => {
  assert.equal(sameNetwork({ asn: 1 }, { asn: 1 }), true);
  assert.equal(sameNetwork({ asn: 1 }, { asn: 2 }), false);
  assert.equal(sameNetwork({ country: "DE" }, { country: "IR" }), false);
  assert.equal(sameNetwork(null, { asn: 1 }), null);
  assert.equal(describeGeo({ country_name: "Germany", asn: 24940, org: "Hetzner" }), "Germany · AS24940 · Hetzner");
});

test("random tokens match the backend's format", () => {
  assert.match(randomHex(8), /^[0-9a-f]{16}$/);
});

test("country time zones come from the runtime", async () => {
  const { countryTimeZones } = await import("../js/checks/browser.js");
  const de = countryTimeZones("DE");
  if (de.length === 0) return; // runtime without Intl.Locale time zones
  assert.ok(de.includes("Europe/Berlin"));
  assert.deepEqual(countryTimeZones("IR"), ["Asia/Tehran"]);
  assert.deepEqual(countryTimeZones(""), []);
});

test("the verdict never claims more than the checks that ran", () => {
  assert.deepEqual(verdict({ pass: 14 }, 14), { status: "pass", text: "Nothing detectable found", note: "" });
  assert.deepEqual(verdict({ pass: 6, skip: 8 }, 14), { status: "partial", text: "No problems in 6 of 14 checks; 8 could not run", note: "" });
  assert.equal(verdict({ pass: 12, info: 1, error: 1 }, 14).text, "No problems in 13 of 14 checks; 1 could not run");
  assert.deepEqual(verdict({ skip: 14 }, 14), { status: "partial", text: "None of the 14 checks could run", note: "" });
  assert.deepEqual(verdict({ fail: 1, warn: 2, pass: 11 }, 14), { status: "fail", text: "Your real network or location is exposed", note: "" });
  assert.deepEqual(verdict({ warn: 1, pass: 13 }, 14), { status: "warn", text: "No leaks, but a proxy or VPN is detectable", note: "" });
  assert.deepEqual(verdict({ warn: 1, pass: 5, skip: 8 }, 14), {
    status: "warn", text: "No leaks found, but a proxy or VPN is detectable", note: "8 of 14 checks could not run",
  });
});

test("the text report lists the worst first, one line per check", () => {
  const text = textReport({
    time: new Date("2026-12-06T14:03:59Z"),
    verdict: { text: "Your real network or location is exposed", note: "1 of 3 checks could not run" },
    backend: "check.example.org",
    page: "https://pasadizo-net.github.io/check/",
    results: [
      { title: "Exit", status: "pass", summary: "198.51.100.7" },
      { title: "DNS", status: "skip", summary: "Needs the backend" },
      { title: "WebRTC", status: "fail", summary: "WebRTC shows 203.0.113.9" },
    ],
  });
  assert.equal(text, [
    "Pasadizo Check, 2026-12-06 14:03 UTC",
    "Your real network or location is exposed (1 of 3 checks could not run)",
    "Backend: check.example.org",
    "",
    "✕ Leak · WebRTC: WebRTC shows 203.0.113.9",
    "✓ No signal · Exit: 198.51.100.7",
    "– Skipped · DNS: Needs the backend",
    "",
    "https://pasadizo-net.github.io/check/",
  ].join("\n"));
  assert.match(textReport({ time: new Date(0), verdict: { text: "x", note: "" }, backend: "", results: [] }), /^Pasadizo Check, 1970-01-01 00:00 UTC\nx\nBackend: none\n$/);
});

test("host names in messages", () => {
  assert.equal(hostOf("https://check.example.org:8443/api/info?n=1"), "check.example.org:8443");
  assert.equal(hostOf("not a url"), "not a url");
});

// withFetch runs fn with globalThis.fetch replaced by fake.
async function withFetch(fake, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = fake;
  try {
    await fn();
  } finally {
    globalThis.fetch = real;
  }
}

const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

test("fetchJSON returns the parsed answer", async () => {
  await withFetch(async () => json({ ok: true }), async () => {
    assert.deepEqual(await fetchJSON("https://check.example.org/api/health"), { ok: true });
  });
});

test("fetchJSON errors are sentences with a kind", async () => {
  const hang = (_, { signal }) => new Promise((_, reject) => {
    signal.addEventListener("abort", () => reject(new DOMException("signal is aborted without reason", "AbortError")));
  });
  await withFetch(hang, async () => {
    await assert.rejects(fetchJSON("https://check.example.org/api/info", { timeout: 300 }), {
      kind: "timeout", message: "check.example.org did not answer within 0.3 s",
    });
  });
  await withFetch(async () => { throw new TypeError("Failed to fetch"); }, async () => {
    await assert.rejects(fetchJSON("https://ipwho.is/1.1.1.1"), {
      kind: "network", message: "ipwho.is could not be reached (blocked, offline or refused)",
    });
  });
  await withFetch(async () => json({ error: "token must be 16 hex characters" }, 400), async () => {
    await assert.rejects(fetchJSON("https://check.example.org/api/dns/x"), {
      kind: "http", status: 400, message: "token must be 16 hex characters",
    });
  });
  await withFetch(async () => new Response("<html>", { status: 502 }), async () => {
    await assert.rejects(fetchJSON("https://check.example.org/api/info"), {
      kind: "http", status: 502, message: "check.example.org answered HTTP 502",
    });
  });
  await withFetch(async () => new Response("<html>"), async () => {
    await assert.rejects(fetchJSON("https://check.example.org/api/info"), {
      kind: "parse", message: "check.example.org did not answer with JSON",
    });
  });
});

test("a deadline rejects late promises only", async () => {
  assert.equal(await withDeadline(Promise.resolve(7), 50, "late"), 7);
  await assert.rejects(withDeadline(new Promise(() => {}), 10, "no answer within 0.01 s"), { kind: "timeout", message: "no answer within 0.01 s" });
  await assert.rejects(withDeadline(Promise.reject(new Error("broken")), 50, "late"), { message: "broken" });
});
