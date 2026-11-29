// Tests of the page's pure helpers: node --test web/tests/
import assert from "node:assert/strict";
import test from "node:test";
import { describeGeo, fmtOffset, isHosting, randomHex, sameNetwork, tzOffsetMinutes } from "../js/util.js";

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
