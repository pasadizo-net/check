// Browser consistency: time zone, languages, user agent.
import { describeGeo, fmtOffset, tzOffsetMinutes } from "../util.js";

// Countries where a language is an official or majority language, for the
// languages whose speakers most often use tunnels. Others are compared by
// their region subtag only.
const LANG_COUNTRIES = {
  fa: ["IR", "AF", "TJ"], ru: ["RU", "BY", "KZ", "KG"], zh: ["CN", "TW", "HK", "MO", "SG"],
  tr: ["TR", "CY"], uk: ["UA"], ar: ["SA", "AE", "EG", "IQ", "SY", "JO", "LB", "KW", "QA", "BH", "OM", "YE", "LY", "TN", "DZ", "MA", "SD", "PS"],
  vi: ["VN"], my: ["MM"], be: ["BY"], kk: ["KZ"], uz: ["UZ"], tk: ["TM"], az: ["AZ"],
};

// The IANA time zones of a country, from the browser's own data
// (Intl.Locale getTimeZones / timeZones). Empty where unsupported.
export function countryTimeZones(country) {
  if (!country || typeof Intl.Locale !== "function") return [];
  try {
    const loc = new Intl.Locale(`und-${country}`);
    const zones = typeof loc.getTimeZones === "function" ? loc.getTimeZones() : loc.timeZones;
    return Array.isArray(zones) ? zones : [];
  } catch {
    return [];
  }
}

export const timezoneCheck = {
  id: "timezone",
  section: "browser",
  title: "Time zone matches your exit",
  why: "Any page can read the device's time zone. Anti-fraud and filtering systems compare it with the location of your address: a clock set to Asia/Tehran on an address in Germany says where the user really is.",
  async run(ctx) {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "unknown";
    const mine = -new Date().getTimezoneOffset();
    const exit = await ctx.exit();
    const g = exit.geo || {};
    const exitOffset = g.time_zone ? tzOffsetMinutes(g.time_zone) : null;
    const rows = [
      ["Device time zone", `${tz} (${fmtOffset(mine)})`],
      ["Exit location", describeGeo(exit.geo)],
      ["Exit time zone", g.time_zone ? `${g.time_zone} (${fmtOffset(exitOffset)})` : "unknown"],
    ];
    if (exitOffset !== null) {
      if (exitOffset === mine) return { status: "pass", summary: `${tz} matches the exit (${fmtOffset(mine)})`, rows };
      return {
        status: "fail",
        summary: `Your clock is ${tz} (${fmtOffset(mine)}) but your exit is in ${g.country_name || g.country} (${fmtOffset(exitOffset)})`,
        rows,
      };
    }
    // No time zone for the address: compare with every zone of its country,
    // which the browser itself knows (no request leaves the page).
    const zones = countryTimeZones(g.country);
    if (zones.length) {
      const offsets = [...new Set(zones.map((z) => tzOffsetMinutes(z)).filter((o) => o !== null))];
      rows[2] = ["Exit country's time zones", zones.slice(0, 6).join(", ") + (zones.length > 6 ? ` and ${zones.length - 6} more` : "")];
      if (zones.includes(tz) || offsets.includes(mine)) {
        return { status: "pass", summary: `${tz} fits ${g.country_name || g.country}`, rows };
      }
      return {
        status: "fail",
        summary: `Your clock is ${tz} (${fmtOffset(mine)}); no time zone of ${g.country_name || g.country} has that offset (${offsets.map(fmtOffset).join(", ")})`,
        rows,
      };
    }
    if (tz === "Asia/Tehran" && g.country && g.country !== "IR") {
      return { status: "fail", summary: `Your clock is Asia/Tehran but your exit is in ${g.country_name || g.country}`, rows };
    }
    return { status: "info", summary: `Device time zone ${tz}; the exit's time zone is unknown`, rows };
  },
};

export const languageCheck = {
  id: "language",
  section: "browser",
  title: "Languages match your exit",
  why: "The browser sends your preferred languages with every request (Accept-Language). A region tag such as fa-IR, or a language mostly spoken in one country, hints at where you are, whatever your address says.",
  async run(ctx) {
    const langs = navigator.languages && navigator.languages.length ? [...navigator.languages] : [navigator.language];
    const exit = await ctx.exit();
    const country = exit.geo && exit.geo.country;
    const rows = [["Languages", langs.join(", ")], ["Exit country", country || "unknown"]];
    if (!country) return { status: "info", summary: `Languages: ${langs.join(", ")}`, rows };

    const hints = [];
    for (const l of langs) {
      const [lang, region] = l.split("-");
      if (region && /^[A-Z]{2}$/.test(region.toUpperCase()) && region.length === 2) {
        if (region.toUpperCase() !== country && lang.toLowerCase() !== "en") hints.push(`${l} names ${region.toUpperCase()}`);
      } else if (LANG_COUNTRIES[lang] && !LANG_COUNTRIES[lang].includes(country)) {
        hints.push(`${l} is mostly spoken in ${LANG_COUNTRIES[lang].slice(0, 3).join("/")}`);
      }
    }
    if (hints.length) {
      rows.push(["Hints", hints.join("; ")]);
      return { status: "warn", summary: `Your languages point away from ${country}: ${hints[0]}`, rows };
    }
    return { status: "pass", summary: `${langs.join(", ")} gives no hint against ${country}`, rows };
  },
};

export const uaCheck = {
  id: "ua",
  section: "browser",
  title: "Browser describes itself consistently",
  why: "User-agent switchers and automation tools change one description of the browser but not the others. Sites compare the User-Agent string with Client Hints, navigator.platform and other values; a mismatch marks the visitor as suspicious.",
  async run(ctx) {
    const b = ctx.browser;
    const rows = [
      ["User-Agent", b.ua],
      ["Parsed", `${b.browser} ${b.version} on ${b.os}`],
      ["navigator.platform", navigator.platform || "–"],
    ];
    const problems = [];

    if (navigator.webdriver) problems.push("navigator.webdriver is true (the browser is under automation)");

    const plat = (navigator.platform || "").toLowerCase();
    const platOS = plat.startsWith("win") ? "Windows" : plat.startsWith("mac") ? "macOS"
      : /iphone|ipad|ipod/.test(plat) ? "iOS" : plat.includes("linux") || plat.includes("android") ? "Linux" : "";
    const uaOS = b.os === "Android" || b.os === "ChromeOS" ? "Linux" : b.os;
    if (platOS && uaOS !== "Unknown" && platOS !== uaOS && !(platOS === "macOS" && uaOS === "iOS")) {
      problems.push(`User-Agent says ${b.os}, navigator.platform says ${navigator.platform}`);
    }

    const uad = navigator.userAgentData;
    if (uad) {
      let hi = {};
      try {
        hi = await uad.getHighEntropyValues(["platform", "platformVersion", "architecture", "model", "fullVersionList"]);
      } catch { /* not allowed */ }
      const brands = (hi.fullVersionList || uad.brands || []).filter((x) => !/Not.?A.?Brand/i.test(x.brand));
      rows.push(["Client Hints platform", `${uad.platform || "–"}${hi.platformVersion ? " " + hi.platformVersion : ""}${hi.architecture ? " · " + hi.architecture : ""}`]);
      rows.push(["Client Hints brands", brands.map((x) => `${x.brand} ${x.version}`).join(", ") || "–"]);

      const chOS = { Windows: "Windows", macOS: "macOS", Android: "Android", "Chrome OS": "ChromeOS", Linux: "Linux", iOS: "iOS" }[uad.platform];
      if (chOS && b.os !== "Unknown" && chOS !== b.os) problems.push(`User-Agent says ${b.os}, Client Hints say ${uad.platform}`);

      const major = brands.map((x) => String(x.version).split(".")[0]);
      if (b.version && major.length && !major.includes(b.version)) {
        problems.push(`User-Agent says version ${b.version}, Client Hints say ${major.join("/")}`);
      }
      if (b.engine === "gecko" || b.engine === "webkit") problems.push(`${b.browser} does not send Client Hints, but this browser does`);
    } else if (b.engine === "chromium" && window.isSecureContext) {
      problems.push(`User-Agent says ${b.browser}, but Client Hints are missing`);
    }

    if (problems.length) {
      rows.push(["Does not match", problems.join("; ")]);
      return { status: "warn", summary: problems[0], rows };
    }
    return { status: "pass", summary: `${b.browser} ${b.version} on ${b.os}, consistent everywhere`, rows };
  },
};
