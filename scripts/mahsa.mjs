// ============================================================
// Mahsa Server Auto Config Submitter (نسخه GitHub Actions)
// - هر بار که اجرا میشه تا 50 کانفیگ ثبت می‌کنه (workflow هر ساعت صدا می‌زنه)
// - از منابع (SOURCES) کانفیگ می‌گیره و بر اساس پروتکل دسته‌بندی می‌کنه
// - سهمیه روزانه: 300 vless, 200 ss, 200 trojan, 200 hy2, 100 vmess = 1000 (کمبود با vless پر میشه)
// - پیشرفت سهمیه‌ی هر روز و لیست کانفیگ‌های استفاده‌شده در فایل state نگه داشته میشه
//   (جایگزین Cloudflare KV؛ workflow این فایل رو commit می‌کنه)
// - اول اسم (remark) رو با فرمت سخت‌گیرانه عوض می‌کنه
// - بعد تست سلامت TCP می‌گیره (فقط برای vless/vmess/trojan/ss - hy2 چون UDP هست تست نمیشه)
// - اگه کاندید سالم نبود یا ثبتش رد شد، همون اجرا کاندید بعدی رو امتحان می‌کنه
// ============================================================

import { connect } from "node:net";
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir, appendFile } from "node:fs/promises";
import { dirname } from "node:path";

const STATE_FILE = process.env.STATE_FILE || "state/mahsa-state.json";
const ADS_URL = "t.me/uciranir";
const REMARK_PREFIX = "Telegram: @Uciranir";
const REQUIRED = { vless: 300, ss: 200, trojan: 200, hy2: 200, vmess: 100 };
const ORDER = ["vless", "ss", "trojan", "hy2", "vmess"];
const HEALTH_TIMEOUT_MS = 3000;
const DAILY_TOTAL = 1000;
const CONFIGS_PER_RUN = 50;

// ==== وضعیت (state) ====

// تاریخ امروز به وقت ایران، مثل 2026-11-29
function tehranDateKey() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Tehran",
    year: "numeric", month: "2-digit", day: "2-digit"
  }).formatToParts(new Date());
  const get = t => parts.find(p => p.type === t).value;
  return `${get("year")}-${get("month")}-${get("day")}`;
}

async function loadState() {
  try {
    const s = JSON.parse(await readFile(STATE_FILE, "utf8"));
    return { used: s.used || [], progress: s.progress || {} };
  } catch {
    return { used: [], progress: {} };
  }
}

async function saveState(state, usedSet) {
  // فقط پیشرفت امروز نگه‌داری میشه (مثل TTL قبلی در KV)
  const today = tehranDateKey();
  const progress = {};
  if (state.progress[today]) progress[today] = state.progress[today];
  const out = { used: [...usedSet], progress };
  await mkdir(dirname(STATE_FILE), { recursive: true });
  await writeFile(STATE_FILE, JSON.stringify(out, null, 2) + "\n");
}

// ==== کار اصلی ====

async function main() {
  const sources = (process.env.SOURCES || "").split(",").map(s => s.trim()).filter(Boolean);
  if (sources.length === 0) throw new Error("SOURCES خالیه");

  const state = await loadState();
  const today = tehranDateKey();
  state.progress[today] ??= { vless: 0, ss: 0, trojan: 0, hy2: 0, vmess: 0, total: 0 };
  const progress = state.progress[today];
  const usedSet = new Set(state.used);
  const debug = { sources: [], submitErrors: [], healthErrors: [] };
  const submissions = [];
  let message;

  try {
    if (progress.total >= DAILY_TOTAL) {
      message = `سهمیه امروز کامل شده: ${progress.total}/${DAILY_TOTAL}`;
      return;
    }

    // 1) گرفتن و دسته‌بندی کانفیگ‌ها از منابع
    const pools = { vless: [], ss: [], trojan: [], hy2: [], vmess: [] };
    for (const src of sources) {
      try {
        const res = await fetch(src, { signal: AbortSignal.timeout(20000) });
        let text = await res.text();
        const rawLen = text.length;
        text = maybeDecodeBase64(text);
        let lineCount = 0;
        for (const line of text.split(/\r?\n/).map(l => l.trim()).filter(Boolean)) {
          lineCount++;
          const proto = detectProtocol(line);
          if (proto) pools[proto].push(line);
        }
        debug.sources.push({ src, status: res.status, rawLen, lineCount });
      } catch (e) {
        debug.sources.push({ src, error: String(e) });
      }
    }
    for (const p in pools) pools[p] = shuffle(pools[p]);
    debug.poolCounts = Object.fromEntries(Object.entries(pools).map(([k, v]) => [k, v.length]));

    const cursors = { vless: 0, ss: 0, trojan: 0, hy2: 0, vmess: 0 };
    const seenNow = new Set();

    // یکی‌یکی از یه دسته کاندید بده (تا وقتی یکی پیدا بشه که قبلاً استفاده نشده)
    async function nextCandidate(proto) {
      while (cursors[proto] < pools[proto].length) {
        const rawUrl = pools[proto][cursors[proto]++];
        const hash = sha256(rawUrl);
        if (seenNow.has(hash) || usedSet.has(hash)) continue;
        seenNow.add(hash);
        return { rawUrl, hash };
      }
      return null;
    }

    // یک دسته رو امتحان می‌کنه: کاندیدها یکی‌یکی رنیم+تست+ثبت میشن تا یکی موفق بشه یا منبع تموم بشه
    async function tryCategory(proto) {
      while (true) {
        const cand = await nextCandidate(proto);
        if (!cand) return { success: false };

        const remarked = setRemark(cand.rawUrl, REMARK_PREFIX);

        // تست سلامت (hy2 چون UDP/QUIC هست رد میشه)
        let healthy = true;
        if (proto !== "hy2") {
          const hp = parseHostPort(remarked, proto);
          if (!hp) {
            healthy = false;
            if (debug.healthErrors.length < 5) debug.healthErrors.push({ proto, reason: "parseHostPort failed", url: cand.rawUrl.slice(0, 60) });
          } else {
            const result = await isHealthy(hp.host, hp.port);
            healthy = result.healthy;
            if (!healthy && debug.healthErrors.length < 5) {
              debug.healthErrors.push({ proto, host: hp.host, port: hp.port, reason: result.reason });
            }
          }
        }
        if (!healthy) continue;

        const submitResult = await submitConfig(remarked);
        if (submitResult.ok) {
          usedSet.add(cand.hash);
          return { success: true, remarked };
        }
        if (debug.submitErrors.length < 5) {
          debug.submitErrors.push({ proto, status: submitResult.status, body: submitResult.body });
        }
        // رد شد (مثلاً تکراری بود سمت سرور)، برو سراغ کاندید بعدی همین دسته
      }
    }

    // هر اجرا تا CONFIGS_PER_RUN تا کانفیگ ثبت می‌کنه
    for (let i = 0; i < CONFIGS_PER_RUN && progress.total < DAILY_TOTAL; i++) {
      const tryOrder = ORDER.filter(p => progress[p] < REQUIRED[p]);
      if (tryOrder.length === 0) tryOrder.push("vless");

      let submittedProto = null;
      for (const proto of tryOrder) {
        const result = await tryCategory(proto);
        if (result.success) { submittedProto = proto; break; }
      }
      if (!submittedProto) break; // دیگه کاندید سالمی نمونده

      progress[submittedProto]++;
      progress.total++;
      submissions.push(submittedProto);
      await saveState(state, usedSet); // بعد از هر ثبت ذخیره کن
    }

    message = submissions.length > 0
      ? `ثبت شد: ${submissions.length} کانفیگ (${submissions.join(", ")}) — امروز: ${progress.total}/${DAILY_TOTAL}`
      : `هیچ کاندید سالمی برای ثبت پیدا نشد — امروز: ${progress.total}/${DAILY_TOTAL}`;
  } finally {
    // حتی اگر خطایی وسط کار پیش بیاد، وضعیت ذخیره بشه تا کانفیگ‌های ثبت‌شده دوباره ثبت نشن
    await saveState(state, usedSet);
    const full = `${message ?? "اجرا با خطا تموم شد"}\n${JSON.stringify(progress)}\n\nDEBUG:\n${JSON.stringify(debug, null, 2)}`;
    console.log(full);
    if (process.env.GITHUB_STEP_SUMMARY) {
      await appendFile(process.env.GITHUB_STEP_SUMMARY, "```\n" + (message ?? "error") + "\n```\n");
    }
  }
}

// ==== تشخیص پروتکل و پارس منابع ====

function detectProtocol(line) {
  if (line.startsWith("vless://")) return "vless";
  if (line.startsWith("vmess://")) return "vmess";
  if (line.startsWith("ss://")) return "ss";
  if (line.startsWith("trojan://")) return "trojan";
  if (line.startsWith("hysteria2://") || line.startsWith("hy2://")) return "hy2";
  return null;
}

function maybeDecodeBase64(text) {
  const trimmed = text.trim();
  if (trimmed.includes("://")) return trimmed;
  try {
    const decoded = atobUnicode(trimmed.replace(/\s+/g, ""));
    if (decoded.includes("://")) return decoded;
  } catch (e) {}
  return trimmed;
}

// ==== رنیم سخت‌گیرانه ====
// هر فرگمنت قبلی رو حذف می‌کنه و اسم جدید رو جایگزین می‌کنه.
// برای vmess چون اسم داخل JSON (فیلد ps) هست، همون‌جا عوض میشه.
function setRemark(url, remark) {
  if (url.startsWith("vmess://")) {
    try {
      const json = JSON.parse(atobUnicode(url.slice("vmess://".length)));
      json.ps = remark;
      return "vmess://" + btoaUnicode(JSON.stringify(json));
    } catch (e) {
      return url;
    }
  }
  const base = url.replace(/#.*$/s, "").trim();
  return base + "#" + encodeURIComponent(remark);
}

// ==== استخراج host:port برای تست سلامت ====

function parseHostPort(url, proto) {
  try {
    if (proto === "vmess") {
      const json = JSON.parse(atobUnicode(url.slice("vmess://".length)));
      return { host: json.add, port: parseInt(json.port, 10) };
    }
    if (proto === "ss") {
      return parseSS(url);
    }
    // vless / trojan: proto://userinfo@host:port?query#frag
    const withoutProto = url.slice(url.indexOf("://") + 3);
    const atIdx = withoutProto.indexOf("@");
    const afterAt = atIdx >= 0 ? withoutProto.slice(atIdx + 1) : withoutProto;
    const hostPortPart = afterAt.split(/[?#]/)[0];
    return splitHostPort(hostPortPart);
  } catch (e) {
    return null;
  }
}

function parseSS(url) {
  const withoutProto = url.slice("ss://".length).split("#")[0];
  const atIdx = withoutProto.indexOf("@");
  if (atIdx >= 0) {
    // فرمت مدرن: base64(method:pass)@host:port
    const afterAt = withoutProto.slice(atIdx + 1).split("?")[0];
    return splitHostPort(afterAt);
  }
  // فرمت قدیمی: base64(method:pass@host:port)
  const decoded = atobUnicode(withoutProto);
  const atIdx2 = decoded.indexOf("@");
  const afterAt = decoded.slice(atIdx2 + 1);
  return splitHostPort(afterAt);
}

function splitHostPort(hostPortPart) {
  if (hostPortPart.startsWith("[")) {
    // IPv6 مثل [::1]:443
    const closeIdx = hostPortPart.indexOf("]");
    const host = hostPortPart.slice(1, closeIdx);
    const port = parseInt(hostPortPart.slice(closeIdx + 2), 10);
    return { host, port };
  }
  const lastColon = hostPortPart.lastIndexOf(":");
  const host = hostPortPart.slice(0, lastColon);
  const port = parseInt(hostPortPart.slice(lastColon + 1), 10);
  return { host, port };
}

// ==== تست سلامت TCP ====

function isHealthy(host, port, timeoutMs = HEALTH_TIMEOUT_MS) {
  return new Promise(resolve => {
    if (!host || !port || isNaN(port)) {
      return resolve({ healthy: false, reason: `invalid host/port: ${host}:${port}` });
    }
    const socket = connect({ host, port });
    const done = result => {
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs, () => done({ healthy: false, reason: "timeout" }));
    socket.once("connect", () => done({ healthy: true, reason: null }));
    socket.once("error", e => done({ healthy: false, reason: e.message }));
  });
}

// ==== کمکی‌های base64 یونیکد ====

function atobUnicode(b64) {
  const binary = atob(b64);
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  return new TextDecoder("utf-8").decode(bytes);
}

function btoaUnicode(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  bytes.forEach(b => binary += String.fromCharCode(b));
  return btoa(binary);
}

function sha256(str) {
  return createHash("sha256").update(str).digest("hex");
}

function shuffle(arr) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

// ==== ثبت کانفیگ در Mahsa Server ====

async function submitConfig(configUrl) {
  try {
    const res = await fetch("https://www.mahsaserver.com/backend/api/v1/config/", {
      method: "POST",
      headers: {
        "Authorization": `Token ${process.env.MAHSA_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        url: configUrl,
        ads_url: ADS_URL,
        pool: "mahsa",
        use_mux: false,
        use_fragment: false
      })
    });
    const bodyText = await res.text().catch(() => "");
    return { ok: res.status === 201, status: res.status, body: bodyText.slice(0, 300) };
  } catch (e) {
    return { ok: false, status: 0, body: String(e) };
  }
}

main().catch(e => {
  console.error("خطای پیش‌بینی‌نشده:", e);
  process.exitCode = 1;
});
