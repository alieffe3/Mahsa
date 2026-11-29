// ============================================================
// Mahsa Server Auto Config Submitter (نسخه GitHub Actions)
// - هر بار که اجرا میشه تا 50 کانفیگ ثبت می‌کنه (workflow هر ساعت، دقیقه 34 صدا می‌زنه)
// - از منابع (SOURCES) کانفیگ می‌گیره؛ منابع می‌تونن لیست لینک (base64 یا متن) یا فایل sing-box JSON باشن
// - سهمیه روزانه: 300 vless, 200 ss, 200 trojan, 200 hy2, 100 vmess = 1000 (کمبود با vless پر میشه)
// - اسم (remark) رو با فرمت سخت‌گیرانه عوض می‌کنه
// - تست سلامت با Xray: هر کانفیگ از داخل یک inbound محلی به TEST_URL فرستاده میشه
//   و اگه تاخیر بیشتر از MAX_DELAY_MS باشه یا شکست بخوره، ناسالم حساب میشه
// - hy2: اگه Xray پشتیبانیش کنه با همون تست Xray سنجیده میشه، وگرنه فقط تست TCP
// - هویت هر کانفیگ = پروتکل + host + port + credential (بدون remark)
// - وضعیت در فایل state (داخل ریپو) نگه داشته میشه:
//   used: کانفیگ‌های ثبت‌شده (دائمی)
//   rejected: کانفیگ‌هایی که سرور با 400 رد کرده (دائمی)
// - ناسالم‌ها در فایل جدا (FAILED_FILE) نگه داشته میشن که workflow اون رو با actions/cache ذخیره می‌کنه،
//   تا commit ها کوچیک بمونن. هر ناسالم FAILED_TTL_MS دوباره امتحان میشه
// - تست‌ها موازی اجرا میشن (PARALLEL_TESTS) و تعدادشون در هر اجرا محدوده (MAX_TESTS_PER_RUN)
// ============================================================

import { connect } from "node:net";
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir, appendFile, mkdtemp, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileP = promisify(execFile);

const STATE_FILE = process.env.STATE_FILE || "state/mahsa-state.json";
const XRAY_BIN = process.env.XRAY_BIN || "bin/xray";
const ADS_URL = "t.me/uciranir";
const REMARK_PREFIX = "Telegram: @Uciranir";
const REQUIRED = { vless: 300, ss: 200, trojan: 200, hy2: 200, vmess: 100 };
const ORDER = ["vless", "ss", "trojan", "hy2", "vmess"];
const DAILY_TOTAL = 1000;
const CONFIGS_PER_RUN = 50;
const TEST_URL = "https://www.gstatic.com/generate_204";
const MAX_DELAY_MS = 1500;
const PARALLEL_TESTS = 8;
const MAX_TESTS_PER_RUN = 600;
const BASE_PORT = 10800;
const HEALTH_TIMEOUT_MS = 3000; // تست TCP برای hy2 وقتی Xray پشتیبانی نکنه
const FAILED_FILE = process.env.FAILED_FILE || "cache/mahsa-failed.json";
const FAILED_TTL_MS = 12 * 60 * 60 * 1000; // ناسالم‌ها 12 ساعت کنار گذاشته میشن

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
    // کلید failed از نسخه‌های قبلی عمداً خونده نمیشه
    return { used: s.used || [], rejected: s.rejected || [], progress: s.progress || {} };
  } catch {
    return { used: [], rejected: [], progress: {} };
  }
}

async function saveState(state, mem) {
  // فقط پیشرفت امروز نگه‌داری میشه
  const today = tehranDateKey();
  const progress = {};
  if (state.progress[today]) progress[today] = state.progress[today];

  const out = {
    used: [...mem.used],
    rejected: [...mem.rejected],
    progress
  };
  await mkdir(dirname(STATE_FILE), { recursive: true });
  await writeFile(STATE_FILE, JSON.stringify(out, null, 2) + "\n");
}

// ==== ناسالم‌ها (کش GitHub Actions) ====

// فقط ورودی‌های منقضی‌نشده برمی‌گردونه
async function loadFailed() {
  const map = new Map();
  try {
    const data = JSON.parse(await readFile(FAILED_FILE, "utf8"));
    const now = Date.now();
    for (const [hash, ts] of Object.entries(data)) {
      if (now - Number(ts) < FAILED_TTL_MS) map.set(hash, Number(ts));
    }
  } catch {}
  return map;
}

async function saveFailed(failed) {
  const now = Date.now();
  const out = {};
  for (const [hash, ts] of failed) {
    if (now - ts < FAILED_TTL_MS) out[hash] = ts;
  }
  await mkdir(dirname(FAILED_FILE), { recursive: true });
  await writeFile(FAILED_FILE, JSON.stringify(out) + "\n");
}

// ==== کار اصلی ====

async function main() {
  const sources = (process.env.SOURCES || "").split(",").map(s => s.trim()).filter(Boolean);
  if (sources.length === 0) throw new Error("SOURCES خالیه");

  const state = await loadState();
  const today = tehranDateKey();
  state.progress[today] ??= { vless: 0, ss: 0, trojan: 0, hy2: 0, vmess: 0, total: 0 };
  const progress = state.progress[today];

  const mem = {
    used: new Set(state.used),
    rejected: new Set(state.rejected),
    failed: await loadFailed()
  };

  const debug = {
    sources: [], submitErrors: [], healthErrors: [], delays: [],
    tests: 0, rejectedThisRun: 0, unhealthyThisRun: 0, hy2Mode: null
  };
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
        const text = await res.text();
        const rawLen = text.length;

        let lines;
        let format;
        const jsonUris = extractFromJson(text);
        if (jsonUris) {
          lines = jsonUris;
          format = "singbox";
        } else {
          lines = maybeDecodeBase64(text).split(/\r?\n/).map(l => l.trim()).filter(Boolean);
          format = "text";
        }

        let lineCount = 0;
        let parsed = 0;
        for (const line of lines) {
          lineCount++;
          const proto = detectProtocol(line);
          if (proto) {
            pools[proto].push(line);
            parsed++;
          }
        }
        debug.sources.push({ src, status: res.status, rawLen, format, lineCount, parsed });
      } catch (e) {
        debug.sources.push({ src, error: String(e) });
      }
    }
    for (const p in pools) pools[p] = shuffle(pools[p]);
    debug.poolCounts = Object.fromEntries(Object.entries(pools).map(([k, v]) => [k, v.length]));

    // 2) بررسی پشتیبانی hy2 در Xray (یک بار در شروع اجرا)
    const hy2Xray = await detectHy2Support(debug);
    debug.hy2Mode = hy2Xray ? "xray" : "tcp";

    const cursors = { vless: 0, ss: 0, trojan: 0, hy2: 0, vmess: 0 };
    const seenNow = new Set();

    // کاندیدی که نباید امتحان بشه: قبلاً ثبت‌شده، ردشده، یا داخل همین اجرا دیده‌شده
    function isSkipped(hash) {
      if (seenNow.has(hash) || mem.used.has(hash) || mem.rejected.has(hash)) return true;
      const ts = mem.failed.get(hash);
      return ts !== undefined && Date.now() - ts < FAILED_TTL_MS;
    }

    // یکی کاندید بده که امتحان نشده باشه
    function nextCandidate(proto) {
      while (cursors[proto] < pools[proto].length) {
        const rawUrl = pools[proto][cursors[proto]++];
        const hash = sha256(identityOf(rawUrl, proto));
        if (isSkipped(hash)) continue;
        seenNow.add(hash);
        return { rawUrl, hash, proto };
      }
      return null;
    }

    // یک دسته‌ی کاندید بگیر، به‌صورت round-robin بین پروتکل‌های باز
    function takeBatch(protos, n) {
      const batch = [];
      let progressed = true;
      while (batch.length < n && progressed) {
        progressed = false;
        for (const proto of protos) {
          if (batch.length >= n) break;
          const c = nextCandidate(proto);
          if (c) {
            batch.push(c);
            progressed = true;
          }
        }
      }
      return batch;
    }

    // تست سلامت یک کاندید
    async function checkCandidate({ rawUrl, proto }, port) {
      const remarked = setRemark(rawUrl, REMARK_PREFIX);
      let healthy = false;
      let reason = null;

      if (proto === "hy2" && !hy2Xray) {
        const hp = parseHostPort(rawUrl, "hy2");
        if (!hp) {
          reason = "parseHostPort failed";
        } else {
          const r = await isHealthy(hp.host, hp.port);
          healthy = r.healthy;
          reason = r.reason;
        }
      } else {
        const outbound = parseToOutbound(rawUrl, proto);
        if (!outbound) {
          reason = "xray parse failed";
        } else {
          const ms = await realDelay(outbound, port);
          healthy = ms !== null;
          reason = healthy ? null : `no 204 within ${MAX_DELAY_MS}ms`;
          if (healthy && debug.delays.length < 10) debug.delays.push({ proto, ms });
        }
      }

      if (!healthy && debug.healthErrors.length < 5) {
        debug.healthErrors.push({ proto, reason, url: rawUrl.slice(0, 60) });
      }
      return { healthy, remarked };
    }

    // 3) حلقه‌ی اصلی: دسته‌های موازی تست و ثبت تا رسیدن به سقف اجرا
    let testsLeft = MAX_TESTS_PER_RUN;
    let submittedThisRun = 0;

    while (submittedThisRun < CONFIGS_PER_RUN && progress.total < DAILY_TOTAL && testsLeft > 0) {
      const open = ORDER.filter(p => progress[p] < REQUIRED[p]);
      if (open.length === 0) break;

      const batch = takeBatch(open, Math.min(PARALLEL_TESTS, testsLeft));
      if (batch.length === 0) break; // دیگه کاندیدی نمونده

      testsLeft -= batch.length;
      debug.tests += batch.length;

      const results = await Promise.all(
        batch.map((c, i) => checkCandidate(c, BASE_PORT + i))
      );

      for (let i = 0; i < batch.length; i++) {
        if (!results[i].healthy) {
          debug.unhealthyThisRun++;
          mem.failed.set(batch[i].hash, Date.now());
        }
      }

      // ثبت به ترتیب کاندیدها
      for (let i = 0; i < batch.length; i++) {
        if (submittedThisRun >= CONFIGS_PER_RUN || progress.total >= DAILY_TOTAL) break;
        const { proto, hash } = batch[i];
        const r = results[i];
        if (!r.healthy) continue;
        if (progress[proto] >= REQUIRED[proto]) continue;

        const submitResult = await submitConfig(r.remarked);
        if (submitResult.ok) {
          mem.used.add(hash);
          progress[proto]++;
          progress.total++;
          submittedThisRun++;
          submissions.push(proto);
        } else {
          // 400 یعنی سرور دائماً رد کرده؛ بقیه‌ی خطاها (شبکه، 5xx) در اجرای بعدی دوباره امتحان میشن
          if (submitResult.status === 400) {
            mem.rejected.add(hash);
            debug.rejectedThisRun++;
          }
          if (debug.submitErrors.length < 5) {
            debug.submitErrors.push({ proto, status: submitResult.status, body: submitResult.body });
          }
        }
      }

      // بعد از هر دسته ذخیره کن
      await saveState(state, mem);
      await saveFailed(mem.failed);
    }

    message = submissions.length > 0
      ? `ثبت شد: ${submissions.length} کانفیگ (${submissions.join(", ")}) — امروز: ${progress.total}/${DAILY_TOTAL}`
      : `هیچ کاندید سالمی برای ثبت پیدا نشد — امروز: ${progress.total}/${DAILY_TOTAL}`;
  } finally {
    // حتی اگر خطایی وسط کار پیش بیاد، وضعیت ذخیره بشه
    await saveState(state, mem);
    await saveFailed(mem.failed);
    const full = `${message ?? "اجرا با خطا تموم شد"}\n${JSON.stringify(progress)}\n\nDEBUG:\n${JSON.stringify(debug, null, 2)}`;
    console.log(full);
    if (process.env.GITHUB_STEP_SUMMARY) {
      await appendFile(process.env.GITHUB_STEP_SUMMARY, "```\n" + (message ?? "error") + "\n```\n");
    }
  }
}

// ==== منابع sing-box (JSON) ====

// اگه متن JSON باشه و outbounds داشته باشه، لیست URI برمی‌گردونه؛ وگرنه null
function extractFromJson(text) {
  const trimmed = text.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;

  let data;
  try {
    data = JSON.parse(trimmed);
  } catch {
    return null;
  }

  const outboundLists = [];
  if (Array.isArray(data)) {
    // یا آرایه‌ای از کانفیگ‌ها، یا خود outboundها
    if (data.some(x => x && x.server && x.type)) outboundLists.push(data);
    else for (const c of data) if (c && Array.isArray(c.outbounds)) outboundLists.push(c.outbounds);
  } else if (data && Array.isArray(data.outbounds)) {
    outboundLists.push(data.outbounds);
  }
  if (outboundLists.length === 0) return null;

  const uris = [];
  for (const list of outboundLists) {
    for (const o of list) {
      const uri = singboxOutboundToUri(o);
      if (uri) uris.push(uri);
    }
  }
  return uris;
}

// تبدیل یک outbound sing-box به لینک استاندارد؛ برای selector/urltest/direct و موارد ناشناخته null
function singboxOutboundToUri(o) {
  try {
    if (!o || !o.server || !o.server_port) return null;

    const tag = encodeURIComponent(o.tag || "");
    const host = o.server.includes(":") && !o.server.startsWith("[") ? `[${o.server}]` : o.server;
    const port = o.server_port;
    const tls = o.tls || {};
    const reality = tls.reality || {};
    const tr = o.transport || {};
    const net = tr.type || "tcp";
    const hostHeader = (tr.headers && tr.headers.Host) || "";
    const path = net === "grpc" ? (tr.service_name || "") : (tr.path || "");
    const sni = tls.server_name || "";
    const alpn = Array.isArray(tls.alpn) ? tls.alpn.join(",") : "";
    const fp = (tls.utls && tls.utls.enabled && tls.utls.fingerprint) || "";

    switch (o.type) {
      case "shadowsocks": {
        if (!o.method || !o.password) return null;
        return `ss://${btoaUnicode(`${o.method}:${o.password}`)}@${host}:${port}#${tag}`;
      }
      case "vmess": {
        if (!o.uuid) return null;
        const json = {
          v: "2",
          ps: o.tag || "",
          add: o.server,
          port: String(port),
          id: o.uuid,
          aid: String(o.alter_id || 0),
          scy: o.security || "auto",
          net: net === "http" ? "h2" : net,
          type: "none",
          host: hostHeader,
          path,
          tls: tls.enabled ? "tls" : "",
          sni,
          alpn,
          fp
        };
        return "vmess://" + btoaUnicode(JSON.stringify(json));
      }
      case "vless": {
        if (!o.uuid) return null;
        const params = new URLSearchParams();
        params.set("encryption", "none");
        params.set("type", net);
        if (reality.enabled) {
          params.set("security", "reality");
          params.set("pbk", reality.public_key || "");
          params.set("sid", reality.short_id || "");
        } else if (tls.enabled) {
          params.set("security", "tls");
        } else {
          params.set("security", "none");
        }
        if (sni) params.set("sni", sni);
        if (fp) params.set("fp", fp);
        if (alpn) params.set("alpn", alpn);
        if (o.flow) params.set("flow", o.flow);
        if (hostHeader) params.set("host", hostHeader);
        if (path) params.set(net === "grpc" ? "serviceName" : "path", path);
        if (tls.insecure) params.set("allowInsecure", "1");
        return `vless://${o.uuid}@${host}:${port}?${params}#${tag}`;
      }
      case "trojan": {
        if (!o.password) return null;
        const params = new URLSearchParams();
        params.set("security", "tls");
        if (sni) params.set("sni", sni);
        params.set("type", net);
        if (hostHeader) params.set("host", hostHeader);
        if (path) params.set("path", path);
        if (fp) params.set("fp", fp);
        if (tls.insecure) params.set("allowInsecure", "1");
        return `trojan://${encodeURIComponent(o.password)}@${host}:${port}?${params}#${tag}`;
      }
      case "hysteria2": {
        if (!o.password) return null;
        const params = new URLSearchParams();
        if (sni) params.set("sni", sni);
        if (tls.insecure) params.set("insecure", "1");
        if (o.obfs) {
          params.set("obfs", o.obfs.type || "salamander");
          params.set("obfs-password", o.obfs.password || "");
        }
        return `hysteria2://${encodeURIComponent(o.password)}@${host}:${port}?${params}#${tag}`;
      }
      default:
        return null;
    }
  } catch (e) {
    return null;
  }
}

// ==== Xray: تست تاخیر واقعی ====

// یک کانفیگ Xray با inbound محلی SOCKS می‌سازه
function makeConfig(outbound, port) {
  return {
    log: { loglevel: "none" },
    inbounds: [{ listen: "127.0.0.1", port, protocol: "socks", settings: { auth: "noauth", udp: false } }],
    outbounds: [outbound]
  };
}

// Xray رو اجرا می‌کنه، درخواست به TEST_URL رو از داخلش می‌فرسته و تاخیر رو برمی‌گردونه (ms) یا null
async function realDelay(outbound, port) {
  const dir = await mkdtemp(join(tmpdir(), "xray-"));
  const file = join(dir, "config.json");
  let proc = null;
  try {
    await writeFile(file, JSON.stringify(makeConfig(outbound, port)));
    proc = spawn(XRAY_BIN, ["run", "-c", file], { stdio: "ignore" });
    proc.on("error", () => {});
    const exited = new Promise(resolve => proc.once("exit", resolve));

    if (!(await waitForPort(port))) return null;

    const { stdout } = await execFileP("curl", [
      "-s", "-o", "/dev/null",
      "-w", "%{http_code} %{time_total}",
      "--max-time", "3",
      "-x", `socks5h://127.0.0.1:${port}`,
      TEST_URL
    ]).catch(e => ({ stdout: e.stdout || "" }));

    const [code, t] = String(stdout).trim().split(" ");
    const ms = Math.round(parseFloat(t) * 1000);
    proc.kill();
    await Promise.race([exited, sleep(2000)]);
    return code === "204" && ms <= MAX_DELAY_MS ? ms : null;
  } finally {
    if (proc && proc.exitCode === null && proc.signalCode === null) {
      proc.kill();
      await Promise.race([new Promise(r => proc.once("exit", r)), sleep(2000)]);
    }
    await rm(dir, { recursive: true, force: true });
  }
}

// بررسی می‌کنه Xray کانفیگ hysteria2 رو قبول می‌کنه یا نه؛ خروجی کامل خطا توی debug ذخیره میشه
async function detectHy2Support(debug) {
  const outbound = buildHy2Outbound({ password: "probe", host: "127.0.0.1", port: 443, sni: "", insecure: false });
  const dir = await mkdtemp(join(tmpdir(), "xray-probe-"));
  const file = join(dir, "probe.json");
  try {
    await writeFile(file, JSON.stringify(makeConfig(outbound, 10799)));
    const { stdout, stderr } = await execFileP(XRAY_BIN, ["run", "-test", "-c", file]);
    debug.hy2Probe = `OK\nSTDOUT:\n${stdout}\nSTDERR:\n${stderr}`.slice(0, 1500);
    return true;
  } catch (e) {
    debug.hy2Probe = `FAILED (code ${e.code})\nSTDOUT:\n${String(e.stdout || "")}\nSTDERR:\n${String(e.stderr || "")}`.slice(0, 1500);
    return false;
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function waitForPort(port, timeoutMs = 3000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await portOpen(port)) return true;
    await sleep(100);
  }
  return false;
}

function portOpen(port) {
  return new Promise(resolve => {
    const s = connect({ host: "127.0.0.1", port });
    s.once("connect", () => { s.destroy(); resolve(true); });
    s.once("error", () => { s.destroy(); resolve(false); });
  });
}

// ==== تبدیل URL کانفیگ به outbound ی Xray ====

function parseToOutbound(url, proto) {
  try {
    if (proto === "vmess") return parseVmess(url);
    if (proto === "ss") return parseSSOutbound(url);

    const u = new URL(url);
    const host = u.hostname.replace(/^\[|\]$/g, "");
    const port = Number(u.port);
    const q = u.searchParams;
    const secret = decodeURIComponent(u.username);

    if (proto === "vless") {
      return {
        protocol: "vless",
        settings: {
          vnext: [{ address: host, port, users: [{ id: secret, encryption: "none", flow: q.get("flow") || undefined }] }]
        },
        streamSettings: buildStream(streamParamsFromQuery(q, host, "none"))
      };
    }
    if (proto === "trojan") {
      return {
        protocol: "trojan",
        settings: { servers: [{ address: host, port, password: secret }] },
        streamSettings: buildStream(streamParamsFromQuery(q, host, "tls"))
      };
    }
    if (proto === "hy2") {
      const insecure = q.get("insecure");
      return buildHy2Outbound({
        password: secret,
        host,
        port,
        sni: q.get("sni"),
        insecure: insecure === "1" || insecure === "true"
      });
    }
  } catch (e) {
    return null;
  }
  return null;
}

function streamParamsFromQuery(q, address, defaultSecurity) {
  const insecure = q.get("allowInsecure") || q.get("insecure");
  return {
    address,
    type: q.get("type"),
    security: q.get("security") || defaultSecurity,
    sni: q.get("sni"),
    host: q.get("host"),
    path: q.get("path"),
    fp: q.get("fp"),
    alpn: q.get("alpn"),
    pbk: q.get("pbk"),
    sid: q.get("sid"),
    spx: q.get("spx"),
    serviceName: q.get("serviceName"),
    allowInsecure: insecure === "1" || insecure === "true"
  };
}

function parseVmess(url) {
  const j = JSON.parse(atobUnicode(url.slice("vmess://".length)));
  const address = j.add;
  return {
    protocol: "vmess",
    settings: {
      vnext: [{
        address,
        port: Number(j.port),
        users: [{ id: j.id, alterId: Number(j.aid) || 0, security: j.scy || "auto" }]
      }]
    },
    streamSettings: buildStream({
      address,
      type: j.net,
      security: j.tls,
      sni: j.sni,
      host: j.host,
      path: j.path,
      alpn: j.alpn,
      fp: j.fp
    })
  };
}

function parseSSOutbound(url) {
  const body = url.slice("ss://".length).split("#")[0].split("?")[0];
  let method, password, hp;
  const at = body.lastIndexOf("@");
  if (at >= 0) {
    // فرمت SIP002: base64(method:pass)@host:port  یا  method:pass@host:port
    let userinfo = body.slice(0, at);
    if (!userinfo.includes(":")) userinfo = atobUnicode(userinfo);
    const i = userinfo.indexOf(":");
    method = userinfo.slice(0, i);
    password = decodeURIComponent(userinfo.slice(i + 1));
    hp = body.slice(at + 1);
  } else {
    // فرمت قدیمی: base64(method:pass@host:port)
    const decoded = atobUnicode(body);
    const at2 = decoded.lastIndexOf("@");
    const userinfo = decoded.slice(0, at2);
    const i = userinfo.indexOf(":");
    method = userinfo.slice(0, i);
    password = userinfo.slice(i + 1);
    hp = decoded.slice(at2 + 1);
  }
  const { host, port } = splitHostPort(hp);
  return {
    protocol: "shadowsocks",
    settings: { servers: [{ address: host, port, method, password }] }
  };
}

// هویت کانفیگ: پروتکل + host + port + credential (UUID یا پسورد)، بدون اسم (remark)
// چون سرور کانفیگی رو که credential ش قبلاً ثبت شده، حتی با اسم متفاوت رد می‌کنه
function identityOf(url, proto) {
  try {
    if (proto === "vmess") {
      const j = JSON.parse(atobUnicode(url.slice("vmess://".length)));
      return `vmess|${j.add}|${Number(j.port)}|${j.id}`;
    }
    if (proto === "ss") {
      const s = parseSSOutbound(url).settings.servers[0];
      return `ss|${s.address}|${s.port}|${s.method}|${s.password}`;
    }
    const u = new URL(url);
    const cred = decodeURIComponent(u.username);
    return `${proto}|${u.hostname}|${u.port}|${cred}`;
  } catch (e) {
    // اگه پارس نشد، کل URL بدون اسم رو هویت در نظر می‌گیریم
    return `${proto}|raw|${url.replace(/#.*$/s, "")}`;
  }
}

// تنظیمات transport و security برای Xray
function buildStream(p) {
  const NETWORK_MAP = {
    tcp: "tcp", raw: "tcp", ws: "ws", grpc: "grpc", h2: "http", http: "http",
    httpupgrade: "httpupgrade", xhttp: "xhttp", splithttp: "xhttp"
  };
  const network = NETWORK_MAP[(p.type || "tcp").toLowerCase()];
  if (!network) throw new Error("unsupported network: " + p.type);

  const stream = { network };
  const security = (p.security || "none").toLowerCase();

  if (security === "tls") {
    stream.security = "tls";
    stream.tlsSettings = {
      serverName: p.sni || p.host || p.address,
      allowInsecure: p.allowInsecure === true,
      alpn: p.alpn ? p.alpn.split(",") : undefined,
      fingerprint: p.fp || undefined
    };
  } else if (security === "reality") {
    stream.security = "reality";
    stream.realitySettings = {
      serverName: p.sni || p.address,
      publicKey: p.pbk,
      shortId: p.sid || "",
      spiderX: p.spx || "/",
      fingerprint: p.fp || "chrome"
    };
  }

  if (network === "ws") {
    stream.wsSettings = { path: p.path || "/", headers: p.host ? { Host: p.host } : undefined };
  } else if (network === "grpc") {
    stream.grpcSettings = { serviceName: p.serviceName || "" };
  } else if (network === "httpupgrade") {
    stream.httpupgradeSettings = { path: p.path || "/", host: p.host || "" };
  } else if (network === "http") {
    stream.httpSettings = { path: p.path || "/", host: p.host ? [p.host] : [] };
  } else if (network === "xhttp") {
    stream.xhttpSettings = { path: p.path || "/", host: p.host || "" };
  }
  return stream;
}

// outbound برای hysteria2 (Xray با پروتکل hysteria نسخه 2)
// اگه probe شکست بخوره، باید schema این بخش رو با داکیومنت نسخه‌ی Xray که pin شده چک کرد
function buildHy2Outbound({ password, host, port, sni, insecure }) {
  return {
    protocol: "hysteria",
    settings: { version: 2, address: host, port },
    streamSettings: {
      network: "hysteria",
      security: "tls",
      tlsSettings: {
        serverName: sni || host,
        allowInsecure: insecure,
        alpn: ["h3"]
      },
      hysteriaSettings: { version: 2, auth: password }
    }
  };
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

// ==== استخراج host:port برای تست TCP (hy2 وقتی Xray پشتیبانی نکنه) ====

function parseHostPort(url, proto) {
  try {
    if (proto === "vmess") {
      const json = JSON.parse(atobUnicode(url.slice("vmess://".length)));
      return { host: json.add, port: parseInt(json.port, 10) };
    }
    if (proto === "ss") {
      return parseSS(url);
    }
    // vless / trojan / hy2: proto://userinfo@host:port?query#frag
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
    const afterAt = withoutProto.slice(atIdx + 1).split("?")[0];
    return splitHostPort(afterAt);
  }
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

// ==== تست TCP (فقط برای hy2 در حالت fallback) ====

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

// ==== کمکی‌ها ====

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

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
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
