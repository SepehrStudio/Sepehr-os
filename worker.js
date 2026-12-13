const RATE_LIMIT = 30;
const RATE_WINDOW_MS = 60_000;
const RATE_BAN_TTL_SECONDS = 24 * 60 * 60;
const EVENT_TTL_SECONDS = 60 * 60 * 24 * 7;
const MAX_BODY_BYTES = 16_384;
const AUTO_BLOCK_THRESHOLD = 5;
const AUTO_BLOCK_WINDOW_MS = 10 * 60_000;
const AUTO_BLOCK_TTL_SECONDS = 60 * 60;
const MAX_EVENTS = 200;
const MAX_RULES = 100;
const suspiciousPatterns = [
  "/.env", "/.git/", "/wp-admin", "/wp-login", "/phpmyadmin",
  "/adminer", "/config.php", "/xmlrpc.php", "/.well-known/security.txt"
];
const rateMap = new Map();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=UTF-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extraHeaders
    }
  });
}
function getIP(request) {
  // Cloudflare sets this at its edge; do not trust user-supplied X-Forwarded-For.
  return request.headers.get("CF-Connecting-IP") || "unknown";
}
function getCountry(request) { return request.headers.get("CF-IPCountry") || "XX"; }
function getNetwork(request) {
  const cf = request.cf || {};
  return { asn: cf.asn || null, organization: cf.asOrganization || null, colo: cf.colo || null };
}
function normalizePath(path) {
  try { return decodeURIComponent(path).toLowerCase(); }
  catch { return String(path).toLowerCase(); }
}
function isSuspicious(path) {
  const normalized = normalizePath(path);
  return suspiciousPatterns.some(pattern => normalized.includes(pattern));
}
function validIPv4(ip) {
  const parts = ip.split(".");
  return parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255 &&
    (part === "0" || !part.startsWith("0"))
  );
}
function validIPv6(ip) {
  if (!ip.includes(":") || !/^[0-9a-fA-F:]+$/.test(ip) || ip.includes(":::")) return false;
  const halves = ip.split("::");
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const parts = [...left, ...right];
  if (parts.some(part => part.length > 4 || !/^[0-9a-fA-F]{1,4}$/.test(part))) return false;
  return halves.length === 2 ? parts.length < 8 : parts.length === 8;
}
function validIP(ip) {
  return typeof ip === "string" && ip.length <= 45 && ip.trim() === ip &&
    (ip.includes(".") ? validIPv4(ip) : validIPv6(ip));
}
function constantTimeEqual(a, b) {
  const left = new TextEncoder().encode(String(a));
  const right = new TextEncoder().encode(String(b));
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}
async function adminOK(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const stored = env.SECURITY_KV ? await env.SECURITY_KV.get("config:admin_token") : null;
  const expected = stored || env.ADMIN_TOKEN || "Sepehr.9094.m";
  return Boolean(expected && constantTimeEqual(token, expected));
}
async function bodyJSON(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  const raw = await request.text();
  if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  return JSON.parse(raw);
}
function requireKV(env) {
  if (!env.SECURITY_KV) throw new Error("SECURITY_KV is not configured.");
}
async function kvGet(env, key) { return env.SECURITY_KV ? env.SECURITY_KV.get(key) : null; }
async function kvPut(env, key, value, options) {
  requireKV(env); return env.SECURITY_KV.put(key, value, options);
}
async function kvDelete(env, key) { requireKV(env); return env.SECURITY_KV.delete(key); }
async function listKeys(env, prefix, max = 1000) {
  if (!env.SECURITY_KV) return [];
  let cursor; const output = [];
  do {
    const page = await env.SECURITY_KV.list({ prefix, limit: 100, ...(cursor ? { cursor } : {}) });
    output.push(...page.keys);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && output.length < max);
  return output.slice(0, max);
}
async function saveEvent(env, event) {
  if (!env.SECURITY_KV) return;
  const now = event.time || Date.now();
  const id = `${now}-${crypto.randomUUID()}`;
  const record = {
    time: now, method: "GET", status: "OK", country: "XX",
    ip: "unknown", suspicious: false, vpn: "unknown", ...event
  };
  await kvPut(env, `event:${id}`, JSON.stringify(record), { expirationTtl: EVENT_TTL_SECONDS });
  const day = new Date(now).toISOString().slice(0, 10);
  const statKey = `stat:requests:${day}`;
  const current = Number(await kvGet(env, statKey) || 0);
  await kvPut(env, statKey, String(current + 1), { expirationTtl: EVENT_TTL_SECONDS });
}
async function getEvents(env, max = MAX_EVENTS) {
  const keys = await listKeys(env, "event:", max);
  const rows = await Promise.all(keys.map(async key => {
    try { const value = await kvGet(env, key.name); return value ? JSON.parse(value) : null; }
    catch { return null; }
  }));
  return rows.filter(Boolean).sort((a, b) => (b.time || 0) - (a.time || 0)).slice(0, max);
}
async function listIPs(env, prefix) {
  return (await listKeys(env, prefix, 2000)).map(key => key.name.slice(prefix.length));
}
async function isBlocked(env, ip) {
  return ip !== "unknown" && (await kvGet(env, `block:${ip}`)) === "1";
}
async function isWhitelisted(env, ip) {
  return ip !== "unknown" && (await kvGet(env, `allow:${ip}`)) === "1";
}
async function blockIP(env, ip, ttlSeconds) {
  if (!validIP(ip)) throw new Error("Invalid IP");
  await kvPut(env, `block:${ip}`, "1", ttlSeconds ? { expirationTtl: ttlSeconds } : {});
}
async function unblockIP(env, ip) {
  if (!validIP(ip)) throw new Error("Invalid IP");
  await kvDelete(env, `block:${ip}`);
}
async function setWhitelist(env, ip, enabled) {
  if (!validIP(ip)) throw new Error("Invalid IP");
  if (enabled) {
    await kvPut(env, `allow:${ip}`, "1");
    await kvDelete(env, `block:${ip}`);
  } else await kvDelete(env, `allow:${ip}`);
}
async function countRate(env, ip) {
  const now = Date.now();
  if (!env.SECURITY_KV) {
    const entry = rateMap.get(ip);
    if (!entry || now - entry.start >= RATE_WINDOW_MS) {
      rateMap.set(ip, { start: now, count: 1 }); return 1;
    }
    entry.count += 1; return entry.count;
  }
  const window = Math.floor(now / RATE_WINDOW_MS);
  const key = `rate:${window}:${encodeURIComponent(ip)}`;
  const count = Number(await kvGet(env, key) || 0) + 1;
  await kvPut(env, key, String(count), { expirationTtl: 120 });
  return count;
}
async function suspiciousEvent(env, event) {
  await saveEvent(env, { ...event, suspicious: true });
  if (!env.SECURITY_KV || !event.ip || event.ip === "unknown") return;
  if (await isWhitelisted(env, event.ip)) return;
  const key = `suscount:${event.ip}`;
  const now = Date.now();
  let state = { start: now, count: 0 };
  try { state = JSON.parse(await kvGet(env, key) || "null") || state; } catch {}
  if (now - state.start > AUTO_BLOCK_WINDOW_MS) state = { start: now, count: 0 };
  state.count += 1;
  await kvPut(env, key, JSON.stringify(state), { expirationTtl: 900 });
  if (state.count >= AUTO_BLOCK_THRESHOLD) {
    await blockIP(env, event.ip, AUTO_BLOCK_TTL_SECONDS);
    await saveEvent(env, { ...event, time: now, status: "AUTO_BLOCKED", suspicious: true });
  }
}
function calculateRisk(events) {
  let score = 0;
  for (const event of events) {
    if (event.suspicious) score += 25;
    if (String(event.status).includes("BLOCK")) score += 20;
    if (String(event.status).includes("RATE")) score += 15;
    if (event.honeypot) score += 15;
  }
  return Math.min(100, score);
}
function safeJSON(value, fallback) {
  try { return JSON.parse(value || ""); } catch { return fallback; }
}
async function readRules(env) { return safeJSON(await kvGet(env, "config:rules"), []); }
async function readLockdown(env) { return (await kvGet(env, "config:lockdown")) === "1"; }
async function recordAdminLogin(env, request, ip, country) {
  if (!env.SECURITY_KV || ip === "unknown") return;
  const key = `admin:last:${ip}`;
  const previous = Number(await kvGet(env, key) || 0);
  const now = Date.now();
  if (now - previous < 300_000) return;
  const history = safeJSON(await kvGet(env, "admin:logins"), []);
  history.unshift({ time: now, ip, country, status: "SUCCESS" });
  await kvPut(env, "admin:logins", JSON.stringify(history.slice(0, 100)), { expirationTtl: EVENT_TTL_SECONDS });
  await kvPut(env, key, String(now), { expirationTtl: EVENT_TTL_SECONDS });
}
function classifyDevice(userAgent = "") {
  if (/bot|crawler|spider|preview/i.test(userAgent)) return "bot";
  if (/ipad|tablet/i.test(userAgent)) return "tablet";
  if (/mobile|android|iphone/i.test(userAgent)) return "mobile";
  return "desktop";
}
async function buildStats(env) {
  const events = await getEvents(env);
  const blockedIPs = await listIPs(env, "block:");
  const whitelistedIPs = await listIPs(env, "allow:");
  const countryCounts = {};
  const devices = { mobile: 0, desktop: 0, tablet: 0, bot: 0 };
  const perIP = new Map();
  for (const event of events) {
    if (event.country) countryCounts[event.country] = (countryCounts[event.country] || 0) + 1;
    devices[classifyDevice(event.ua || "")] += 1;
    if (event.ip && event.ip !== "unknown") {
      if (!perIP.has(event.ip)) perIP.set(event.ip, []);
      perIP.get(event.ip).push(event);
    }
  }
  const suspicious = events.filter(event => event.suspicious).length;
  const risks = {};
  for (const [ip, rows] of perIP) risks[ip] = calculateRisk(rows);
  let requests = 0; const traffic = [];
  for (let offset = 6; offset >= 0; offset--) {
    const date = new Date(Date.now() - offset * 86_400_000).toISOString().slice(0, 10);
    const count = Number(await kvGet(env, `stat:requests:${date}`) || 0);
    requests += count; traffic.push({ date, visits: count });
  }
  const rules = await readRules(env);
  const lockdown = await readLockdown(env);
  const loginHistory = safeJSON(await kvGet(env, "admin:logins"), []);
  const countryBreakdown = Object.entries(countryCounts)
    .map(([country, count]) => ({ country, count })).sort((a, b) => b.count - a.count);
  const highRisk = Object.entries(risks).filter(([, risk]) => risk >= 50).length;
  const securityScore = Math.max(0, 100 - Math.min(90, suspicious * 5 + blockedIPs.length * 2 + highRisk * 4));
  const notifications = [];
  if (suspicious) notifications.push(`${suspicious} رویداد مشکوک نیازمند بررسی است.`);
  if (highRisk) notifications.push(`${highRisk} IP با ریسک بالا شناسایی شد.`);
  if (lockdown) notifications.push("حالت Emergency Lockdown فعال است.");
  return {
    requests, countries: Object.keys(countryCounts).length,
    countryCodes: Object.keys(countryCounts).slice(0, 20), countryBreakdown,
    suspicious, blocked: blockedIPs.length, blockedIPs, whitelistedIPs, events, traffic,
    securityScore, health: { kv: Boolean(env.SECURITY_KV), assets: Boolean(env.ASSETS) },
    aiSummary: suspicious
      ? `${suspicious} رویداد مشکوک در داده‌های اخیر دیده شد؛ ${highRisk} IP ریسک بالا دارند.`
      : "در داده‌های اخیر الگوی مشکوک شناخته‌شده‌ای دیده نشد.",
    ipRisk: risks,
    ipReputation: Object.entries(risks).map(([ip, risk]) => ({ ip, risk })).sort((a, b) => b.risk - a.risk),
    devices, sessions: new Set(events.map(event => event.ip).filter(Boolean)).size,
    rules, lockdown, honeypot: events.filter(event => event.honeypot).length,
    loginHistory, notifications,
    rateLimit: { requests: RATE_LIMIT, windowSeconds: 60, banHours: 24 },
    vpnDetection: "unavailable_without_ip_intelligence"
  };
}

function dashboardHTML() {
return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SepehrSky Security</title>
<style>
:root{color-scheme:dark;font-family:Tahoma,Arial,sans-serif;--bg:#080f1c;--panel:#111d30;--panel2:#172740;--line:#263c59;--text:#edf5ff;--muted:#91a8c4;--blue:#5ca9ff;--cyan:#5ce1dc;--red:#ff647c;--green:#4bd6a0}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -10%,#173b64 0,transparent 38%),var(--bg);color:var(--text);min-height:100vh}
header{height:76px;padding:0 4%;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:#0b1728e8;position:sticky;top:0;z-index:5;backdrop-filter:blur(16px)}
.brand{display:flex;align-items:center;gap:12px}.logo{width:42px;height:42px;border-radius:14px;background:linear-gradient(145deg,#287bc1,#163c70);display:grid;place-items:center;font-size:23px;box-shadow:0 8px 25px #1266aa55}h1{font-size:19px;margin:0}.sub{font-size:11px;color:var(--muted);margin-top:4px}
main{max-width:1450px;margin:auto;padding:22px 4% 50px}.topline{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}.topline h2{margin:0;font-size:20px}.muted{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px}.metric,.panel,.login{background:linear-gradient(145deg,#14243aee,#101b2dee);border:1px solid var(--line);border-radius:18px;padding:17px;box-shadow:0 12px 35px #0002}
.metric{min-height:112px}.metric span{font-size:12px;color:var(--muted)}.num{font-size:28px;font-weight:800;margin-top:12px;letter-spacing:-1px}.panel{margin-top:15px}.panel h3{font-size:15px;margin:0 0 15px;display:flex;align-items:center;gap:8px}.panel h3 small{font-size:10px;color:var(--muted);font-weight:normal}
.two{display:grid;grid-template-columns:1fr 1fr;gap:15px}.bar{height:7px;background:#263a54;border-radius:8px;overflow:hidden;margin-top:12px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--cyan),var(--blue));border-radius:8px}
input,select{width:100%;padding:11px 12px;border:1px solid #314966;border-radius:11px;background:#0a1627;color:white;margin:5px 0;font:inherit;font-size:13px;outline:none}input:focus,select:focus{border-color:var(--blue);box-shadow:0 0 0 3px #4e9be522}
button{border:1px solid transparent;border-radius:11px;padding:10px 14px;margin:3px;background:linear-gradient(135deg,#287ec0,#205b94);color:white;font-weight:bold;font-family:inherit;font-size:12px;cursor:pointer;transition:.18s}button:hover{filter:brightness(1.15);transform:translateY(-1px)}button.red{background:#812f43;border-color:#a4475a}button.green{background:#17664e;border-color:#268565}button.ghost{background:#1a2b42;border-color:#304762}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.row>*{flex:1;min-width:120px}.tablewrap{overflow:auto}table{width:100%;min-width:620px;border-collapse:collapse;font-size:12px}td,th{text-align:right;padding:12px 10px;border-bottom:1px solid #263950}th{color:#8eabc9;font-weight:600}tbody tr:hover{background:#ffffff08}
.pill{display:inline-block;padding:5px 9px;border-radius:30px;background:#203d5c;color:#b9d9f7;font-size:10px}.ok{color:var(--green)}.bad{color:var(--red)}
.map{height:180px;border-radius:14px;background:#0b1b2c;overflow:hidden;border:1px solid var(--line)}.map canvas{width:100%;height:100%}
.terminal{height:170px;overflow:auto;background:#050c15;border:1px solid #20354c;border-radius:12px;padding:12px;font:11px monospace;color:#70ddb0;direction:ltr;text-align:left}
.list{display:grid;gap:8px}.item{padding:10px 12px;border:1px solid #263b55;background:#0e1a2b;border-radius:11px;font-size:12px;display:flex;justify-content:space-between;gap:10px;align-items:center}
.hidden{display:none!important}.dangerbox{border-color:#74364a}.login{max-width:420px;margin:8vh auto;padding:26px}.login h2{margin-top:0;font-size:18px}#toast{position:fixed;bottom:18px;left:18px;background:#1a3552;border:1px solid #41678c;padding:13px 18px;border-radius:12px;display:none;z-index:10;box-shadow:0 10px 30px #0008;font-size:13px}
.tabs{display:flex;gap:7px;overflow:auto;margin:15px 0 4px;padding-bottom:5px}.tabs button{white-space:nowrap;background:#14253b;border-color:#2b405b}.tabs button.active{background:#216ba7;border-color:#5ba7e7}
.section{scroll-margin-top:90px}.note{border-right:3px solid #d59d48;background:#392f1c55;padding:10px 12px;border-radius:8px;color:#e8c98f;font-size:11px;line-height:1.9}
@media(max-width:1000px){.grid{grid-template-columns:repeat(3,1fr)}}@media(max-width:650px){header{height:66px;padding:0 15px}main{padding:15px 12px 35px}.grid{grid-template-columns:repeat(2,1fr)}.two{grid-template-columns:1fr}.metric{min-height:95px;padding:13px}.num{font-size:24px}.topline{align-items:flex-start;flex-direction:column}}
</style></head>
<body>
<header><div class="brand"><div class="logo">🛡️</div><div><h1>SepehrSky Security</h1><div class="sub">مرکز مدیریت و پایش امنیت</div></div></div><span class="pill" id="connection">در انتظار اتصال</span></header>
<main>
<section id="login" class="login"><h2>🔐 ورود مدیر</h2><p class="muted">برای ورود، توکن مدیریت را وارد کن.</p><form id="loginForm"><input id="token" type="password" placeholder="توکن مدیریت" autocomplete="current-password" required><button style="width:100%;margin:8px 0">ورود به پنل</button></form><div id="loginMsg" class="muted"></div></section>
<section id="app" class="hidden">
<div class="topline"><div><h2>نمای کلی امنیت</h2><div class="muted">وضعیت سرویس و رویدادهای اخیر در یک نگاه</div></div><div class="row" style="flex:0 1 330px"><button class="ghost" id="refresh">↻ بروزرسانی</button><button id="liveToggle">⏸ توقف زنده</button></div></div>
<nav class="tabs"><button class="active" data-go="overview">نمای کلی</button><button data-go="traffic">ترافیک و رویدادها</button><button data-go="ip">مدیریت IP</button><button data-go="rules">قوانین فایروال</button><button data-go="admin">تنظیمات مدیر</button></nav>
<div class="grid section" id="overview">
<div class="metric"><span>درخواست‌های ۷ روز</span><div class="num" id="requests">—</div></div><div class="metric"><span>کشورهای بازدیدکننده</span><div class="num" id="countries">—</div></div><div class="metric"><span>رویداد مشکوک</span><div class="num" id="suspicious">—</div></div><div class="metric"><span>IP مسدود</span><div class="num" id="blocked">—</div></div><div class="metric"><span>امتیاز امنیت</span><div class="num" id="score">—/100</div><div class="bar"><i id="scorebar" style="width:0%"></i></div></div><div class="metric"><span>سلامت Worker / KV</span><div class="num" id="health" style="font-size:17px">—</div></div>
</div>
<div class="two">
<div class="panel section"><h3>🌐 نقشه ترافیک جهانی</h3><div class="map"><canvas id="world"></canvas></div><div class="muted" style="margin-top:9px">نمایش کشورها بر اساس کد کشور Cloudflare؛ نه مکان دقیق کاربر.</div><div id="countryStats" class="muted" style="margin-top:8px"></div></div>
<div class="panel"><h3>🧠 تحلیل امنیت</h3><div id="aiSummary">در حال تحلیل...</div><div class="muted" style="margin-top:9px">تحلیل مبتنی بر قواعد و رویدادهای ثبت‌شده است، نه مدل هوش مصنوعی خارجی.</div><div id="notifications" class="list" style="margin-top:12px"></div></div>
</div>
<div class="panel section" id="traffic"><h3>📈 پایش زنده و گزارش رویدادها</h3><div class="row"><input id="search" placeholder="جستجو بر اساس IP، کشور، مسیر یا وضعیت"><button id="export" class="ghost">خروجی CSV</button><button id="deleteHistory" class="red">پاک‌کردن تاریخچه</button></div><div class="tablewrap"><table><thead><tr><th>IP</th><th>کشور</th><th>مسیر</th><th>وضعیت</th><th>زمان</th></tr></thead><tbody id="eventRows"></tbody></table></div></div>
<div class="two">
<div class="panel"><h3>⚡ خط زمانی تهدیدها</h3><div id="timeline" class="list"></div><div class="muted" id="honeypotCount" style="margin-top:10px"></div></div>
<div class="panel"><h3>⌨️ ترمینال رویدادها</h3><div class="terminal" id="terminal"></div></div>
</div>
<div class="panel section" id="ip"><h3>🧭 مدیریت IP و اعتبار شبکه</h3><div class="row"><input id="ipInput" placeholder="آدرس IPv4 یا IPv6" dir="ltr"><button id="blockBtn" class="red">مسدودسازی</button><button id="unblockBtn" class="green">رفع مسدودی</button><button id="allowBtn">افزودن به مجازها</button></div><div class="note" style="margin:8px 0">IP واقعی بازدیدکننده از هدر معتبر CF-Connecting-IP در لبه Cloudflare خوانده می‌شود؛ هدرهای جعلی X-Forwarded-For مبنا قرار نمی‌گیرند. تشخیص قطعی VPN فقط با سرویس اطلاعات IP و پایگاه داده معتبر ممکن است؛ Cloudflare Worker به‌تنهایی وضعیت VPN را اعلام نمی‌کند.</div><div id="analytics" class="muted"></div><div class="tablewrap"><table><thead><tr><th>IP</th><th>کشور</th><th>ریسک</th><th>وضعیت</th></tr></thead><tbody id="ipRows"></tbody></table></div><h3 style="margin-top:20px">لیست IPهای مجاز</h3><div id="allowRows" class="muted"></div></div>
<div class="panel section" id="rules"><h3>🔥 قوانین فایروال</h3><div class="row"><input id="rulePath" placeholder="مسیر مانند /private"><select id="ruleAction"><option value="block">مسدودسازی</option><option value="monitor">فقط پایش</option></select><button id="addRule">افزودن قانون</button></div><div id="rulesList" class="list"></div></div>
<div class="panel dangerbox"><h3>🚨 قفل اضطراری سایت</h3><p class="muted">در حالت Lockdown درخواست‌های عمومی پاسخ 503 می‌گیرند؛ APIهای مدیریتی همچنان در دسترس می‌مانند.</p><div class="row"><button class="red" id="lockBtn">فعال‌کردن Lockdown</button><button class="green" id="unlockBtn">غیرفعال‌کردن Lockdown</button><b id="lockState"></b></div></div>
<div class="two section" id="admin">
<div class="panel"><h3>🔑 تغییر توکن ورود</h3><p class="muted">توکن جدید حداقل ۱۲ کاراکتر باشد. پس از ذخیره، توکن قبلی دیگر معتبر نیست.</p><input id="newToken" type="password" placeholder="توکن جدید" autocomplete="new-password"><input id="confirmToken" type="password" placeholder="تکرار توکن جدید" autocomplete="new-password"><button id="changeToken">ذخیره توکن جدید</button></div>
<div class="panel"><h3>🛡️ تنظیمات محافظت خودکار</h3><div class="item"><span>محدودیت درخواست</span><b>۳۰ درخواست در دقیقه</b></div><div class="item"><span>مدت مسدودی پس از عبور از حد</span><b>۲۴ ساعت</b></div><div class="item"><span>مسدودی تشخیص مسیر مشکوک</span><b>۵ رویداد / ۱۰ دقیقه</b></div><div class="item"><span>ثبت رویدادها</span><b>۷ روز</b></div><div class="muted">تغییر این مقادیر در کد Worker انجام می‌شود.</div></div>
</div>
<div class="panel"><h3>🕘 تاریخچه ورود مدیر</h3><div id="adminHistory" class="muted"></div></div>
</section></main><div id="toast"></div>
<script>
let auth="",cache={},live=true,timer=null;
const $=id=>document.getElementById(id);
function toast(message){$("toast").textContent=message;$("toast").style.display="block";setTimeout(()=>$("toast").style.display="none",2600)}
function esc(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,options={}){return fetch(path,{...options,headers:{...(options.headers||{}),Authorization:"Bearer "+auth},cache:"no-store"})}
async function post(path,data){return api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})}
$("loginForm").onsubmit=async e=>{e.preventDefault();auth=$("token").value.trim();try{const r=await api("/api/security/stats");if(!r.ok)throw Error("توکن اشتباه یا خطای سرور");$("login").classList.add("hidden");$("app").classList.remove("hidden");$("connection").textContent="● متصل";$("connection").className="pill ok";cache=await r.json();render(cache)}catch(err){auth="";$("loginMsg").textContent=err.message}};
function drawMap(codes){const c=$("world"),w=c.clientWidth||600,h=180,d=window.devicePixelRatio||1;c.width=w*d;c.height=h*d;const x=c.getContext("2d");x.scale(d,d);x.clearRect(0,0,w,h);x.strokeStyle="#24435f";for(let i=0;i<6;i++){x.beginPath();x.moveTo(0,20+i*28);x.lineTo(w,20+i*28);x.stroke()}const p={US:[.22,.42],CA:[.2,.25],BR:[.32,.72],GB:[.49,.3],DE:[.53,.32],FR:[.5,.38],IR:[.62,.45],TR:[.59,.4],RU:[.7,.22],IN:[.72,.55],CN:[.8,.4],JP:[.9,.42],AU:[.85,.82]};codes.forEach((v,i)=>{const a=p[v]||[.1+((i*37)%80)/100,.2+((i*23)%60)/100];x.beginPath();x.arc(a[0]*w,a[1]*h,5,0,Math.PI*2);x.fillStyle="#ff647c";x.fill()})}
function render(d){const events=d.events||[],blocked=new Set(d.blockedIPs||[]),allowed=new Set(d.whitelistedIPs||[]);$("requests").textContent=d.requests??0;$("countries").textContent=d.countries??0;$("suspicious").textContent=d.suspicious??0;$("blocked").textContent=d.blocked??0;$("score").textContent=(d.securityScore??100)+"/100";$("scorebar").style.width=(d.securityScore??100)+"%";$("health").textContent=d.health?.kv&&d.health?.assets?"سالم":(!d.health?.kv?"KV تنظیم نشده":"Assets تنظیم نشده");$("lockState").textContent=d.lockdown?"🔒 فعال":"🔓 غیرفعال";drawMap(d.countryCodes||[]);$("countryStats").textContent=(d.countryBreakdown||[]).map(r=>r.country+": "+r.count).join(" • ");$("aiSummary").textContent=d.aiSummary||"تحلیل آماده است";$("notifications").innerHTML=(d.notifications||[]).map(n=>"<div class='item'>"+esc(n)+"</div>").join("")||"<div class='item ok'>هشدار فعالی وجود ندارد</div>";
$("rulesList").innerHTML=(d.rules||[]).map(r=>"<div class='item'><span>"+esc(r.path)+" · "+esc(r.action)+"</span><button class='red' data-remove-rule='"+esc(r.id)+"'>حذف</button></div>").join("")||"<div class='muted'>قانونی ثبت نشده است.</div>";
$("timeline").innerHTML=events.filter(r=>r.suspicious||String(r.status).includes("BLOCK")).slice(0,12).map(r=>"<div class='item'><span>"+esc(r.status)+" · "+esc(r.ip)+"</span><small>"+new Date(r.time).toLocaleString()+"</small></div>").join("")||"<div class='muted'>رویداد تهدیدی ثبت نشده است.</div>";$("honeypotCount").textContent="رویدادهای Honeypot: "+(d.honeypot||0);
$("terminal").innerHTML=events.slice(0,30).map(r=>"<div>["+new Date(r.time).toISOString()+"] "+esc(r.status)+" "+esc(r.ip)+" "+esc(r.method)+" "+esc(r.path)+"</div>").join("");
$("analytics").textContent="کشورها: "+d.countries+" | دستگاه‌ها: "+JSON.stringify(d.devices||{})+" | IPهای مشاهده‌شده: "+(d.sessions||0)+" | تشخیص VPN: نیازمند سرویس اطلاعات IP";
const ipMap=new Map();events.forEach(r=>{if(r.ip&&!ipMap.has(r.ip))ipMap.set(r.ip,r)});[...blocked,...allowed].forEach(ip=>{if(!ipMap.has(ip))ipMap.set(ip,{ip,country:"—"})});
$("ipRows").innerHTML=[...ipMap].map(([ip,r])=>"<tr><td dir='ltr'>"+esc(ip)+"</td><td>"+esc(r.country)+"</td><td>"+(d.ipRisk?.[ip]??0)+"</td><td>"+(blocked.has(ip)?"<span class='bad'>مسدود</span>":allowed.has(ip)?"<span class='ok'>مجاز</span>":"عادی")+"</td></tr>").join("");
const q=$("search").value.toLowerCase();$("eventRows").innerHTML=events.filter(r=>[r.ip,r.country,r.path,r.status].join(" ").toLowerCase().includes(q)).map(r=>"<tr><td dir='ltr'>"+esc(r.ip)+"</td><td>"+esc(r.country)+"</td><td dir='ltr'>"+esc(r.path)+"</td><td>"+esc(r.status)+"</td><td>"+new Date(r.time).toLocaleString()+"</td></tr>").join("");
$("allowRows").textContent=(d.whitelistedIPs||[]).join(" • ")||"لیست خالی است";$("adminHistory").textContent=(d.loginHistory||[]).map(r=>new Date(r.time).toLocaleString()+" · "+r.ip+" · "+r.status).join(" | ")||"ورود مدیریتی ثبت‌شده‌ای وجود ندارد"}
async function refresh(){try{const r=await api("/api/security/stats");if(!r.ok)throw Error("خطای دریافت اطلاعات");cache=await r.json();render(cache);$("connection").textContent="● متصل"}catch(e){toast(e.message);$("connection").textContent="اتصال ناموفق"}}
function schedule(){clearInterval(timer);timer=setInterval(()=>{if(live)refresh()},30000)}schedule();
$("refresh").onclick=refresh;$("liveToggle").onclick=()=>{live=!live;$("liveToggle").textContent=live?"⏸ توقف زنده":"▶ ادامه زنده"};
document.querySelectorAll("[data-go]").forEach(b=>b.onclick=()=>{document.querySelectorAll("[data-go]").forEach(x=>x.classList.remove("active"));b.classList.add("active");document.getElementById(b.dataset.go).scrollIntoView({behavior:"smooth",block:"start"})});
$("blockBtn").onclick=async()=>{const r=await post("/api/security/block",{ip:$("ipInput").value.trim()});toast(r.ok?"IP مسدود شد":"خطا در مسدودسازی");refresh()};
$("unblockBtn").onclick=async()=>{const r=await post("/api/security/unblock",{ip:$("ipInput").value.trim()});toast(r.ok?"مسدودی برداشته شد":"خطا");refresh()};
$("allowBtn").onclick=async()=>{const r=await post("/api/security/whitelist",{ip:$("ipInput").value.trim(),enabled:true});toast(r.ok?"IP به فهرست مجاز اضافه شد":"خطا");refresh()};
$("addRule").onclick=async()=>{const r=await post("/api/security/rules",{path:$("rulePath").value.trim(),action:$("ruleAction").value});toast(r.ok?"قانون ذخیره شد":"خطا در ذخیره قانون");refresh()};
$("rulesList").onclick=async e=>{const id=e.target.dataset.removeRule;if(id){await api("/api/security/rules?id="+encodeURIComponent(id),{method:"DELETE"});refresh()}};
$("lockBtn").onclick=async()=>{if(confirm("قفل اضطراری سایت فعال شود؟")){const r=await post("/api/security/lockdown",{enabled:true});toast(r.ok?"Lockdown فعال شد":"خطا");refresh()}};
$("unlockBtn").onclick=async()=>{const r=await post("/api/security/lockdown",{enabled:false});toast(r.ok?"Lockdown غیرفعال شد":"خطا");refresh()};
$("search").oninput=()=>render(cache);
$("deleteHistory").onclick=async()=>{if(confirm("تمام رویدادهای ذخیره‌شده حذف شوند؟")){const r=await api("/api/security/history",{method:"DELETE"});toast(r.ok?"تاریخچه حذف شد":"خطا");refresh()}};
$("changeToken").onclick=async()=>{const a=$("newToken").value,b=$("confirmToken").value;if(a.length<12){toast("توکن باید حداقل ۱۲ کاراکتر باشد");return}if(a!==b){toast("تکرار توکن مطابقت ندارد");return}const r=await post("/api/security/token",{token:a});if(r.ok){auth=a;$("newToken").value="";$("confirmToken").value="";toast("توکن ورود با موفقیت تغییر کرد")}else toast("تغییر توکن ناموفق بود")};
$("export").onclick=()=>{const rows=[["IP","Country","Path","Status","Time"],...(cache.events||[]).map(r=>[r.ip,r.country,r.path,r.status,r.time])];const csv=rows.map(row=>row.map(v=>'"'+String(v??"").replace(/"/g,'""')+'"').join(",")).join("\\n");const u=URL.createObjectURL(new Blob(["\\ufeff"+csv],{type:"text/csv"}));const a=document.createElement("a");a.href=u;a.download="sepehrsky-report.csv";a.click();URL.revokeObjectURL(u)};
window.onresize=()=>drawMap(cache.countryCodes||[]);
</script></body></html>`;
}

async function handleSecurityAPI(request, env, url, ip, country, path) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "allow": "GET, POST, DELETE, OPTIONS" } });
  if (!await adminOK(request, env)) return json({ error: "Unauthorized" }, 401);
  try {
    if (url.pathname === "/api/security/stats" && request.method === "GET") {
      await recordAdminLogin(env, request, ip, country);
      return json(await buildStats(env));
    }
    if (url.pathname === "/api/security/token" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.token !== "string" || body.token.length < 12 || body.token.length > 256)
        return json({ error: "Token must be 12-256 characters." }, 400);
      await kvPut(env, "config:admin_token", body.token);
      await saveEvent(env, { ip, country, path, method: request.method, status: "ADMIN_TOKEN_CHANGED" });
      return json({ success: true });
    }
    if (url.pathname === "/api/security/block" && request.method === "POST") {
      const body = await bodyJSON(request); await blockIP(env, body.ip); return json({ success: true, blocked: body.ip });
    }
    if (url.pathname === "/api/security/unblock" && request.method === "POST") {
      const body = await bodyJSON(request); await unblockIP(env, body.ip); return json({ success: true, unblocked: body.ip });
    }
    if (url.pathname === "/api/security/whitelist" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await setWhitelist(env, body.ip, body.enabled); return json({ success: true, ip: body.ip, enabled: body.enabled });
    }
    if (url.pathname === "/api/security/history" && request.method === "DELETE") {
      let deleted = 0, cursor;
      do {
        const page = await env.SECURITY_KV.list({ prefix: "event:", limit: 100, ...(cursor ? { cursor } : {}) });
        await Promise.all(page.keys.map(key => env.SECURITY_KV.delete(key.name)));
        deleted += page.keys.length; cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      return json({ success: true, deleted });
    }
    if (url.pathname === "/api/security/rules" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.path !== "string" || !body.path.startsWith("/") || body.path.length > 180 ||
          !["block", "monitor"].includes(body.action)) return json({ error: "Invalid rule" }, 400);
      const rules = await readRules(env);
      if (rules.length >= MAX_RULES) return json({ error: "Rule limit reached" }, 400);
      rules.push({ id: crypto.randomUUID(), path: body.path, action: body.action });
      await kvPut(env, "config:rules", JSON.stringify(rules)); return json({ success: true, rules });
    }
    if (url.pathname === "/api/security/rules" && request.method === "DELETE") {
      const id = url.searchParams.get("id");
      const rules = (await readRules(env)).filter(rule => rule.id !== id);
      await kvPut(env, "config:rules", JSON.stringify(rules)); return json({ success: true, rules });
    }
    if (url.pathname === "/api/security/lockdown" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await kvPut(env, "config:lockdown", body.enabled ? "1" : "0");
      await saveEvent(env, { ip, country, path, method: request.method, status: body.enabled ? "LOCKDOWN_ENABLED" : "LOCKDOWN_DISABLED" });
      return json({ success: true, enabled: body.enabled });
    }
    return json({ error: "Not found" }, 404);
  } catch (error) {
    const status = error.message === "Invalid IP" || error.message === "BODY_TOO_LARGE" ? 400 : 500;
    return json({ error: error.message === "SECURITY_KV is not configured." ? error.message : "Invalid request or security storage error" }, status);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url), ip = getIP(request), country = getCountry(request), path = url.pathname;
    if (path === "/security" && request.method === "GET") {
      return new Response(dashboardHTML(), { headers: {
        "content-type": "text/html; charset=UTF-8", "cache-control": "no-store",
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"
      }});
    }
    if (path.startsWith("/api/security/")) return handleSecurityAPI(request, env, url, ip, country, path);
    try {
      if (await readLockdown(env)) return new Response("Access Suspended — Security Lockdown Active..", { status: 503, headers: { "cache-control": "no-store", "retry-after": "60" } });
      if (await isBlocked(env, ip)) {
        await saveEvent(env, { ip, country, path, method: request.method, status: "BLOCKED_IP" });
        return new Response("Access denied.", { status: 403 });
      }
      const whitelisted = await isWhitelisted(env, ip);
      if (!whitelisted) {
        const count = await countRate(env, ip);
        if (count > RATE_LIMIT) {
          if (ip !== "unknown" && env.SECURITY_KV) await blockIP(env, ip, RATE_BAN_TTL_SECONDS);
          await suspiciousEvent(env, { ip, country, path, method: request.method, status: "RATE_LIMITED_24H" });
          return new Response("Too many requests. IP blocked for 24 hours.", {
            status: 429, headers: { "retry-after": String(RATE_BAN_TTL_SECONDS) }
          });
        }
      }
      const rules = await readRules(env);
      const matchingRule = rules.find(rule => normalizePath(path).includes(normalizePath(rule.path)));
      if (!whitelisted && (isSuspicious(path) || matchingRule?.action === "block")) {
        await suspiciousEvent(env, { ip, country, path, method: request.method, status: "SUSPICIOUS", honeypot: isSuspicious(path) });
        return new Response("Request blocked.", { status: 403 });
      }
      if (matchingRule?.action === "monitor") await saveEvent(env, { ip, country, path, method: request.method, status: "CUSTOM_RULE_MONITOR" });
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") return new Response("ASSETS binding is not configured.", { status: 503 });
      const response = await env.ASSETS.fetch(request);
      await saveEvent(env, { ip, country, path, method: request.method, status: `OK_${response.status}`, ua: request.headers.get("user-agent") || "", network: getNetwork(request) });
      return response;
    } catch (error) {
      return new Response("Service temporarily unavailable.", { status: 503, headers: { "cache-control": "no-store" } });
    }
  }
};
