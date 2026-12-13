const ADMIN_TOKEN = "Sepehr.9094.m";
const RATE_LIMIT = 120;
const RATE_WINDOW_MS = 60_000;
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
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

function getCountry(request) {
  return request.headers.get("CF-IPCountry") || "XX";
}

function normalizePath(path) {
  try {
    return decodeURIComponent(path).toLowerCase();
  } catch {
    return String(path).toLowerCase();
  }
}

function isSuspicious(path) {
  const normalized = normalizePath(path);
  return suspiciousPatterns.some(pattern => normalized.includes(pattern));
}

function validIPv4(ip) {
  const parts = ip.split(".");
  return parts.length === 4 && parts.every(part =>
    /^\d{1,3}$/.test(part) &&
    Number(part) >= 0 &&
    Number(part) <= 255 &&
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
  return typeof ip === "string" &&
    ip.length <= 45 &&
    ip.trim() === ip &&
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

function adminOK(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const expected = env.ADMIN_TOKEN || ADMIN_TOKEN;
  return Boolean(expected && expected !== "SET_ADMIN_TOKEN_IN_CLOUDFLARE" &&
    constantTimeEqual(token, expected));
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

async function kvGet(env, key) {
  return env.SECURITY_KV ? env.SECURITY_KV.get(key) : null;
}

async function kvPut(env, key, value, options) {
  requireKV(env);
  return env.SECURITY_KV.put(key, value, options);
}

async function kvDelete(env, key) {
  requireKV(env);
  return env.SECURITY_KV.delete(key);
}

async function listKeys(env, prefix, max = 1000) {
  if (!env.SECURITY_KV) return [];
  let cursor;
  const output = [];
  do {
    const page = await env.SECURITY_KV.list({
      prefix,
      limit: 100,
      ...(cursor ? { cursor } : {})
    });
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
    time: now,
    method: "GET",
    status: "OK",
    country: "XX",
    ip: "unknown",
    suspicious: false,
    ...event
  };
  await kvPut(env, `event:${id}`, JSON.stringify(record), {
    expirationTtl: EVENT_TTL_SECONDS
  });

  const day = new Date(now).toISOString().slice(0, 10);
  const statKey = `stat:requests:${day}`;
  const current = Number(await kvGet(env, statKey) || 0);
  await kvPut(env, statKey, String(current + 1), {
    expirationTtl: EVENT_TTL_SECONDS
  });
}

async function getEvents(env, max = MAX_EVENTS) {
  const keys = await listKeys(env, "event:", max);
  const rows = await Promise.all(keys.map(async key => {
    try {
      const value = await kvGet(env, key.name);
      return value ? JSON.parse(value) : null;
    } catch {
      return null;
    }
  }));
  return rows.filter(Boolean)
    .sort((a, b) => (b.time || 0) - (a.time || 0))
    .slice(0, max);
}

async function listIPs(env, prefix) {
  return (await listKeys(env, prefix, 2000))
    .map(key => key.name.slice(prefix.length));
}

async function isBlocked(env, ip) {
  return ip !== "unknown" && (await kvGet(env, `block:${ip}`)) === "1";
}

async function isWhitelisted(env, ip) {
  return ip !== "unknown" && (await kvGet(env, `allow:${ip}`)) === "1";
}

async function blockIP(env, ip, ttlSeconds) {
  if (!validIP(ip)) throw new Error("Invalid IP");
  await kvPut(env, `block:${ip}`, "1",
    ttlSeconds ? { expirationTtl: ttlSeconds } : {});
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
  } else {
    await kvDelete(env, `allow:${ip}`);
  }
}

async function countRate(env, ip) {
  const now = Date.now();
  if (!env.SECURITY_KV) {
    const entry = rateMap.get(ip);
    if (!entry || now - entry.start >= RATE_WINDOW_MS) {
      rateMap.set(ip, { start: now, count: 1 });
      return false;
    }
    entry.count += 1;
    return entry.count > RATE_LIMIT;
  }

  // KV read/modify/write is not atomic; use Durable Objects for strict distributed limits.
  const window = Math.floor(now / RATE_WINDOW_MS);
  const key = `rate:${window}:${encodeURIComponent(ip)}`;
  const count = Number(await kvGet(env, key) || 0) + 1;
  await kvPut(env, key, String(count), { expirationTtl: 120 });
  return count > RATE_LIMIT;
}

async function suspiciousEvent(env, event) {
  await saveEvent(env, { ...event, suspicious: true });
  if (!env.SECURITY_KV || !event.ip || event.ip === "unknown") return;
  if (await isWhitelisted(env, event.ip)) return;

  const key = `suscount:${event.ip}`;
  const now = Date.now();
  let state = { start: now, count: 0 };
  try {
    state = JSON.parse(await kvGet(env, key) || "null") || state;
  } catch {}

  if (now - state.start > AUTO_BLOCK_WINDOW_MS) {
    state = { start: now, count: 0 };
  }
  state.count += 1;
  await kvPut(env, key, JSON.stringify(state), { expirationTtl: 900 });

  if (state.count >= AUTO_BLOCK_THRESHOLD) {
    await blockIP(env, event.ip, AUTO_BLOCK_TTL_SECONDS);
    await saveEvent(env, {
      ...event,
      time: now,
      status: "AUTO_BLOCKED",
      suspicious: true
    });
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
  try {
    return JSON.parse(value || "");
  } catch {
    return fallback;
  }
}

async function readRules(env) {
  return safeJSON(await kvGet(env, "config:rules"), []);
}

async function readLockdown(env) {
  return (await kvGet(env, "config:lockdown")) === "1";
}

async function recordAdminLogin(env, request, ip, country) {
  if (!env.SECURITY_KV || ip === "unknown") return;
  const key = `admin:last:${ip}`;
  const previous = Number(await kvGet(env, key) || 0);
  const now = Date.now();
  if (now - previous < 300_000) return;

  const history = safeJSON(await kvGet(env, "admin:logins"), []);
  history.unshift({ time: now, ip, country, status: "SUCCESS" });
  await kvPut(env, "admin:logins", JSON.stringify(history.slice(0, 100)), {
    expirationTtl: EVENT_TTL_SECONDS
  });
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
    if (event.country) {
      countryCounts[event.country] = (countryCounts[event.country] || 0) + 1;
    }
    const device = classifyDevice(event.ua || "");
    devices[device] += 1;
    if (event.ip && event.ip !== "unknown") {
      if (!perIP.has(event.ip)) perIP.set(event.ip, []);
      perIP.get(event.ip).push(event);
    }
  }

  const suspicious = events.filter(event => event.suspicious).length;
  const risks = {};
  for (const [ip, rows] of perIP) risks[ip] = calculateRisk(rows);

  let requests = 0;
  const traffic = [];
  for (let offset = 6; offset >= 0; offset--) {
    const date = new Date(Date.now() - offset * 86_400_000)
      .toISOString().slice(0, 10);
    const count = Number(await kvGet(env, `stat:requests:${date}`) || 0);
    requests += count;
    traffic.push({ date, visits: count });
  }

  const rules = await readRules(env);
  const lockdown = await readLockdown(env);
  const loginHistory = safeJSON(await kvGet(env, "admin:logins"), []);
  const countryBreakdown = Object.entries(countryCounts)
    .map(([country, count]) => ({ country, count }))
    .sort((a, b) => b.count - a.count);

  const highRisk = Object.entries(risks).filter(([, risk]) => risk >= 50).length;
  const securityScore = Math.max(0,
    100 - Math.min(90, suspicious * 5 + blockedIPs.length * 2 + highRisk * 4));

  const notifications = [];
  if (suspicious) notifications.push(`${suspicious} رویداد مشکوک نیازمند بررسی است.`);
  if (highRisk) notifications.push(`${highRisk} IP با ریسک بالا شناسایی شد.`);
  if (lockdown) notifications.push("حالت Emergency Lockdown فعال است.");

  return {
    requests,
    countries: Object.keys(countryCounts).length,
    countryCodes: Object.keys(countryCounts).slice(0, 20),
    countryBreakdown,
    suspicious,
    blocked: blockedIPs.length,
    blockedIPs,
    whitelistedIPs,
    events,
    traffic,
    securityScore,
    health: { kv: Boolean(env.SECURITY_KV), assets: Boolean(env.ASSETS) },
    aiSummary: suspicious
      ? `${suspicious} رویداد مشکوک در داده‌های اخیر دیده شد؛ ${highRisk} IP ریسک بالا دارند.`
      : "در داده‌های اخیر الگوی مشکوک شناخته‌شده‌ای دیده نشد.",
    ipRisk: risks,
    ipReputation: Object.entries(risks)
      .map(([ip, risk]) => ({ ip, risk }))
      .sort((a, b) => b.risk - a.risk),
    devices,
    sessions: new Set(events.map(event => event.ip).filter(Boolean)).size,
    rules,
    lockdown,
    honeypot: events.filter(event => event.honeypot).length,
    loginHistory,
    notifications
  };
}

function dashboardHTML() {
  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SepehrSky Security</title>
<style>
:root{color-scheme:dark;font-family:Arial,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:#07111f;color:#eef6ff;background-image:radial-gradient(ellipse at 20% 0%,#12335a 0,transparent 45%)}
header{padding:22px 5%;background:#0b1b2eaa;border-bottom:1px solid #284563;backdrop-filter:blur(18px);position:sticky;top:0;z-index:3}
h1{margin:0;font-size:25px}h2{font-size:18px;margin-top:0}
main{max-width:1300px;margin:auto;padding:20px}
.panel,.login,.metric{background:#10233acc;border:1px solid #294968;border-radius:17px;padding:18px;margin:14px 0;box-shadow:0 10px 35px #0003;backdrop-filter:blur(14px)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px}
.metric span,.muted{color:#a9c5e0}.num{font-size:29px;font-weight:bold;margin-top:8px}
.muted{font-size:12px}.hidden{display:none!important}
input,select{width:100%;padding:12px;border:1px solid #355575;border-radius:10px;background:#081729;color:white;margin:7px 0}
button{border:0;border-radius:10px;padding:10px 14px;margin:4px;background:#1e6093;color:white;font-weight:bold;cursor:pointer}
button.red{background:#9e3046}button.green{background:#16794b}
.row{display:flex;gap:8px;flex-wrap:wrap}.row>*{flex:1;min-width:120px}
.tablewrap{overflow:auto}table{width:100%;min-width:650px;border-collapse:collapse}
td,th{text-align:right;padding:10px;border-bottom:1px solid #29415b}th{color:#9bc8ef}
.map{height:210px;border-radius:14px;background:linear-gradient(180deg,#0b2843,#071522);overflow:hidden;border:1px solid #294968}
.map canvas{width:100%;height:100%}
.terminal{height:190px;overflow:auto;background:#020a12;border:1px solid #23405a;border-radius:12px;padding:12px;font:12px monospace;color:#69e6b1;direction:ltr;text-align:left}
.bar{height:8px;background:#263f59;border-radius:8px;overflow:hidden}.bar i{display:block;height:100%;background:#26c6da}
.dangerbox{border-color:#a63d52}#toast{position:fixed;bottom:15px;left:15px;background:#102e49;padding:12px;border-radius:10px;display:none;z-index:9}
.pill{display:inline-block;padding:4px 8px;border-radius:20px;background:#173d5c}
@media(max-width:600px){main{padding:10px}header{padding:16px}h1{font-size:20px}}
</style>
</head>
<body>
<header><h1>🛡️ SepehrSky Security</h1><div class="muted">Security Operations Center</div></header>
<main>
<section id="login" class="login">
<h2>🔐 ورود مدیر</h2>
<form id="loginForm"><input id="token" type="password" placeholder="Admin token" autocomplete="off"><button>ورود</button></form>
<div id="loginMsg" class="muted"></div>
</section>
<section id="app" class="hidden">
<div class="grid">
<div class="metric"><span>درخواست‌های ۷ روز</span><div class="num" id="requests">—</div></div>
<div class="metric"><span>کشورها</span><div class="num" id="countries">—</div></div>
<div class="metric"><span>تهدیدهای مشکوک</span><div class="num" id="suspicious">—</div></div>
<div class="metric"><span>IP مسدود</span><div class="num" id="blocked">—</div></div>
<div class="metric"><span>امتیاز امنیت</span><div class="num" id="score">—/100</div><div class="bar"><i id="scorebar" style="width:0%"></i></div></div>
<div class="metric"><span>سلامت Worker/KV</span><div class="num" id="health">—</div></div>
</div>

<div class="panel"><h2>🌍 1. Global Threat Map</h2><div class="map"><canvas id="world"></canvas></div><div class="muted">نقاط بر اساس کشور ثبت‌شده‌اند، نه موقعیت دقیق IP.</div><div id="countryStats"></div></div>
<div class="panel"><h2>🧠 2. Threat Detection</h2><div id="aiSummary">در حال تحلیل...</div><div class="muted">تحلیل مبتنی بر قواعد و رفتار؛ این بخش به مدل هوش مصنوعی خارجی متصل نیست.</div></div>
<div class="panel"><h2>🔥 3 و 13. Smart Firewall / Custom Rules</h2><div class="row"><input id="rulePath" placeholder="مسیر مانند /private"><select id="ruleAction"><option value="block">Block</option><option value="monitor">Monitor</option></select><button id="addRule">افزودن قانون</button></div><div id="rules"></div></div>
<div class="panel"><h2>🕒 4 و 5. Attack Timeline / Honeypot Monitor</h2><div id="timeline"></div><div class="muted" id="honeypotCount"></div></div>
<div class="panel"><h2>📡 6 و 17. Live Monitor / Live Terminal</h2><div class="row"><button id="liveToggle">توقف بروزرسانی زنده</button><button id="refresh">بروزرسانی</button></div><div class="terminal" id="terminal"></div></div>
<div class="panel"><h2>🧭 7 تا 10. IP Reputation / Country / Device / Sessions</h2><div id="analytics"></div><div class="muted">دستگاه و نشست‌ها از User-Agent و IP رویدادها تخمین زده می‌شوند؛ نشست ورود واقعی سایت نیستند.</div></div>
<div class="panel"><h2>📊 11، 12 و 18. Security Score / Reports / Analytics</h2><div id="report"></div><button id="export">خروجی CSV</button></div>
<div class="panel"><h2>🔑 14 و 15. Admin Access History / Notifications</h2><div id="adminHistory"></div><div id="notifications"></div></div>
<div class="panel dangerbox"><h2>🚨 20. Emergency Lockdown</h2><p class="muted">در حالت قفل اضطراری، درخواست‌های عمومی با پاسخ 503 متوقف می‌شوند؛ APIهای مدیریتی امنیتی همچنان در دسترس می‌مانند.</p><button class="red" id="lockBtn">فعال‌کردن Lockdown</button><button class="green" id="unlockBtn">غیرفعال‌کردن Lockdown</button><b id="lockState"></b></div>
<div class="panel"><h2>مدیریت IP</h2><div class="row"><input id="ipInput" placeholder="IP address" dir="ltr"><button id="blockBtn" class="red">Block IP</button><button id="unblockBtn" class="green">Unblock IP</button><button id="allowBtn">Whitelist</button></div><div class="tablewrap"><table><thead><tr><th>IP</th><th>Country</th><th>Risk</th><th>Status</th></tr></thead><tbody id="ipRows"></tbody></table></div></div>
<div class="panel"><h2>رویدادهای اخیر</h2><input id="search" placeholder="جستجو در رویدادها"><div class="tablewrap"><table><thead><tr><th>IP</th><th>Country</th><th>Path</th><th>Status</th><th>Time</th></tr></thead><tbody id="eventRows"></tbody></table></div><button id="deleteHistory" class="red">حذف تاریخچه رویدادها</button></div>
<div class="panel"><h2>Whitelist</h2><div id="allowRows"></div></div>
</section>
</main>
<div id="toast"></div>
<script>
let auth="",cache={},live=true,timer=null;
const $=id=>document.getElementById(id);
function toast(message){$("toast").textContent=message;$("toast").style.display="block";setTimeout(()=>$("toast").style.display="none",2200)}
function esc(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,options={}){return fetch(path,{...options,headers:{...(options.headers||{}),Authorization:"Bearer "+auth},cache:"no-store"})}
async function post(path,data){return api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})}
$("loginForm").onsubmit=async event=>{
 event.preventDefault();auth=$("token").value.trim();
 try{const response=await api("/api/security/stats");if(!response.ok)throw Error("توکن اشتباه یا خطای سرور");$("login").classList.add("hidden");$("app").classList.remove("hidden");await refresh()}
 catch(error){auth="";$("loginMsg").textContent=error.message}
};
function drawMap(codes){
 const canvas=$("world"),width=canvas.clientWidth||600,height=210,ratio=window.devicePixelRatio||1;
 canvas.width=width*ratio;canvas.height=height*ratio;
 const ctx=canvas.getContext("2d");ctx.scale(ratio,ratio);ctx.clearRect(0,0,width,height);
 ctx.strokeStyle="#24516d";ctx.lineWidth=1;
 for(let i=0;i<7;i++){ctx.beginPath();ctx.moveTo(0,25+i*25);ctx.lineTo(width,25+i*25);ctx.stroke()}
 for(let i=0;i<12;i++){ctx.beginPath();ctx.moveTo(i*width/12,0);ctx.lineTo(i*width/12,height);ctx.stroke()}
 const positions={US:[.22,.42],CA:[.2,.25],BR:[.32,.72],GB:[.49,.3],DE:[.53,.32],FR:[.5,.38],IR:[.62,.45],TR:[.59,.4],RU:[.7,.22],IN:[.72,.55],CN:[.8,.4],JP:[.9,.42],AU:[.85,.82]};
 codes.forEach((code,index)=>{const point=positions[code]||[.1+((index*37)%80)/100,.2+((index*23)%60)/100];ctx.beginPath();ctx.arc(point[0]*width,point[1]*height,5,0,Math.PI*2);ctx.fillStyle="#ff5470";ctx.fill();ctx.beginPath();ctx.arc(point[0]*width,point[1]*height,10,0,Math.PI*2);ctx.strokeStyle="#ff547088";ctx.stroke()});
}
function render(data){
 const events=data.events||[],blocked=new Set(data.blockedIPs||[]),allowed=new Set(data.whitelistedIPs||[]);
 $("requests").textContent=data.requests??0;$("countries").textContent=data.countries??0;
 $("suspicious").textContent=data.suspicious??0;$("blocked").textContent=data.blocked??0;
 $("score").textContent=(data.securityScore??100)+"/100";$("scorebar").style.width=(data.securityScore??100)+"%";
 $("health").textContent=data.health?.kv&&data.health?.assets?"Healthy":(!data.health?.kv?"KV Missing":"Assets Missing");
 $("lockState").textContent=data.lockdown?"🔒 فعال":"🔓 غیرفعال";
 drawMap(data.countryCodes||[]);
 $("countryStats").textContent=(data.countryBreakdown||[]).map(row=>row.country+": "+row.count).join(" • ");
 $("aiSummary").textContent=data.aiSummary||"تحلیل آماده است.";
 $("rules").innerHTML=(data.rules||[]).map(rule=>"<div>"+esc(rule.path)+" — "+esc(rule.action)+" <button data-remove-rule='"+esc(rule.id)+"'>حذف</button></div>").join("")||"قانونی ثبت نشده است.";
 $("timeline").innerHTML=events.filter(row=>row.suspicious||String(row.status).includes("BLOCK")).slice(0,15).map(row=>"<div>● "+new Date(row.time).toLocaleString()+" — "+esc(row.status)+" — "+esc(row.ip)+" — "+esc(row.path)+"</div>").join("")||"رویداد حمله‌ای ثبت نشده است.";
 $("honeypotCount").textContent="رویدادهای Honeypot: "+(data.honeypot||0);
 $("terminal").innerHTML=events.slice(0,35).map(row=>"<div>["+new Date(row.time).toISOString()+"] "+esc(row.status)+" "+esc(row.ip)+" "+esc(row.method)+" "+esc(row.path)+"</div>").join("");
 $("analytics").innerHTML="کشورها: "+esc(data.countries)+" | دستگاه‌ها: "+esc(JSON.stringify(data.devices||{}))+" | نشست‌های مشاهده‌شده: "+esc(data.sessions||0)+"<br>"+(data.ipReputation||[]).map(row=>esc(row.ip)+" risk "+row.risk).join("<br>");
 $("report").textContent="رویدادها: "+events.length+" | مشکوک: "+(data.suspicious||0)+" | درخواست‌ها در ۷ روز: "+(data.requests||0);
 $("adminHistory").textContent=(data.loginHistory||[]).map(row=>new Date(row.time).toLocaleString()+" "+row.ip+" "+row.status).join(" • ")||"ورود مدیریتی ثبت‌شده‌ای وجود ندارد.";
 $("notifications").textContent=(data.notifications||[]).join(" • ")||"هشداری وجود ندارد.";
 const ipMap=new Map();events.forEach(row=>{if(row.ip&&!ipMap.has(row.ip))ipMap.set(row.ip,row)});
 [...blocked,...allowed].forEach(ip=>{if(!ipMap.has(ip))ipMap.set(ip,{ip,country:"—"})});
 $("ipRows").innerHTML=[...ipMap].map(([ip,row])=>"<tr><td>"+esc(ip)+"</td><td>"+esc(row.country)+"</td><td>"+(data.ipRisk?.[ip]??0)+"</td><td>"+(blocked.has(ip)?"Blocked":allowed.has(ip)?"Whitelist":"Normal")+"</td></tr>").join("");
 const query=$("search").value.toLowerCase();
 $("eventRows").innerHTML=events.filter(row=>[row.ip,row.country,row.path,row.status].join(" ").toLowerCase().includes(query)).map(row=>"<tr><td>"+esc(row.ip)+"</td><td>"+esc(row.country)+"</td><td>"+esc(row.path)+"</td><td>"+esc(row.status)+"</td><td>"+new Date(row.time).toLocaleString()+"</td></tr>").join("");
 $("allowRows").textContent=(data.whitelistedIPs||[]).join(" • ")||"خالی";
}
async function refresh(){
 try{const response=await api("/api/security/stats");if(!response.ok)throw Error("خطای دریافت اطلاعات");cache=await response.json();render(cache)}
 catch(error){toast(error.message)}
}
function schedule(){clearInterval(timer);timer=setInterval(()=>{if(live)refresh()},30000)}
schedule();
$("refresh").onclick=refresh;
$("liveToggle").onclick=()=>{live=!live;$("liveToggle").textContent=live?"توقف بروزرسانی زنده":"ادامه بروزرسانی زنده"};
$("blockBtn").onclick=async()=>{const response=await post("/api/security/block",{ip:$("ipInput").value.trim()});toast(response.ok?"IP مسدود شد":"خطا در مسدودسازی");refresh()};
$("unblockBtn").onclick=async()=>{const response=await post("/api/security/unblock",{ip:$("ipInput").value.trim()});toast(response.ok?"IP آزاد شد":"خطا");refresh()};
$("allowBtn").onclick=async()=>{const response=await post("/api/security/whitelist",{ip:$("ipInput").value.trim(),enabled:true});toast(response.ok?"IP به Whitelist اضافه شد":"خطا");refresh()};
$("addRule").onclick=async()=>{const response=await post("/api/security/rules",{path:$("rulePath").value.trim(),action:$("ruleAction").value});toast(response.ok?"قانون ذخیره شد":"خطا");refresh()};
$("rules").onclick=async event=>{const id=event.target.dataset.removeRule;if(id){await api("/api/security/rules?id="+encodeURIComponent(id),{method:"DELETE"});refresh()}};
$("lockBtn").onclick=async()=>{if(confirm("قفل اضطراری سایت فعال شود؟")){const response=await post("/api/security/lockdown",{enabled:true});toast(response.ok?"Lockdown فعال شد":"خطا");refresh()}};
$("unlockBtn").onclick=async()=>{const response=await post("/api/security/lockdown",{enabled:false});toast(response.ok?"Lockdown غیرفعال شد":"خطا");refresh()};
$("search").oninput=()=>render(cache);
$("deleteHistory").onclick=async()=>{if(confirm("تمام رویدادهای ذخیره‌شده حذف شوند؟")){const response=await api("/api/security/history",{method:"DELETE"});toast(response.ok?"تاریخچه حذف شد":"خطا");refresh()}};
$("export").onclick=()=>{
 const rows=[["IP","Country","Path","Status","Time"],...(cache.events||[]).map(row=>[row.ip,row.country,row.path,row.status,row.time])];
 const csv=rows.map(row=>row.map(value=>'"'+String(value??"").replace(/"/g,'""')+'"').join(",")).join("\\n");
 const url=URL.createObjectURL(new Blob(["\\ufeff"+csv],{type:"text/csv"}));
 const anchor=document.createElement("a");anchor.href=url;anchor.download="sepehrsky-report.csv";anchor.click();URL.revokeObjectURL(url);
};
window.onresize=()=>drawMap(cache.countryCodes||[]);
</script>
</body>
</html>`;
}

async function handleSecurityAPI(request, env, url, ip, country, path) {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: { "allow": "GET, POST, DELETE, OPTIONS" }
    });
  }
  if (!adminOK(request, env)) return json({ error: "Unauthorized" }, 401);

  try {
    if (url.pathname === "/api/security/stats" && request.method === "GET") {
      await recordAdminLogin(env, request, ip, country);
      return json(await buildStats(env));
    }

    if (url.pathname === "/api/security/block" && request.method === "POST") {
      const body = await bodyJSON(request);
      await blockIP(env, body.ip);
      return json({ success: true, blocked: body.ip });
    }

    if (url.pathname === "/api/security/unblock" && request.method === "POST") {
      const body = await bodyJSON(request);
      await unblockIP(env, body.ip);
      return json({ success: true, unblocked: body.ip });
    }

    if (url.pathname === "/api/security/whitelist" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await setWhitelist(env, body.ip, body.enabled);
      return json({ success: true, ip: body.ip, enabled: body.enabled });
    }

    if (url.pathname === "/api/security/history" && request.method === "DELETE") {
      // Delete in pages so more than the first 5,000 events are not silently left behind.
      let deleted = 0;
      let cursor;
      do {
        const page = await env.SECURITY_KV.list({
          prefix: "event:",
          limit: 100,
          ...(cursor ? { cursor } : {})
        });
        await Promise.all(page.keys.map(key => env.SECURITY_KV.delete(key.name)));
        deleted += page.keys.length;
        cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      return json({ success: true, deleted });
    }

    if (url.pathname === "/api/security/rules" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.path !== "string" || !body.path.startsWith("/") ||
          body.path.length > 180 || !["block", "monitor"].includes(body.action)) {
        return json({ error: "Invalid rule" }, 400);
      }
      const rules = await readRules(env);
      if (rules.length >= MAX_RULES) return json({ error: "Rule limit reached" }, 400);
      rules.push({ id: crypto.randomUUID(), path: body.path, action: body.action });
      await kvPut(env, "config:rules", JSON.stringify(rules));
      return json({ success: true, rules });
    }

    if (url.pathname === "/api/security/rules" && request.method === "DELETE") {
      const id = url.searchParams.get("id");
      const rules = (await readRules(env)).filter(rule => rule.id !== id);
      await kvPut(env, "config:rules", JSON.stringify(rules));
      return json({ success: true, rules });
    }

    if (url.pathname === "/api/security/lockdown" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await kvPut(env, "config:lockdown", body.enabled ? "1" : "0");
      await saveEvent(env, {
        ip, country, path, method: request.method,
        status: body.enabled ? "LOCKDOWN_ENABLED" : "LOCKDOWN_DISABLED"
      });
      return json({ success: true, enabled: body.enabled });
    }

    return json({ error: "Not found" }, 404);
  } catch (error) {
    const status = error.message === "Invalid IP" ||
      error.message === "BODY_TOO_LARGE" ? 400 : 500;
    return json({
      error: error.message === "SECURITY_KV is not configured."
        ? error.message
        : "Invalid request or security storage error"
    }, status);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = getIP(request);
    const country = getCountry(request);
    const path = url.pathname;

    if (path === "/security" && request.method === "GET") {
      return new Response(dashboardHTML(), {
        headers: {
          "content-type": "text/html; charset=UTF-8",
          "cache-control": "no-store",
          "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
          "x-frame-options": "DENY",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer"
        }
      });
    }

    if (path.startsWith("/api/security/")) {
      return handleSecurityAPI(request, env, url, ip, country, path);
    }

    try {
      if (await readLockdown(env)) {
        return new Response("Emergency lockdown active.", {
          status: 503,
          headers: { "cache-control": "no-store", "retry-after": "60" }
        });
      }

      if (await isBlocked(env, ip)) {
        await saveEvent(env, {
          ip, country, path, method: request.method,
          status: "BLOCKED_IP"
        });
        return new Response("Access denied.", { status: 403 });
      }

      const whitelisted = await isWhitelisted(env, ip);
      if (!whitelisted && await countRate(env, ip)) {
        await suspiciousEvent(env, {
          ip, country, path, method: request.method,
          status: "RATE_LIMITED"
        });
        return new Response("Too many requests.", {
          status: 429,
          headers: { "retry-after": "60" }
        });
      }

      const rules = await readRules(env);
      const matchingRule = rules.find(rule =>
        normalizePath(path).includes(normalizePath(rule.path))
      );

      if (!whitelisted && (isSuspicious(path) || matchingRule?.action === "block")) {
        await suspiciousEvent(env, {
          ip, country, path, method: request.method,
          status: "SUSPICIOUS",
          honeypot: isSuspicious(path)
        });
        return new Response("Request blocked.", { status: 403 });
      }

      if (matchingRule?.action === "monitor") {
        await saveEvent(env, {
          ip, country, path, method: request.method,
          status: "CUSTOM_RULE_MONITOR"
        });
      }

      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
        return new Response("ASSETS binding is not configured.", { status: 503 });
      }

      const response = await env.ASSETS.fetch(request);
      await saveEvent(env, {
        ip, country, path, method: request.method,
        status: `OK_${response.status}`,
        ua: request.headers.get("user-agent") || ""
      });
      return response;
    } catch (error) {
      return new Response("Service temporarily unavailable.", {
        status: 503,
        headers: { "cache-control": "no-store" }
      });
    }
  }
};
