const ADMIN_TOKEN = "Sepehr.9094.m";

const RATE_LIMIT = 120;
const RATE_WINDOW_MS = 60_000;
const EVENT_TTL_SECONDS = 60 * 60 * 24 * 7;
const MAX_BODY_BYTES = 16_384;
const AUTO_BLOCK_THRESHOLD = 5;
const AUTO_BLOCK_WINDOW_MS = 10 * 60_000;
const AUTO_BLOCK_TTL_SECONDS = 60 * 60;

const suspiciousPatterns = [
  "/.env", "/.git/", "/wp-admin", "/wp-login",
  "/phpmyadmin", "/adminer", "/config.php", "/xmlrpc.php"
];

const rateMap = new Map();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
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
  try { return decodeURIComponent(path).toLowerCase(); }
  catch { return path.toLowerCase(); }
}

function isSuspicious(path) {
  const p = normalizePath(path);
  return suspiciousPatterns.some(pattern => p.includes(pattern));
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
  const countSide = side => side ? side.split(":").filter(Boolean) : [];
  const left = countSide(halves[0]);
  const right = halves.length === 2 ? countSide(halves[1]) : [];
  const all = [...left, ...right];
  if (all.some(part => part.length > 4 || !/^[0-9a-fA-F]{1,4}$/.test(part))) return false;
  return halves.length === 2 ? all.length < 8 : all.length === 8;
}

function validIP(ip) {
  if (typeof ip !== "string") return false;
  const value = ip.trim();
  if (!value || value.length > 45 || value !== ip) return false;
  return value.includes(".") ? validIPv4(value) : validIPv6(value);
}

function constantTimeEqual(a, b) {
  const encoder = new TextEncoder();
  const aa = encoder.encode(String(a));
  const bb = encoder.encode(String(b));
  let diff = aa.length ^ bb.length;
  const length = Math.max(aa.length, bb.length);
  for (let i = 0; i < length; i++) diff |= (aa[i] || 0) ^ (bb[i] || 0);
  return diff === 0;
}

function checkAdmin(request) {
  const authorization = request.headers.get("Authorization") || "";
  const supplied = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  return constantTimeEqual(supplied, ADMIN_TOKEN);
}

function clientRateLimited(ip) {
  const now = Date.now();
  for (const [key, value] of rateMap) {
    if (now - value.start >= RATE_WINDOW_MS * 2) rateMap.delete(key);
  }
  const item = rateMap.get(ip);
  if (!item || now - item.start >= RATE_WINDOW_MS) {
    rateMap.set(ip, { start: now, count: 1 });
    return false;
  }
  item.count++;
  return item.count > RATE_LIMIT;
}

async function rateLimited(env, ip) {
  if (!ip || ip === "unknown") return false;
  const now = Date.now();
  const minute = Math.floor(now / RATE_WINDOW_MS);
  if (env.SECURITY_KV) {
    const key = `rate:${minute}:${encodeURIComponent(ip)}`;
    try {
      const current = Number(await env.SECURITY_KV.get(key) || 0);
      await env.SECURITY_KV.put(key, String(current + 1), { expirationTtl: 120 });
      return current + 1 > RATE_LIMIT;
    } catch {
      return clientRateLimited(ip);
    }
  }
  return clientRateLimited(ip);
}

async function saveSecurityEvent(env, event) {
  if (!env.SECURITY_KV) return;
  const id = `${Date.now()}-${crypto.randomUUID()}`;
  const normalized = { time: Date.now(), method: "GET", status: "OK", ...event };
  await env.SECURITY_KV.put(`event:${id}`, JSON.stringify(normalized), {
    expirationTtl: EVENT_TTL_SECONDS
  });
  const day = new Date().toISOString().slice(0, 10);
  const statKey = `stat:requests:${day}`;
  const current = Number(await env.SECURITY_KV.get(statKey) || 0);
  await env.SECURITY_KV.put(statKey, String(current + 1), {
    expirationTtl: EVENT_TTL_SECONDS
  });
}

async function isBlocked(env, ip) {
  if (!env.SECURITY_KV || ip === "unknown") return false;
  return (await env.SECURITY_KV.get(`block:${ip}`)) === "1";
}

async function isWhitelisted(env, ip) {
  if (!env.SECURITY_KV || ip === "unknown") return false;
  return (await env.SECURITY_KV.get(`allow:${ip}`)) === "1";
}

async function blockIP(env, ip, ttlSeconds = null) {
  if (!env.SECURITY_KV) throw new Error("SECURITY_KV is not configured.");
  await env.SECURITY_KV.put(`block:${ip}`, "1", ttlSeconds ? { expirationTtl: ttlSeconds } : {});
}

async function unblockIP(env, ip) {
  if (!env.SECURITY_KV) throw new Error("SECURITY_KV is not configured.");
  await env.SECURITY_KV.delete(`block:${ip}`);
}

async function setWhitelist(env, ip, enabled) {
  if (!env.SECURITY_KV) throw new Error("SECURITY_KV is not configured.");
  if (enabled) {
    await env.SECURITY_KV.put(`allow:${ip}`, "1");
    await env.SECURITY_KV.delete(`block:${ip}`);
  } else {
    await env.SECURITY_KV.delete(`allow:${ip}`);
  }
}

async function listKeys(env, prefix, max = 500) {
  if (!env.SECURITY_KV) return [];
  const keys = [];
  let cursor;
  do {
    const result = await env.SECURITY_KV.list({ prefix, limit: 100, ...(cursor ? { cursor } : {}) });
    keys.push(...result.keys);
    cursor = result.list_complete ? undefined : result.cursor;
  } while (cursor && keys.length < max);
  return keys.slice(0, max);
}

async function listBlockedIPs(env) {
  const keys = await listKeys(env, "block:", 1000);
  return keys.map(key => key.name.slice(6));
}

async function listWhitelistedIPs(env) {
  const keys = await listKeys(env, "allow:", 1000);
  return keys.map(key => key.name.slice(6));
}

async function getRecentEvents(env, max = 500) {
  if (!env.SECURITY_KV) return [];
  const keys = await listKeys(env, "event:", max);
  const events = await Promise.all(keys.map(async key => {
    const value = await env.SECURITY_KV.get(key.name);
    if (!value) return null;
    try { return JSON.parse(value); } catch { return null; }
  }));
  return events.filter(Boolean).sort((a, b) => (b.time || 0) - (a.time || 0)).slice(0, 100);
}

async function recordSuspiciousAndMaybeBlock(env, event) {
  await saveSecurityEvent(env, event);
  if (!env.SECURITY_KV || !event.ip || event.ip === "unknown") return;
  if (await isWhitelisted(env, event.ip)) return;
  const key = `suscount:${event.ip}`;
  const now = Date.now();
  let state = { start: now, count: 0 };
  try {
    const raw = await env.SECURITY_KV.get(key);
    if (raw) state = JSON.parse(raw);
  } catch {}
  if (now - state.start > AUTO_BLOCK_WINDOW_MS) state = { start: now, count: 0 };
  state.count++;
  await env.SECURITY_KV.put(key, JSON.stringify(state), { expirationTtl: 900 });
  if (state.count >= AUTO_BLOCK_THRESHOLD) {
    await blockIP(env, event.ip, AUTO_BLOCK_TTL_SECONDS);
    await saveSecurityEvent(env, {
      time: now, ip: event.ip, country: event.country || "XX",
      path: event.path || "", method: event.method || "",
      suspicious: true, status: "AUTO_BLOCKED"
    });
  }
}

async function readJSON(request) {
  const contentLength = Number(request.headers.get("content-length") || 0);
  if (contentLength > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) throw new Error("BODY_TOO_LARGE");
  return JSON.parse(text);
}

function safeError(error) {
  if (error && error.message === "SECURITY_KV is not configured.") return error.message;
  return "Internal security storage error.";
}

function securityDashboard() {
  return new Response(`<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SepehrSky Security</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:Arial,sans-serif;background:#07111f;color:white}
header{padding:24px;background:#0c1b2e;border-bottom:1px solid #20344d}h1{margin:0}
main{max-width:1150px;margin:auto;padding:20px}.login,.panel{background:#0c1b2e;border:1px solid #20344d;border-radius:18px;padding:20px;margin-bottom:20px}
input{width:100%;padding:13px;margin:8px 0;border-radius:10px;border:1px solid #304967;background:#07111f;color:white;outline:none}
input:focus{border-color:#4c91d9}button{border:0;border-radius:10px;padding:11px 16px;cursor:pointer;margin:4px;font-weight:bold}
button:disabled{opacity:.5;cursor:not-allowed}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:15px}
.card{background:#101f33;border-radius:15px;padding:20px}.number{font-size:30px;font-weight:bold;margin-top:8px}
.table-wrap{width:100%;overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:750px}
th,td{text-align:right;padding:11px;border-bottom:1px solid #20344d}th{color:#8db7df}
.small{opacity:.7;font-size:13px}.hidden{display:none!important}.danger{background:#8b2635;color:white}
.success{background:#16794b;color:white}.refresh{background:#24486b;color:white}.status-normal{color:#55e69b;font-weight:bold}
.status-blocked{color:#ff7184;font-weight:bold}.ip{direction:ltr;text-align:right;font-family:monospace}
#loginMsg{color:#ff7184;min-height:20px}#toast{position:fixed;bottom:20px;left:20px;background:#10243b;border:1px solid #31506f;padding:14px 18px;border-radius:12px;display:none;z-index:9999}
.chart-wrap{width:100%;min-height:240px;overflow:hidden}
</style></head><body>
<header><h1>🛡️ SepehrSky Security</h1><div class="small">Private security dashboard</div></header>
<main>
<section id="login" class="login"><h2>🔐 ورود مدیر</h2><form id="loginForm"><input id="token" type="password" placeholder="Admin token" autocomplete="off"><button id="loginButton" type="submit">🔐 ورود</button></form><p id="loginMsg"></p></section>
<section id="dashboard" class="hidden">
<div class="grid"><div class="card">👥 Requests<div id="requests" class="number">—</div></div><div class="card">🌍 Countries<div id="countries" class="number">—</div></div><div class="card">🚨 Suspicious<div id="suspicious" class="number">—</div></div><div class="card">🚫 Blocked<div id="blocked" class="number">—</div></div></div>

<div class="panel">
  <h2>📈 Website Traffic Analytics</h2>
  <div class="small">Daily recorded requests - Last 7 days</div>
  <div class="chart-wrap">
    <canvas id="trafficChart" role="img" aria-label="Daily website requests for the last seven days" style="width:100%;height:240px;display:block"></canvas>
  </div>
</div>

<div class="panel">
  <h2>🗑️ History Management</h2>
  <div class="small">Delete security event history. Daily traffic statistics, IP blocks and whitelist entries will be preserved.</div>
  <button id="deleteHistoryButton" class="danger" type="button">🗑️ Delete History</button>
</div>

<div class="panel"><h2>🚫 مدیریت IP</h2><input id="blockIP" placeholder="IP address" dir="ltr" autocomplete="off"><button id="manualBlockButton" class="danger" type="button">🚫 Block IP</button><button id="refreshButton" class="refresh" type="button">🔄 Refresh</button><button id="exportButton" class="refresh" type="button">📥 Export CSV</button></div>
<div class="panel"><h2>🌐 IP Security List</h2><div class="small">از این قسمت می‌توانی IPهای ثبت‌شده را مدیریت کنی.</div><br><div class="table-wrap"><table><thead><tr><th>IP</th><th>Country</th><th>Status</th><th>Action</th></tr></thead><tbody id="ipTable"></tbody></table></div></div>
<div class="panel"><h2>🚨 Recent Security Events</h2><input id="eventSearch" placeholder="جست‌وجو بر اساس IP، مسیر یا کشور"><div class="table-wrap"><table><thead><tr><th>IP</th><th>Country</th><th>Path</th><th>Status</th><th>Time</th></tr></thead><tbody id="events"></tbody></table></div></div>
<div class="panel"><h2>✅ IP Whitelist</h2><div class="table-wrap"><table><thead><tr><th>IP</th><th>Action</th></tr></thead><tbody id="allowTable"></tbody></table></div></div>
</section></main><div id="toast"></div>
<script>
let auth="";let cachedEvents=[];let cachedTraffic=[];
function el(id){return document.getElementById(id)}
function toast(message){el("toast").textContent=message;el("toast").style.display="block";setTimeout(()=>el("toast").style.display="none",2500)}
async function api(url,options={}){return fetch(url,{...options,headers:{...(options.headers||{}),Authorization:"Bearer "+auth},cache:"no-store"})}
async function login(){const token=el("token").value.trim(),msg=el("loginMsg"),button=el("loginButton");if(!token){msg.textContent="⚠️ توکن را وارد کن";return}button.disabled=true;button.textContent="⏳ در حال بررسی...";msg.textContent="";try{const response=await fetch("/api/security/stats",{headers:{Authorization:"Bearer "+token},cache:"no-store"});if(!response.ok){msg.textContent=response.status===401?"❌ توکن اشتباه است":"❌ خطای سرور: "+response.status;return}auth=token;el("login").classList.add("hidden");el("dashboard").classList.remove("hidden");await loadData()}catch(e){msg.textContent="❌ خطا در اتصال به Worker";auth=""}finally{button.disabled=false;button.textContent="🔐 ورود"}}
el("loginForm").addEventListener("submit",e=>{e.preventDefault();login()});
function makeCell(tr,value,cls=""){const td=document.createElement("td");td.textContent=value??"";if(cls)td.className=cls;tr.appendChild(td);return td}

function drawTrafficChart(data) {
  const canvas = el("trafficChart");
  if (!canvas) return;

  const width = Math.max(canvas.clientWidth || 600, 280);
  const height = 240;
  const dpr = window.devicePixelRatio || 1;
  const ctx = canvas.getContext("2d");

  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const pad = { left: 42, right: 16, top: 24, bottom: 34 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const values = data.map(item => Math.max(0, Number(item.visits) || 0));
  const maxValue = Math.max(...values, 1);
  const points = data.map((item, index) => ({
    x: pad.left + (data.length <= 1 ? plotW / 2 : index * plotW / (data.length - 1)),
    y: pad.top + plotH - (values[index] / maxValue) * plotH,
    value: values[index],
    date: String(item.date || "").slice(5)
  }));

  ctx.font = "11px Arial";
  ctx.textAlign = "right";
  ctx.fillStyle = "#9bb5d0";
  ctx.strokeStyle = "#29425f";
  ctx.lineWidth = 1;

  for (let i = 0; i <= 3; i++) {
    const y = pad.top + i * plotH / 3;
    const label = Math.round(maxValue * (3 - i) / 3);
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(String(label), pad.left - 8, y + 4);
  }

  if (!points.length) return;

  // Filled area under the line.
  const gradient = ctx.createLinearGradient(0, pad.top, 0, height - pad.bottom);
  gradient.addColorStop(0, "rgba(32,207,255,0.28)");
  gradient.addColorStop(1, "rgba(32,207,255,0.01)");
  ctx.beginPath();
  ctx.moveTo(points[0].x, height - pad.bottom);
  points.forEach(point => ctx.lineTo(point.x, point.y));
  ctx.lineTo(points[points.length - 1].x, height - pad.bottom);
  ctx.closePath();
  ctx.fillStyle = gradient;
  ctx.fill();

  ctx.beginPath();
  points.forEach((point, index) => {
    if (index === 0) ctx.moveTo(point.x, point.y);
    else ctx.lineTo(point.x, point.y);
  });
  ctx.strokeStyle = "#20cfff";
  ctx.lineWidth = 3;
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.stroke();

  points.forEach(point => {
    ctx.beginPath();
    ctx.arc(point.x, point.y, 4, 0, Math.PI * 2);
    ctx.fillStyle = "#20cfff";
    ctx.fill();
    ctx.strokeStyle = "#07111f";
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.textAlign = "center";
    ctx.fillStyle = "#ffffff";
    ctx.font = "11px Arial";
    ctx.fillText(String(point.value), point.x, Math.max(13, point.y - 11));

    ctx.fillStyle = "#9bb5d0";
    ctx.fillText(point.date, point.x, height - 9);
  });
}

async function loadData(){try{const response=await api("/api/security/stats");if(response.status===401){auth="";el("dashboard").classList.add("hidden");el("login").classList.remove("hidden");el("loginMsg").textContent="❌ نشست مدیر معتبر نیست";return}if(!response.ok){toast("❌ دریافت اطلاعات ناموفق بود");return}const data=await response.json();cachedEvents=data.events||[];cachedTraffic=data.traffic||[];drawTrafficChart(cachedTraffic);el("requests").textContent=data.requests??0;el("countries").textContent=data.countries??0;el("suspicious").textContent=data.suspicious??0;el("blocked").textContent=data.blocked??0;const blocked=new Set(data.blockedIPs||[]),allowed=new Set(data.whitelistedIPs||[]),ipMap=new Map();for(const event of cachedEvents){if(event.ip&&!ipMap.has(event.ip))ipMap.set(event.ip,event)}for(const ip of [...blocked,...allowed])if(!ipMap.has(ip))ipMap.set(ip,{ip,country:"—"});const body=el("ipTable");body.replaceChildren();if(!ipMap.size){const tr=document.createElement("tr");makeCell(tr,"هنوز IP ثبت‌شده‌ای وجود ندارد.");body.appendChild(tr)}for(const [ip,event] of ipMap){const tr=document.createElement("tr");makeCell(tr,ip,"ip");makeCell(tr,event.country||"XX");const status=blocked.has(ip)?"🚫 Blocked":allowed.has(ip)?"✅ Whitelisted":"🟢 Normal";makeCell(tr,status,blocked.has(ip)?"status-blocked":"status-normal");const td=document.createElement("td"),button=document.createElement("button");button.type="button";button.className=blocked.has(ip)?"success":"danger";button.textContent=blocked.has(ip)?"🟢 Unblock":"🚫 Block";button.addEventListener("click",()=>blocked.has(ip)?unblockIP(ip):blockIP(ip));td.appendChild(button);tr.appendChild(td);body.appendChild(tr)}const eventsBody=el("events");eventsBody.replaceChildren();renderEvents();const allowBody=el("allowTable");allowBody.replaceChildren();for(const ip of data.whitelistedIPs||[]){const tr=document.createElement("tr");makeCell(tr,ip,"ip");const td=document.createElement("td"),b=document.createElement("button");b.className="danger";b.textContent="حذف از فهرست سفید";b.addEventListener("click",()=>whitelist(ip,false));td.appendChild(b);tr.appendChild(td);allowBody.appendChild(tr)}}catch(e){console.error(e);toast("❌ خطا در دریافت اطلاعات")}}
function renderEvents(){const query=el("eventSearch").value.trim().toLowerCase(),body=el("events");body.replaceChildren();const filtered=cachedEvents.filter(e=>[e.ip,e.country,e.path,e.status].join(" ").toLowerCase().includes(query));if(!filtered.length){const tr=document.createElement("tr");makeCell(tr,"رویدادی برای نمایش وجود ندارد.");body.appendChild(tr);return}for(const event of filtered){const tr=document.createElement("tr");makeCell(tr,event.ip);makeCell(tr,event.country);makeCell(tr,event.path);makeCell(tr,event.status);makeCell(tr,event.time?new Date(event.time).toLocaleString():"");body.appendChild(tr)}}
el("eventSearch").addEventListener("input",renderEvents);
async function blockIP(ip){if(!ip||!confirm("آیا مطمئنی می‌خواهی این IP مسدود شود؟\\n\\n"+ip))return;try{const r=await api("/api/security/block",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ip})});if(r.ok){toast("🚫 IP مسدود شد");await loadData()}else toast("❌ Block ناموفق بود")}catch(e){toast("❌ خطا در Block کردن IP")}}
async function unblockIP(ip){if(!ip||!confirm("آیا می‌خواهی این IP آزاد شود؟\\n\\n"+ip))return;try{const r=await api("/api/security/unblock",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ip})});if(r.ok){toast("🟢 IP آزاد شد");await loadData()}else toast("❌ Unblock ناموفق بود")}catch(e){toast("❌ خطا در Unblock کردن IP")}}
async function whitelist(ip,enabled=true){try{const r=await api("/api/security/whitelist",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ip,enabled})});if(r.ok){toast(enabled?"✅ IP به فهرست سفید اضافه شد":"IP از فهرست سفید حذف شد");await loadData()}else toast("❌ عملیات ناموفق بود")}catch(e){toast("❌ خطا در تغییر فهرست سفید")}}
function validIPClient(ip){return ip.length<=45&&/^[0-9a-fA-F:.]+$/.test(ip)}
el("manualBlockButton").addEventListener("click",async()=>{const input=el("blockIP"),ip=input.value.trim();if(!validIPClient(ip)){toast("⚠️ IP معتبر وارد کن");return}await blockIP(ip);input.value=""});
el("refreshButton").addEventListener("click",loadData);
el("exportButton").addEventListener("click",()=>{const rows=[["IP","Country","Path","Method","Status","Time"],...cachedEvents.map(e=>[e.ip,e.country,e.path,e.method,e.status,e.time?new Date(e.time).toISOString():""])];const csv=rows.map(row=>row.map(v=>'"'+String(v??"").replace(/"/g,'""')+'"').join(",")).join("\\r\\n");const blob=new Blob(["\\uFEFF"+csv],{type:"text/csv;charset=utf-8"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="sepehrsky-security-events.csv";a.click();URL.revokeObjectURL(url)});

el("deleteHistoryButton").addEventListener("click", async () => {
  if (!confirm("تمام تاریخچه رویدادهای امنیتی حذف شود؟ این کار قابل بازگشت نیست. آمار نمودار و فهرست‌های IP حفظ می‌شوند.")) return;
  const button = el("deleteHistoryButton");
  button.disabled = true;
  try {
    const response = await api("/api/security/history", { method: "DELETE" });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || !result.success) {
      toast(result.error || "❌ حذف تاریخچه ناموفق بود");
      return;
    }
    toast("تعداد " + result.deleted + " رویداد حذف شد");
    await loadData();
  } catch (error) {
    toast("❌ خطا در حذف تاریخچه");
  } finally {
    button.disabled = false;
  }
});

window.addEventListener("resize", () => drawTrafficChart(cachedTraffic));
</script></body></html>`, {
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ip = getIP(request);
    const country = getCountry(request);
    const path = url.pathname;

    if (path === "/security" && request.method === "GET") return securityDashboard();

    if (path.startsWith("/api/security/")) {
      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: { "allow": "GET, POST, DELETE, OPTIONS" } });
      }
      if (!checkAdmin(request)) {
        try {
          if (env.SECURITY_KV && ip !== "unknown") {
            const key = `authfail:${ip}`;
            const count = Number(await env.SECURITY_KV.get(key) || 0) + 1;
            await env.SECURITY_KV.put(key, String(count), { expirationTtl: 900 });
            if (count > 20) return json({ error: "Too many authentication attempts" }, 429, { "retry-after": "900" });
          }
        } catch {}
        return json({ error: "Unauthorized" }, 401);
      }
      if (env.SECURITY_KV && ip !== "unknown") {
        try { await env.SECURITY_KV.delete(`authfail:${ip}`); } catch {}
      }

      // Delete only event records. Preserve stat:, block:, allow: and other KV data.
      if (path === "/api/security/history" && request.method === "DELETE") {
        try {
          if (!env.SECURITY_KV) {
            return json({ error: "SECURITY_KV is not configured." }, 503);
          }

          let cursor;
          let deleted = 0;

          do {
            const result = await env.SECURITY_KV.list({
              prefix: "event:",
              limit: 1000,
              ...(cursor ? { cursor } : {})
            });

            const names = result.keys.map(key => key.name);
            for (let i = 0; i < names.length; i += 100) {
              const batch = names.slice(i, i + 100);
              await Promise.all(batch.map(name => env.SECURITY_KV.delete(name)));
              deleted += batch.length;
            }

            cursor = result.list_complete ? undefined : result.cursor;
          } while (cursor);

          return json({
            success: true,
            deleted,
            message: "Security event history deleted. Traffic statistics were preserved."
          });
        } catch (error) {
          return json({ error: safeError(error) }, 500);
        }
      }

      if (path === "/api/security/stats" && request.method === "GET") {
        try {
          const [events, blockedIPs, whitelistedIPs] = await Promise.all([
            getRecentEvents(env), listBlockedIPs(env), listWhitelistedIPs(env)
          ]);
          const countries = new Set(events.map(e => e.country).filter(Boolean));
          let requestTotal = 0;
          const traffic = [];

          if (env.SECURITY_KV) {
            // Reuse these seven reads for both the total and the chart.
            for (let offset = 6; offset >= 0; offset--) {
              const day = new Date(Date.now() - offset * 86400000).toISOString().slice(0, 10);
              const visits = Number(await env.SECURITY_KV.get(`stat:requests:${day}`) || 0);
              requestTotal += visits;
              traffic.push({ date: day, visits });
            }
          }

          return json({
            requests: requestTotal,
            countries: countries.size,
            suspicious: events.filter(e => e.suspicious).length,
            blocked: blockedIPs.length,
            blockedIPs,
            whitelistedIPs,
            events,
            traffic
          });
        } catch (error) { return json({ error: safeError(error) }, 500); }
      }

      if (path === "/api/security/block" && request.method === "POST") {
        try {
          const body = await readJSON(request);
          const targetIP = typeof body.ip === "string" ? body.ip.trim() : "";
          if (!validIP(targetIP)) return json({ error: "Invalid IP" }, 400);
          await blockIP(env, targetIP);
          return json({ success: true, blocked: targetIP });
        } catch (error) {
          return json({ error: error.message === "BODY_TOO_LARGE" ? "Request body too large" : error.message === "Unexpected end of JSON input" ? "Invalid JSON" : safeError(error) }, 400);
        }
      }

      if (path === "/api/security/unblock" && request.method === "POST") {
        try {
          const body = await readJSON(request);
          const targetIP = typeof body.ip === "string" ? body.ip.trim() : "";
          if (!validIP(targetIP)) return json({ error: "Invalid IP" }, 400);
          await unblockIP(env, targetIP);
          return json({ success: true, unblocked: targetIP });
        } catch (error) {
          return json({ error: error.message === "BODY_TOO_LARGE" ? "Request body too large" : "Invalid request or KV error" }, 400);
        }
      }

      if (path === "/api/security/whitelist" && request.method === "POST") {
        try {
          const body = await readJSON(request);
          const targetIP = typeof body.ip === "string" ? body.ip.trim() : "";
          if (!validIP(targetIP) || typeof body.enabled !== "boolean") return json({ error: "Invalid IP or enabled value" }, 400);
          await setWhitelist(env, targetIP, body.enabled);
          return json({ success: true, ip: targetIP, enabled: body.enabled });
        } catch { return json({ error: "Invalid request or KV error" }, 400); }
      }
      return json({ error: "Not found" }, 404);
    }

    try {
      if (await isBlocked(env, ip)) {
        try {
          await saveSecurityEvent(env, {
            ip, country, path, method: request.method,
            suspicious: false, status: "BLOCKED_IP"
          });
        } catch {}
        return new Response("Access denied.", {
          status: 403,
          headers: {
            "content-type": "text/plain; charset=UTF-8",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff"
          }
        });
      }

      if (!(await isWhitelisted(env, ip))) {
        if (await rateLimited(env, ip)) {
          await recordSuspiciousAndMaybeBlock(env, {
            ip, country, path, method: request.method,
            suspicious: true, status: "RATE_LIMITED"
          });
          return new Response("Too many requests.", {
            status: 429,
            headers: { "retry-after": "60", "cache-control": "no-store" }
          });
        }
      }

      if (isSuspicious(path)) {
        await recordSuspiciousAndMaybeBlock(env, {
          ip, country, path, method: request.method,
          suspicious: true, status: "SUSPICIOUS"
        });
        return new Response("Request blocked.", {
          status: 403, headers: { "cache-control": "no-store" }
        });
      }

      const response = await env.ASSETS.fetch(request);
      try {
        await saveSecurityEvent(env, {
          ip, country, path, method: request.method,
          suspicious: false, status: `OK_${response.status}`
        });
      } catch {}
      return response;
    } catch (error) {
      try {
        await saveSecurityEvent(env, {
          ip, country, path, method: request.method,
          suspicious: false, status: "WORKER_ERROR"
        });
      } catch {}
      return new Response("Service temporarily unavailable.", {
        status: 503,
        headers: { "content-type": "text/plain; charset=UTF-8", "cache-control": "no-store" }
      });
    }
  }
};
