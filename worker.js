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

const TRUSTED_BOTS = [
  "Googlebot", "Bingbot", "YandexBot", "DuckDuckBot",
  "Baiduspider", "Applebot", "Slurp", "Twitterbot",
  "facebookexternalhit", "LinkedInBot", "TelegramBot"
];

const GOOGLEBOT_IP_PREFIXES = [
  "66.249.64.", "66.249.65.", "66.249.66.", "66.249.67.",
  "66.249.68.", "66.249.69.", "66.249.70.", "66.249.71.",
  "66.249.72.", "66.249.73.", "66.249.74.", "66.249.75.",
  "66.249.76.", "66.249.77.", "66.249.78.", "66.249.79.",
  "66.249.80.", "66.249.81.", "66.249.82.", "66.249.83.",
  "66.249.84.", "66.249.85.", "66.249.86.", "66.249.87.",
  "66.249.88.", "66.249.89.", "66.249.90.", "66.249.91.",
  "66.249.92.", "66.249.93.", "66.249.94.", "66.249.95.",
  "64.233.", "72.14.192.", "72.14.193.", "72.14.194.", "72.14.195."
];

const ALL_COUNTRIES = [
  { code: "AF", name: "Afghanistan" }, { code: "AL", name: "Albania" }, { code: "DZ", name: "Algeria" },
  { code: "AD", name: "Andorra" }, { code: "AO", name: "Angola" }, { code: "AG", name: "Antigua and Barbuda" },
  { code: "AR", name: "Argentina" }, { code: "AM", name: "Armenia" }, { code: "AU", name: "Australia" },
  { code: "AT", name: "Austria" }, { code: "AZ", name: "Azerbaijan" }, { code: "BS", name: "Bahamas" },
  { code: "BH", name: "Bahrain" }, { code: "BD", name: "Bangladesh" }, { code: "BB", name: "Barbados" },
  { code: "BY", name: "Belarus" }, { code: "BE", name: "Belgium" }, { code: "BZ", name: "Belize" },
  { code: "BJ", name: "Benin" }, { code: "BT", name: "Bhutan" }, { code: "BO", name: "Bolivia" },
  { code: "BA", name: "Bosnia and Herzegovina" }, { code: "BW", name: "Botswana" }, { code: "BR", name: "Brazil" },
  { code: "BN", name: "Brunei" }, { code: "BG", name: "Bulgaria" }, { code: "BF", name: "Burkina Faso" },
  { code: "BI", name: "Burundi" }, { code: "CV", name: "Cabo Verde" }, { code: "KH", name: "Cambodia" },
  { code: "CM", name: "Cameroon" }, { code: "CA", name: "Canada" }, { code: "CF", name: "Central African Republic" },
  { code: "TD", name: "Chad" }, { code: "CL", name: "Chile" }, { code: "CN", name: "China" },
  { code: "CO", name: "Colombia" }, { code: "KM", name: "Comoros" }, { code: "CG", name: "Congo" },
  { code: "CD", name: "Congo (DRC)" }, { code: "CR", name: "Costa Rica" }, { code: "CI", name: "Côte d'Ivoire" },
  { code: "HR", name: "Croatia" }, { code: "CU", name: "Cuba" }, { code: "CY", name: "Cyprus" },
  { code: "CZ", name: "Czechia" }, { code: "DK", name: "Denmark" }, { code: "DJ", name: "Djibouti" },
  { code: "DM", name: "Dominica" }, { code: "DO", name: "Dominican Republic" }, { code: "EC", name: "Ecuador" },
  { code: "EG", name: "Egypt" }, { code: "SV", name: "El Salvador" }, { code: "GQ", name: "Equatorial Guinea" },
  { code: "ER", name: "Eritrea" }, { code: "EE", name: "Estonia" }, { code: "SZ", name: "Eswatini" },
  { code: "ET", name: "Ethiopia" }, { code: "FJ", name: "Fiji" }, { code: "FI", name: "Finland" },
  { code: "FR", name: "France" }, { code: "GA", name: "Gabon" }, { code: "GM", name: "Gambia" },
  { code: "GE", name: "Georgia" }, { code: "DE", name: "Germany" }, { code: "GH", name: "Ghana" },
  { code: "GR", name: "Greece" }, { code: "GD", name: "Grenada" }, { code: "GT", name: "Guatemala" },
  { code: "GN", name: "Guinea" }, { code: "GW", name: "Guinea-Bissau" }, { code: "GY", name: "Guyana" },
  { code: "HT", name: "Haiti" }, { code: "HN", name: "Honduras" }, { code: "HU", name: "Hungary" },
  { code: "IS", name: "Iceland" }, { code: "IN", name: "India" }, { code: "ID", name: "Indonesia" },
  { code: "IR", name: "Iran" }, { code: "IQ", name: "Iraq" }, { code: "IE", name: "Ireland" },
  { code: "IL", name: "Israel" }, { code: "IT", name: "Italy" }, { code: "JM", name: "Jamaica" },
  { code: "JP", name: "Japan" }, { code: "JO", name: "Jordan" }, { code: "KZ", name: "Kazakhstan" },
  { code: "KE", name: "Kenya" }, { code: "KI", name: "Kiribati" }, { code: "KP", name: "North Korea" },
  { code: "KR", name: "South Korea" }, { code: "KW", name: "Kuwait" }, { code: "KG", name: "Kyrgyzstan" },
  { code: "LA", name: "Laos" }, { code: "LV", name: "Latvia" }, { code: "LB", name: "Lebanon" },
  { code: "LS", name: "Lesotho" }, { code: "LR", name: "Liberia" }, { code: "LY", name: "Libya" },
  { code: "LI", name: "Liechtenstein" }, { code: "LT", name: "Lithuania" }, { code: "LU", name: "Luxembourg" },
  { code: "MG", name: "Madagascar" }, { code: "MW", name: "Malawi" }, { code: "MY", name: "Malaysia" },
  { code: "MV", name: "Maldives" }, { code: "ML", name: "Mali" }, { code: "MT", name: "Malta" },
  { code: "MH", name: "Marshall Islands" }, { code: "MR", name: "Mauritania" }, { code: "MU", name: "Mauritius" },
  { code: "MX", name: "Mexico" }, { code: "FM", name: "Micronesia" }, { code: "MD", name: "Moldova" },
  { code: "MC", name: "Monaco" }, { code: "MN", name: "Mongolia" }, { code: "ME", name: "Montenegro" },
  { code: "MA", name: "Morocco" }, { code: "MZ", name: "Mozambique" }, { code: "MM", name: "Myanmar" },
  { code: "NA", name: "Namibia" }, { code: "NR", name: "Nauru" }, { code: "NP", name: "Nepal" },
  { code: "NL", name: "Netherlands" }, { code: "NZ", name: "New Zealand" }, { code: "NI", name: "Nicaragua" },
  { code: "NE", name: "Niger" }, { code: "NG", name: "Nigeria" }, { code: "MK", name: "North Macedonia" },
  { code: "NO", name: "Norway" }, { code: "OM", name: "Oman" }, { code: "PK", name: "Pakistan" },
  { code: "PW", name: "Palau" }, { code: "PS", name: "Palestine" }, { code: "PA", name: "Panama" },
  { code: "PG", name: "Papua New Guinea" }, { code: "PY", name: "Paraguay" }, { code: "PE", name: "Peru" },
  { code: "PH", name: "Philippines" }, { code: "PL", name: "Poland" }, { code: "PT", name: "Portugal" },
  { code: "QA", name: "Qatar" }, { code: "RO", name: "Romania" }, { code: "RU", name: "Russia" },
  { code: "RW", name: "Rwanda" }, { code: "KN", name: "Saint Kitts and Nevis" }, { code: "LC", name: "Saint Lucia" },
  { code: "VC", name: "Saint Vincent and the Grenadines" }, { code: "WS", name: "Samoa" }, { code: "SM", name: "San Marino" },
  { code: "ST", name: "Sao Tome and Principe" }, { code: "SA", name: "Saudi Arabia" }, { code: "SN", name: "Senegal" },
  { code: "RS", name: "Serbia" }, { code: "SC", name: "Seychelles" }, { code: "SL", name: "Sierra Leone" },
  { code: "SG", name: "Singapore" }, { code: "SK", name: "Slovakia" }, { code: "SI", name: "Slovenia" },
  { code: "SB", name: "Solomon Islands" }, { code: "SO", name: "Somalia" }, { code: "ZA", name: "South Africa" },
  { code: "SS", name: "South Sudan" }, { code: "ES", name: "Spain" }, { code: "LK", name: "Sri Lanka" },
  { code: "SD", name: "Sudan" }, { code: "SR", name: "Suriname" }, { code: "SE", name: "Sweden" },
  { code: "CH", name: "Switzerland" }, { code: "SY", name: "Syria" }, { code: "TW", name: "Taiwan" },
  { code: "TJ", name: "Tajikistan" }, { code: "TZ", name: "Tanzania" }, { code: "TH", name: "Thailand" },
  { code: "TL", name: "Timor-Leste" }, { code: "TG", name: "Togo" }, { code: "TO", name: "Tonga" },
  { code: "TT", name: "Trinidad and Tobago" }, { code: "TN", name: "Tunisia" }, { code: "TR", name: "Turkey" },
  { code: "TM", name: "Turkmenistan" }, { code: "TV", name: "Tuvalu" }, { code: "UG", name: "Uganda" },
  { code: "UA", name: "Ukraine" }, { code: "AE", name: "United Arab Emirates" }, { code: "GB", name: "United Kingdom" },
  { code: "US", name: "United States" }, { code: "UY", name: "Uruguay" }, { code: "UZ", name: "Uzbekistan" },
  { code: "VU", name: "Vanuatu" }, { code: "VA", name: "Vatican City" }, { code: "VE", name: "Venezuela" },
  { code: "VN", name: "Vietnam" }, { code: "YE", name: "Yemen" }, { code: "ZM", name: "Zambia" },
  { code: "ZW", name: "Zimbabwe" }
];

function isTrustedBot(request, ip) {
  const ua = request.headers.get("user-agent") || "";
  const claimsToBeBot = TRUSTED_BOTS.some(bot => ua.includes(bot));
  if (!claimsToBeBot) return false;
  if (ua.includes("Googlebot")) {
    return GOOGLEBOT_IP_PREFIXES.some(prefix => ip.startsWith(prefix));
  }
  return true;
}

// ============================================================
// ✅ NEW: Branded Error Page (exact screenshot design)
// ============================================================
function renderErrorPage(status, codeText, description) {
  return new Response(`<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Error ${status} (Forbidden)</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    background: #ffffff;
    color: #111111;
    font-family: "Segoe UI", Roboto, -apple-system, BlinkMacSystemFont, Arial, sans-serif;
    padding: 28px 22px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
  }
  .brand {
    color: #1da1f2;
    font-size: 32px;
    font-weight: 400;
    letter-spacing: -0.3px;
    margin-bottom: 34px;
  }
  .code-line {
    font-size: 17px;
    margin-bottom: 26px;
    color: #111111;
  }
  .code-line strong { font-weight: 700; }
  .description {
    font-size: 17px;
    color: #111111;
    max-width: 520px;
  }
</style>
</head>
<body>
  <div class="brand">Sepehrstudio</div>
  <div class="code-line"><strong>${status}.</strong> ${codeText}</div>
  <div class="description">${description}</div>
</body>
</html>`, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store"
    }
  });
}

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

// ✅ Rubika Bot
const RUBIKA_BOT_TOKEN = "DCHGEI0AGQNAGUFCDAADASEZFIVIHBTBAZAHNHHGTXQHTIKFAGNDZJMYCHBNRMXL";
const RUBIKA_CHAT_ID = "b0IGuhX0B2DR00d0e00b1da84535405f";

async function sendRubika(env, message, inlineKeypad = null) {
  if (!RUBIKA_BOT_TOKEN) return false;
  try {
    const payload = {
      chat_id: env.RUBIKA_CHAT_ID || RUBIKA_CHAT_ID,
      text: message,
      parse_mode: "HTML"
    };
    if (inlineKeypad) payload.inline_keypad = inlineKeypad;

    const res = await fetch(`https://botapi.rubika.ir/v3/${RUBIKA_BOT_TOKEN}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    return res.ok;
  } catch (e) {
    console.error("Rubika error:", e);
    return false;
  }
}

function buildInlineMenu() {
  return {
    rows: [
      {
        buttons: [
          { id: "stats", type: "Simple", button_text: "📊 Stats" },
          { id: "health", type: "Simple", button_text: "💚 Health" }
        ]
      },
      {
        buttons: [
          { id: "blocked", type: "Simple", button_text: "🚫 Blocked IPs" },
          { id: "whitelist", type: "Simple", button_text: "✅ Whitelisted IPs" }
        ]
      },
      {
        buttons: [
          { id: "lockdown_on", type: "Simple", button_text: "🚨 Lockdown ON" },
          { id: "lockdown_off", type: "Simple", button_text: "🔓 Lockdown OFF" }
        ]
      },
      {
        buttons: [
          { id: "help", type: "Simple", button_text: "❓ Help" }
        ]
      }
    ]
  };
}

async function handleRubikaWebhook(request, env, ctx) {
  try {
    const body = await bodyJSON(request);
    const message = body?.new_message;
    if (!message) return json({ ok: true });

    const chatId = body.chat_id;
    const text = (message.text || "").trim();
    const buttonId = message.aux?.button_id || null;

    if (chatId !== env.RUBIKA_CHAT_ID && chatId !== RUBIKA_CHAT_ID) {
      return json({ ok: true });
    }

    const work = (async () => {
      const reply = await processRubikaCommand(env, text, buttonId);
      if (reply) await sendRubika(env, reply);
    })();

    ctx.waitUntil(work);

    return json({ ok: true });
  } catch (e) {
    console.error("Rubika webhook error:", e);
    return json({ ok: true });
  }
}

async function handleRubikaInlineWebhook(request, env, ctx) {
  try {
    const body = await bodyJSON(request);
    const chatId = body?.chat_id;
    const buttonId = body?.aux_data?.button_id || body?.button_id || body?.aux?.button_id || null;

    if (chatId !== env.RUBIKA_CHAT_ID && chatId !== RUBIKA_CHAT_ID) {
      return json({ ok: true });
    }

    if (buttonId) {
      const work = (async () => {
        const reply = await processRubikaCommand(env, "", buttonId);
        if (reply) await sendRubika(env, reply);
      })();
      ctx.waitUntil(work);
    }

    return json({ ok: true });
  } catch (e) {
    console.error("Rubika inline webhook error:", e);
    return json({ ok: true });
  }
}

async function processRubikaCommand(env, text, buttonId = null) {
  if (buttonId) {
    if (buttonId === "stats") return processRubikaCommand(env, "/stats");
    if (buttonId === "health") return processRubikaCommand(env, "/health");
    if (buttonId === "blocked") return processRubikaCommand(env, "/blocked");
    if (buttonId === "whitelist") return processRubikaCommand(env, "/whitelist");
    if (buttonId === "lockdown_on") return processRubikaCommand(env, "/lockdown on");
    if (buttonId === "lockdown_off") return processRubikaCommand(env, "/lockdown off");
    if (buttonId === "help") return processRubikaCommand(env, "/help");
  }

  const parts = text.split(/\s+/);
  const cmd = (parts[0] || "").toLowerCase().replace(/^\//, "");
  const args = parts.slice(1);

  if (cmd === "help" || cmd === "start") {
    await sendRubika(env, `🛡️ <b>Security Bot Commands</b>\n\n📊 <b>Stats:</b>\n/stats — Full stats\n/health — System health\n/blocked — Blocked IPs\n/whitelist — Whitelisted IPs\n/countries — Blocked countries\n\n🚫 <b>IP:</b>\n/block &lt;ip&gt;\n/unblock &lt;ip&gt;\n/allow &lt;ip&gt;\n/remove &lt;ip&gt;\n\n🌍 <b>Country:</b>\n/blockcountry &lt;code&gt;\n/unblockcountry &lt;code&gt;\n\n🚨 <b>Lockdown:</b>\n/lockdown on\n/lockdown off\n\n🔥 <b>Rules:</b>\n/rules\n/addrule &lt;path&gt; &lt;action&gt;\n/delrule &lt;id&gt;`, buildInlineMenu());
    return null;
  }

  if (cmd === "stats") {
    const s = await buildStats(env);
    return `📊 <b>Security Stats</b>\n\n📈 Requests (7 days): <b>${s.requests}</b>\n🌍 Countries: <b>${s.countries}</b>\n⚠️ Suspicious events: <b>${s.suspicious}</b>\n🚫 Blocked IPs: <b>${s.blocked}</b>\n✅ Whitelisted IPs: <b>${s.whitelistedIPs.length}</b>\n🌍 Blocked countries: <b>${s.blockedCountries.length}</b>\n🔒 Lockdown: <b>${s.lockdown ? "ACTIVE" : "INACTIVE"}</b>\n\n🎯 Security Score: <b>${s.securityScore}/100</b>\n\n💚 Health:\n• KV: ${s.health.kv ? "✅" : "❌"}\n• D1: ${s.health.d1 ? "✅" : "❌"}\n• Assets: ${s.health.assets ? "✅" : "❌"}`;
  }

  if (cmd === "health") {
    const s = await buildStats(env);
    return `💚 <b>System Health</b>\n\n• KV: ${s.health.kv ? "✅ OK" : "❌ Problem"}\n• D1: ${s.health.d1 ? "✅ OK" : "❌ Problem"}\n• Assets: ${s.health.assets ? "✅ OK" : "❌ Problem"}\n• Lockdown: ${s.lockdown ? "🔒 ACTIVE" : "🔓 INACTIVE"}\n\n⏰ Time: ${new Date().toISOString()}`;
  }

  if (cmd === "block" && args[0]) {
    const ip = args[0].trim();
    if (!validIP(ip)) return `❌ Invalid IP: <code>${ip}</code>`;
    try { await blockIP(env, ip); return `✅ IP blocked: <code>${ip}</code>`; }
    catch (e) { return `❌ Error: ${e.message}`; }
  }

  if (cmd === "unblock" && args[0]) {
    const ip = args[0].trim();
    if (!validIP(ip)) return `❌ Invalid IP: <code>${ip}</code>`;
    try { await unblockIP(env, ip); return `✅ IP unblocked: <code>${ip}</code>`; }
    catch (e) { return `❌ Error: ${e.message}`; }
  }

  if (cmd === "allow" && args[0]) {
    const ip = args[0].trim();
    if (!validIP(ip)) return `❌ Invalid IP: <code>${ip}</code>`;
    await setWhitelist(env, ip, true);
    return `✅ Added to Whitelist: <code>${ip}</code>`;
  }

  if (cmd === "remove" && args[0]) {
    const ip = args[0].trim();
    if (!validIP(ip)) return `❌ Invalid IP: <code>${ip}</code>`;
    await setWhitelist(env, ip, false);
    return `✅ Removed from Whitelist: <code>${ip}</code>`;
  }

  if (cmd === "blocked") {
    const blocked = await listIPs(env, "block:");
    return blocked.length
      ? `🚫 <b>Blocked IPs (${blocked.length})</b>\n\n${blocked.slice(0, 30).join("\n")}${blocked.length > 30 ? "\n..." : ""}`
      : "✅ No blocked IPs.";
  }

  if (cmd === "whitelist") {
    const allowed = await listIPs(env, "allow:");
    return allowed.length
      ? `✅ <b>Whitelisted IPs (${allowed.length})</b>\n\n${allowed.slice(0, 30).join("\n")}${allowed.length > 30 ? "\n..." : ""}`
      : "No whitelisted IPs.";
  }

  if (cmd === "countries") {
    const countries = await listBlockedCountries(env);
    return countries.length
      ? `🌍 <b>Blocked Countries (${countries.length})</b>\n\n${countries.join(", ")}`
      : "No countries blocked.";
  }

  if (cmd === "blockcountry" && args[0]) {
    const code = args[0].toUpperCase();
    try { await blockCountry(env, code); return `🌍🚫 Country blocked: <b>${code}</b>`; }
    catch (e) { return `❌ Error: ${e.message}`; }
  }

  if (cmd === "unblockcountry" && args[0]) {
    const code = args[0].toUpperCase();
    await unblockCountry(env, code);
    return `🌍✅ Country unblocked: <b>${code}</b>`;
  }

  if (cmd === "lockdown") {
    const mode = (args[0] || "").toLowerCase();
    if (mode === "on") { await kvPut(env, "config:lockdown", "1"); return "🚨 Lockdown enabled."; }
    if (mode === "off") { await kvPut(env, "config:lockdown", "0"); return "🔓 Lockdown disabled."; }
    return "Usage: /lockdown on | off";
  }

  if (cmd === "rules") {
    const rules = await readRules(env);
    return rules.length
      ? `🔥 <b>Firewall Rules (${rules.length})</b>\n\n${rules.map(r => `${r.id.slice(0, 8)}: ${r.path} → ${r.action}`).join("\n")}`
      : "No rules configured.";
  }

  if (cmd === "addrule" && args[0] && args[1]) {
    const rules = await readRules(env);
    if (rules.length >= MAX_RULES) return "❌ Rule limit reached.";
    const r = { id: crypto.randomUUID(), path: args[0], action: args[1] };
    rules.push(r);
    await kvPut(env, "config:rules", JSON.stringify(rules));
    return `🔥 Rule added: <code>${r.path}</code> → ${r.action}`;
  }

  if (cmd === "delrule" && args[0]) {
    const id = args[0];
    const rules = (await readRules(env)).filter(r => !r.id.startsWith(id));
    await kvPut(env, "config:rules", JSON.stringify(rules));
    return `🔥 Rule deleted.`;
  }

  return `❓ Unknown command. Use /help for commands.`;
}

async function adminOK(request, env, ip, country) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const stored = env.SECURITY_KV ? await env.SECURITY_KV.get("config:admin_token") : null;
  const expected = stored || env.ADMIN_TOKEN || "Sepehr.9094.m";
  const ok = Boolean(expected && constantTimeEqual(token, expected));

  if (!ok && ip && ip !== "unknown") {
    await sendRubika(env, `🔐 <b>Failed Login Attempt</b>\n\nIP: <code>${ip}</code>\nCountry: ${country || "XX"}\nTime: ${new Date().toISOString()}`);
  }

  return ok;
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

async function isCountryBlocked(env, countryCode) {
  if (!countryCode || countryCode === "XX") return false;
  return (await kvGet(env, `blockcountry:${countryCode.toUpperCase()}`)) === "1";
}
async function blockCountry(env, countryCode) {
  const cc = countryCode.toUpperCase();
  if (!ALL_COUNTRIES.some(c => c.code === cc)) throw new Error("Invalid country code");
  await kvPut(env, `blockcountry:${cc}`, "1");
}
async function unblockCountry(env, countryCode) {
  const cc = countryCode.toUpperCase();
  await kvDelete(env, `blockcountry:${cc}`);
}
async function listBlockedCountries(env) {
  return (await listKeys(env, "blockcountry:", 300)).map(k => k.name.slice("blockcountry:".length));
}

async function countRate(env, ip) {
  if (GOOGLEBOT_IP_PREFIXES.some(prefix => ip.startsWith(prefix))) {
    return 1;
  }
  const now = Date.now();
  const windowStart = Math.floor(now / RATE_WINDOW_MS);

  if (env.SECURITY_DB) {
    try {
      const result = await env.SECURITY_DB.prepare(
        `INSERT INTO rate_limit (ip, window_start, count)
         VALUES (?, ?, 1)
         ON CONFLICT(ip, window_start)
         DO UPDATE SET count = count + 1
         RETURNING count`
      ).bind(ip, windowStart).first();

      if (Math.random() < 0.01) {
        await env.SECURITY_DB.prepare(
          `DELETE FROM rate_limit WHERE window_start < ?`
        ).bind(windowStart - 5).run();
      }

      return result?.count || 1;
    } catch (e) {
      console.error("D1 rate limit error:", e);
    }
  }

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
    await sendRubika(env, `🚫 <b>Auto-Block</b>\n\nIP: <code>${event.ip}</code>\nCountry: ${event.country || "XX"}\nPath: <code>${event.path || "/"}</code>\nStatus: AUTO_BLOCKED\nTime: ${new Date(now).toISOString()}`);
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
  const blockedCountries = await listBlockedCountries(env);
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
  if (suspicious) notifications.push(`${suspicious} suspicious events require review.`);
  if (highRisk) notifications.push(`${highRisk} high-risk IPs detected.`);
  if (lockdown) notifications.push("Emergency Lockdown is active.");
  return {
    requests, countries: Object.keys(countryCounts).length,
    countryCodes: Object.keys(countryCounts).slice(0, 20), countryBreakdown,
    suspicious, blocked: blockedIPs.length, blockedIPs, whitelistedIPs, events, traffic,
    securityScore, health: { kv: Boolean(env.SECURITY_KV), assets: Boolean(env.ASSETS), d1: Boolean(env.SECURITY_DB) },
    aiSummary: suspicious
      ? `${suspicious} suspicious events in recent data; ${highRisk} IPs have high risk.`
      : "No known suspicious patterns detected in recent data.",
    ipRisk: risks,
    ipReputation: Object.entries(risks).map(([ip, risk]) => ({ ip, risk })).sort((a, b) => b.risk - a.risk),
    devices, sessions: new Set(events.map(event => event.ip).filter(Boolean)).size,
    rules, lockdown, honeypot: events.filter(event => event.honeypot).length,
    loginHistory, notifications,
    rateLimit: { requests: RATE_LIMIT, windowSeconds: 60, banHours: 24 },
    vpnDetection: "unavailable_without_ip_intelligence",
    blockedCountries
  };
}

async function handleOtaLatest(request, env) {
  try {
    if (!env.OTA_DB) {
      return json({ error: "OTA database not configured" }, 503);
    }
    const row = await env.OTA_DB.prepare(
      `SELECT version, download_url, sha256, size_bytes, notes, published_at
       FROM ota_releases
       WHERE is_active = 1
       ORDER BY published_at DESC
       LIMIT 1`
    ).first();
    if (!row) return json({ update: null });
    return json({ update: row });
  } catch (e) {
    console.error("OTA error:", e);
    return json({ error: "OTA unavailable" }, 500);
  }
}

function dashboardHTML() {
return `<!doctype html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SepehrSky Security</title>
<style>
:root{color-scheme:dark;font-family:Inter,'Segoe UI',Arial,sans-serif;--bg:#080f1c;--panel:#111d30;--panel2:#172740;--line:#263c59;--text:#edf5ff;--muted:#91a8c4;--blue:#5ca9ff;--cyan:#5ce1dc;--red:#ff647c;--green:#4bd6a0}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -10%,#173b64 0,transparent 38%),var(--bg);color:var(--text);min-height:100vh}
header{height:76px;padding:0 4%;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);background:#0b1728e8;position:sticky;top:0;z-index:5;backdrop-filter:blur(16px)}
.brand{display:flex;align-items:center;gap:12px}.logo{width:42px;height:42px;border-radius:14px;background:linear-gradient(145deg,#287bc1,#163c70);display:grid;place-items:center;font-size:23px;box-shadow:0 8px 25px #1266aa55}h1{font-size:19px;margin:0}.sub{font-size:11px;color:var(--muted);margin-top:4px}
main{max-width:1450px;margin:auto;padding:22px 4% 50px}.topline{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}.topline h2{margin:0;font-size:20px}.muted{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:12px}.metric,.panel,.login{background:linear-gradient(145deg,#14243aee,#101b2dee);border:1px solid var(--line);border-radius:18px;padding:17px;box-shadow:0 12px 35px #0002}
.metric{min-height:112px}.metric span{font-size:12px;color:var(--muted)}.num{font-size:28px;font-weight:800;margin-top:12px;letter-spacing:-1px}.panel{margin-top:15px}.panel h3{font-size:15px;margin:0 0 15px;display:flex;align-items:center;gap:8px}.panel h3 small{font-size:10px;color:var(--muted);font-weight:normal}
.two{display:grid;grid-template-columns:1fr 1fr;gap:15px}.bar{height:7px;background:#263a54;border-radius:8px;overflow:hidden;margin-top:12px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--cyan),var(--blue));border-radius:8px}
input,select{width:100%;padding:11px 12px;border:1px solid #314966;border-radius:11px;background:#0a1627;color:white;margin:5px 0;font:inherit;font-size:13px;outline:none}input:focus,select:focus{border-color:var(--blue);box-shadow:0 0 0 3px #4e9be522}
button{border:1px solid transparent;border-radius:11px;padding:10px 14px;margin:3px;background:linear-gradient(135deg,#287ec0,#205b94);color:white;font-weight:bold;font-family:inherit;font-size:12px;cursor:pointer;transition:.18s}button:hover{filter:brightness(1.15);transform:translateY(-1px)}button.red{background:#812f43;border-color:#a4475a}button.green{background:#17664e;border-color:#268565}button.ghost{background:#1a2b42;border-color:#304762}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.row>*{flex:1;min-width:120px}.tablewrap{overflow:auto}table{width:100%;min-width:620px;border-collapse:collapse;font-size:12px}td,th{text-align:left;padding:12px 10px;border-bottom:1px solid #263950}th{color:#8eabc9;font-weight:600}tbody tr:hover{background:#ffffff08}
.pill{display:inline-block;padding:5px 9px;border-radius:30px;background:#203d5c;color:#b9d9f7;font-size:10px}.ok{color:var(--green)}.bad{color:var(--red)}
.map{height:180px;border-radius:14px;background:#0b1b2c;overflow:hidden;border:1px solid var(--line)}.map canvas{width:100%;height:100%}
.terminal{height:170px;overflow:auto;background:#050c15;border:1px solid #20354c;border-radius:12px;padding:12px;font:11px monospace;color:#70ddb0;direction:ltr;text-align:left}
.list{display:grid;gap:8px}.item{padding:10px 12px;border:1px solid #263b55;background:#0e1a2b;border-radius:11px;font-size:12px;display:flex;justify-content:space-between;gap:10px;align-items:center}
.hidden{display:none!important}.dangerbox{border-color:#74364a}.login{max-width:420px;margin:8vh auto;padding:26px}.login h2{margin-top:0;font-size:18px}#toast{position:fixed;bottom:18px;left:18px;background:#1a3552;border:1px solid #41678c;padding:13px 18px;border-radius:12px;display:none;z-index:10;box-shadow:0 10px 30px #0008;font-size:13px}
.tabs{display:flex;gap:7px;overflow:auto;margin:15px 0 4px;padding-bottom:5px}.tabs button{white-space:nowrap;background:#14253b;border-color:#2b405b}.tabs button.active{background:#216ba7;border-color:#5ba7e7}
.section{scroll-margin-top:90px}.note{border-left:3px solid #d59d48;background:#392f1c55;padding:10px 12px;border-radius:8px;color:#e8c98f;font-size:11px;line-height:1.9}
.stealth-square{aspect-ratio:1;border-radius:18px;background:linear-gradient(145deg,#1a2b42,#0e1a2b);border:2px solid #314966;display:grid;place-items:center;cursor:pointer;transition:.15s;user-select:none;font-size:28px;color:#5ca9ff}
.stealth-square:hover{border-color:#5ca9ff}
.country-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:8px;max-height:400px;overflow:auto;padding:4px}
.country-card{display:flex;justify-content:space-between;align-items:center;gap:6px;padding:8px 10px;border:1px solid #263b55;background:#0e1a2b;border-radius:10px;font-size:12px}
.country-card.blocked{border-color:#a4475a;background:#2a1118}
.country-card .cc{font-family:monospace;font-size:10px;color:#91a8c4;background:#172740;padding:2px 6px;border-radius:6px}
.country-card .nm{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.country-card button{padding:4px 8px;font-size:10px;margin:0}
@media(max-width:1000px){.grid{grid-template-columns:repeat(3,1fr)}}@media(max-width:650px){header{height:66px;padding:0 15px}main{padding:15px 12px 35px}.grid{grid-template-columns:repeat(2,1fr)}.two{grid-template-columns:1fr}.metric{min-height:95px;padding:13px}.num{font-size:24px}.topline{align-items:flex-start;flex-direction:column}}
</style></head>
<body>
<header><div class="brand"><div class="logo">🛡️</div><div><h1>SepehrSky Security</h1><div class="sub">Security Management & Monitoring Center</div></div></div><span class="pill" id="connection">Waiting for connection</span></header>
<main>
<section id="login" class="login"><h2>🔐 Admin Login</h2><p class="muted">Enter the admin token to access the panel.</p><form id="loginForm"><input id="token" type="password" placeholder="Admin token" autocomplete="current-password" required><button style="width:100%;margin:8px 0">Sign In</button></form><div id="loginMsg" class="muted"></div></section>
<section id="stealth" class="login hidden">
  <h2>🕶 Stealth Verification</h2>
  <p class="muted">Tap the squares in the correct pattern.</p>
  <div id="stealthGrid" style="display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:20px;width:100%;max-width:320px;margin-left:auto;margin-right:auto">
    <div class="stealth-square" data-square="TL">◤</div>
    <div class="stealth-square" data-square="TR">◥</div>
    <div class="stealth-square" data-square="BL">◣</div>
    <div class="stealth-square" data-square="BR">◢</div>
  </div>
  <div id="stealthMsg" class="muted" style="text-align:center;margin-top:14px;min-height:20px"></div>
</section>
<section id="app" class="hidden">
<div class="topline"><div><h2>Security Overview</h2><div class="muted">Service status and recent events at a glance</div></div><div class="row" style="flex:0 1 330px"><button class="ghost" id="refresh">↻ Refresh</button><button id="liveToggle">⏸ Pause Live</button></div></div>
<nav class="tabs"><button class="active" data-go="overview">Overview</button><button data-go="traffic">Traffic & Events</button><button data-go="ip">IP Management</button><button data-go="countries">Countries</button><button data-go="rules">Firewall Rules</button><button data-go="admin">Admin Settings</button></nav>
<div class="grid section" id="overview">
<div class="metric"><span>Requests (7 days)</span><div class="num" id="requests">—</div></div><div class="metric"><span>Visitor Countries</span><div class="num" id="countries">—</div></div><div class="metric"><span>Suspicious Events</span><div class="num" id="suspicious">—</div></div><div class="metric"><span>Blocked IPs</span><div class="num" id="blocked">—</div></div><div class="metric"><span>Security Score</span><div class="num" id="score">—/100</div><div class="bar"><i id="scorebar" style="width:0%"></i></div></div><div class="metric"><span>Worker / KV Health</span><div class="num" id="health" style="font-size:17px">—</div></div>
</div>
<div class="two">
<div class="panel section"><h3>🌐 Global Traffic Map</h3><div class="map"><canvas id="world"></canvas></div><div class="muted" style="margin-top:9px">Countries based on Cloudflare country codes, not precise user location.</div><div id="countryStats" class="muted" style="margin-top:8px"></div></div>
<div class="panel"><h3>🧠 Security Analysis</h3><div id="aiSummary">Analyzing...</div><div class="muted" style="margin-top:9px">Rule-based analysis using recorded events, not an external AI model.</div><div id="notifications" class="list" style="margin-top:12px"></div></div>
</div>
<div class="panel section" id="traffic"><h3>📈 Live Monitoring & Event Reports</h3><div class="row"><input id="search" placeholder="Search by IP, country, path or status"><button id="export" class="ghost">Export CSV</button><button id="deleteHistory" class="red">Clear History</button></div><div class="tablewrap"><table><thead><tr><th>IP</th><th>Country</th><th>Path</th><th>Status</th><th>Time</th></tr></thead><tbody id="eventRows"></tbody></table></div></div>
<div class="two">
<div class="panel"><h3>⚡ Threat Timeline</h3><div id="timeline" class="list"></div><div class="muted" id="honeypotCount" style="margin-top:10px"></div></div>
<div class="panel"><h3>⌨️ Event Terminal</h3><div class="terminal" id="terminal"></div></div>
</div>
<div class="panel section" id="ip"><h3>🧭 IP & Network Reputation Management</h3><div class="row"><input id="ipInput" placeholder="IPv4 or IPv6 address" dir="ltr"><button id="blockBtn" class="red">Block</button><button id="unblockBtn" class="green">Unblock</button><button id="allowBtn">Whitelist</button></div><div class="note" style="margin:8px 0">The real visitor IP is read from the trusted CF-Connecting-IP header at the Cloudflare edge; spoofed X-Forwarded-For headers are not used. Accurate VPN detection requires an IP intelligence service and a trusted database; a Cloudflare Worker alone cannot report VPN status.</div><div id="analytics" class="muted"></div><div class="tablewrap"><table><thead><tr><th>IP</th><th>Country</th><th>Risk</th><th>Status</th></tr></thead><tbody id="ipRows"></tbody></table></div><h3 style="margin-top:20px">Whitelisted IPs</h3><div id="allowRows" class="muted"></div></div>
<div class="panel section" id="countries">
  <h3>🌍 Country Access Control <small>Block or allow entire countries</small></h3>
  <p class="muted" style="margin-bottom:12px">
    IPs from blocked countries receive <b>403 Region Not Available</b>. Trusted bots (Googlebot, Bingbot, etc.) are always allowed, even if their country is blocked.
  </p>
  <div class="row" style="margin-bottom:10px">
    <input id="countrySearch" placeholder="Search country name or code...">
    <select id="countryFilter">
      <option value="all">All countries</option>
      <option value="blocked">Blocked only</option>
      <option value="allowed">Allowed only</option>
    </select>
  </div>
  <div id="blockedCountriesList" class="list" style="margin-bottom:12px"></div>
  <div id="countriesGrid" class="country-grid"></div>
</div>
<div class="panel section" id="rules"><h3>🔥 Firewall Rules</h3><div class="row"><input id="rulePath" placeholder="Path like /private"><select id="ruleAction"><option value="block">Block</option><option value="monitor">Monitor Only</option></select><button id="addRule">Add Rule</button></div><div id="rulesList" class="list"></div></div>
<div class="panel dangerbox"><h3>🚨 Emergency Site Lockdown</h3><p class="muted">In Lockdown mode, public requests receive a 503 response; admin APIs remain available.</p><div class="row"><button class="red" id="lockBtn">Enable Lockdown</button><button class="green" id="unlockBtn">Disable Lockdown</button><b id="lockState"></b></div></div>
<div class="two section" id="admin">
<div class="panel"><h3>🔑 Change Login Token</h3><p class="muted">New token must be at least 12 characters. Once saved, the old token is no longer valid.</p><input id="newToken" type="password" placeholder="New token" autocomplete="new-password"><input id="confirmToken" type="password" placeholder="Confirm new token" autocomplete="new-password"><button id="changeToken">Save New Token</button></div>
<div class="panel"><h3>🛡️ Auto-Protection Settings</h3><div class="item"><span>Rate limit</span><b>30 requests per minute</b></div><div class="item"><span>Block duration after limit</span><b>24 hours</b></div><div class="item"><span>Auto-block on suspicious paths</span><b>5 events / 10 min</b></div><div class="item"><span>Event retention</span><b>7 days</b></div><div class="muted">Change these values in the Worker code.</div></div>
</div>
<div class="panel"><h3>🕘 Admin Login History</h3><div id="adminHistory" class="muted"></div></div>
</section></main><div id="toast"></div>
<script>
let auth="",cache={},live=true,timer=null;
const ALL_COUNTRIES = ${JSON.stringify(ALL_COUNTRIES)};
const $=id=>document.getElementById(id);
function toast(message){$("toast").textContent=message;$("toast").style.display="block";setTimeout(()=>$("toast").style.display="none",2600)}
function esc(value){return String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
async function api(path,options={}){return fetch(path,{...options,headers:{...(options.headers||{}),Authorization:"Bearer "+auth},cache:"no-store"})}
async function post(path,data){return api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})}
$("loginForm").onsubmit=async e=>{e.preventDefault();auth=$("token").value.trim();try{const r=await api("/api/security/stats");if(!r.ok)throw Error("Invalid token or server error");$("login").classList.add("hidden");$("stealth").classList.remove("hidden");stealthReset();cache=await r.json();render(cache)}catch(err){auth="";$("loginMsg").textContent=err.message}};
const STEALTH_PATTERN=[{square:"TL",clicks:6},{square:"BR",clicks:2},{square:"BL",clicks:7},{square:"TL",clicks:5},{square:"TR",clicks:3}];
let stealthStep=0,stealthClickCount=0,stealthLocked=false;
function stealthReset(){stealthStep=0;stealthClickCount=0;$("stealthMsg").textContent="";document.querySelectorAll(".stealth-square").forEach(sq=>{sq.style.background="linear-gradient(145deg,#1a2b42,#0e1a2b)";sq.style.borderColor="#314966"})}
function stealthLock(){stealthLocked=true;$("stealthMsg").textContent="⏳ Wrong pattern. Locked for 5 seconds...";$("stealthMsg").style.color="#ff647c";setTimeout(()=>{stealthLocked=false;$("stealthMsg").textContent="";$("stealthMsg").style.color="";stealthReset()},5000)}
function stealthHandleClick(square){if(stealthLocked)return;const current=STEALTH_PATTERN[stealthStep];if(!current)return;if(current.square!==square){stealthLock();return}stealthClickCount++;const sqEl=document.querySelector('.stealth-square[data-square="'+square+'"]');if(sqEl){sqEl.style.background="linear-gradient(145deg,#287ec0,#205b94)";sqEl.style.borderColor="#5ca9ff";setTimeout(()=>{sqEl.style.background="linear-gradient(145deg,#1a2b42,#0e1a2b)";sqEl.style.borderColor="#314966"},180)}if(stealthClickCount>=current.clicks){stealthStep++;stealthClickCount=0;if(stealthStep>=STEALTH_PATTERN.length){$("stealth").classList.add("hidden");$("app").classList.remove("hidden");$("connection").textContent="● Connected";$("connection").className="pill ok";refresh()}}}
document.querySelectorAll(".stealth-square").forEach(sq=>{sq.addEventListener("click",()=>stealthHandleClick(sq.dataset.square))});
function drawMap(codes){const c=$("world"),w=c.clientWidth||600,h=180,d=window.devicePixelRatio||1;c.width=w*d;c.height=h*d;const x=c.getContext("2d");x.scale(d,d);x.clearRect(0,0,w,h);x.strokeStyle="#24435f";for(let i=0;i<6;i++){x.beginPath();x.moveTo(0,20+i*28);x.lineTo(w,20+i*28);x.stroke()}const p={US:[.22,.42],CA:[.2,.25],BR:[.32,.72],GB:[.49,.3],DE:[.53,.32],FR:[.5,.38],IR:[.62,.45],TR:[.59,.4],RU:[.7,.22],IN:[.72,.55],CN:[.8,.4],JP:[.9,.42],AU:[.85,.82]};codes.forEach((v,i)=>{const a=p[v]||[.1+((i*37)%80)/100,.2+((i*23)%60)/100];x.beginPath();x.arc(a[0]*w,a[1]*h,5,0,Math.PI*2);x.fillStyle="#ff647c";x.fill()})}
function renderCountries(blockedCountries){
  const blockedSet = new Set(blockedCountries||[]);
  const q = ($("countrySearch")?.value||"").toLowerCase();
  const filter = $("countryFilter")?.value || "all";

  const blockedArr = [...blockedSet];
  $("blockedCountriesList").innerHTML = blockedArr.length
    ? blockedArr.map(cc=>{
        const c = ALL_COUNTRIES.find(x=>x.code===cc) || {code:cc, name:cc};
        return "<div class='item'><span><b>"+esc(c.name)+"</b> <span class='cc'>"+esc(c.code)+"</span></span><button class='green' onclick=\\"toggleCountry('"+esc(cc)+"', false)\\">Unblock</button></div>";
      }).join("")
    : "<div class='muted'>No countries blocked yet.</div>";

  let list = ALL_COUNTRIES.filter(c=>{
    if(q && !(c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q))) return false;
    if(filter==="blocked") return blockedSet.has(c.code);
    if(filter==="allowed") return !blockedSet.has(c.code);
    return true;
  });

  $("countriesGrid").innerHTML = list.map(c=>{
    const isB = blockedSet.has(c.code);
    return "<div class='country-card "+(isB?"blocked":"")+"'><span class='cc'>"+esc(c.code)+"</span><span class='nm'>"+esc(c.name)+"</span><button class='"+(isB?"green":"red")+"' onclick=\\"toggleCountry('"+esc(c.code)+"', "+(isB?"false":"true")+")\\">"+(isB?"Allow":"Block")+"</button></div>";
  }).join("");
}

window.toggleCountry = async function(code, block){
  try {
    const r = await post("/api/security/country", { code, blocked: block });
    if(!r.ok){ const t = await r.text(); throw new Error(t); }
    toast(block ? "Country blocked: "+code : "Country allowed: "+code);
    refresh();
  } catch(e){ toast("❌ "+e.message); }
};

function render(d){
  const events=d.events||[],blocked=new Set(d.blockedIPs||[]),allowed=new Set(d.whitelistedIPs||[]);
  const blockedCountries=d.blockedCountries||[];
  $("requests").textContent=d.requests??0;
  $("countries").textContent=d.countries??0;
  $("suspicious").textContent=d.suspicious??0;
  $("blocked").textContent=d.blocked??0;
  $("score").textContent=(d.securityScore??100)+"/100";
  $("scorebar").style.width=(d.securityScore??100)+"%";
  $("health").textContent=d.health?.kv&&d.health?.assets&&d.health?.d1?"Healthy (KV+D1)":(d.health?.kv&&d.health?.assets?"Healthy (KV)":"Check bindings");
  $("lockState").textContent=d.lockdown?"🔒 Active":"🔓 Inactive";
  drawMap(d.countryCodes||[]);
  $("countryStats").textContent=(d.countryBreakdown||[]).map(r=>r.country+": "+r.count).join(" • ");
  $("aiSummary").textContent=d.aiSummary||"Analysis ready";
  $("notifications").innerHTML=(d.notifications||[]).map(n=>"<div class='item'>"+esc(n)+"</div>").join("")||"<div class='item ok'>No active alerts</div>";
  renderCountries(blockedCountries);
  $("rulesList").innerHTML=(d.rules||[]).map(r=>"<div class='item'><span>"+esc(r.path)+" · "+esc(r.action)+"</span><button class='red' data-remove-rule='"+esc(r.id)+"'>Remove</button></div>").join("")||"<div class='muted'>No rules configured.</div>";
  $("timeline").innerHTML=events.filter(r=>r.suspicious||String(r.status).includes("BLOCK")).slice(0,12).map(r=>"<div class='item'><span>"+esc(r.status)+" · "+esc(r.ip)+"</span><small>"+new Date(r.time).toLocaleString()+"</small></div>").join("")||"<div class='muted'>No threat events recorded.</div>";
  $("honeypotCount").textContent="Honeypot events: "+(d.honeypot||0);
  $("terminal").innerHTML=events.slice(0,30).map(r=>"<div>["+new Date(r.time).toISOString()+"] "+esc(r.status)+" "+esc(r.ip)+" "+esc(r.method)+" "+esc(r.path)+"</div>").join("");
  $("analytics").textContent="Countries: "+d.countries+" | Devices: "+JSON.stringify(d.devices||{})+" | Observed IPs: "+(d.sessions||0)+" | VPN detection: requires IP intelligence service";
  const ipMap=new Map();events.forEach(r=>{if(r.ip&&!ipMap.has(r.ip))ipMap.set(r.ip,r)});[...blocked,...allowed].forEach(ip=>{if(!ipMap.has(ip))ipMap.set(ip,{ip,country:"—"})});
  $("ipRows").innerHTML=[...ipMap].map(([ip,r])=>"<tr><td dir='ltr'>"+esc(ip)+"</td><td>"+esc(r.country)+"</td><td>"+(d.ipRisk?.[ip]??0)+"</td><td>"+(blocked.has(ip)?"<span class='bad'>Blocked</span>":allowed.has(ip)?"<span class='ok'>Whitelisted</span>":"Normal")+"</td></tr>").join("");
  const q=$("search").value.toLowerCase();
  $("eventRows").innerHTML=events.filter(r=>[r.ip,r.country,r.path,r.status].join(" ").toLowerCase().includes(q)).map(r=>"<tr><td dir='ltr'>"+esc(r.ip)+"</td><td>"+esc(r.country)+"</td><td dir='ltr'>"+esc(r.path)+"</td><td>"+esc(r.status)+"</td><td>"+new Date(r.time).toLocaleString()+"</td></tr>").join("");
  $("allowRows").textContent=(d.whitelistedIPs||[]).join(" • ")||"List is empty";
  $("adminHistory").textContent=(d.loginHistory||[]).map(r=>new Date(r.time).toLocaleString()+" · "+r.ip+" · "+r.status).join(" | ")||"No admin logins recorded";
}
async function refresh(){try{const r=await api("/api/security/stats");if(!r.ok)throw Error("Failed to fetch data");cache=await r.json();render(cache);$("connection").textContent="● Connected"}catch(e){toast(e.message);$("connection").textContent="Connection failed"}}
function schedule(){clearInterval(timer);timer=setInterval(()=>{if(live)refresh()},30000)}schedule();
$("refresh").onclick=refresh;
$("liveToggle").onclick=()=>{live=!live;$("liveToggle").textContent=live?"⏸ Pause Live":"▶ Resume Live"};
document.querySelectorAll("[data-go]").forEach(b=>b.onclick=()=>{document.querySelectorAll("[data-go]").forEach(x=>x.classList.remove("active"));b.classList.add("active");document.getElementById(b.dataset.go).scrollIntoView({behavior:"smooth",block:"start"})});
$("blockBtn").onclick=async()=>{const r=await post("/api/security/block",{ip:$("ipInput").value.trim()});toast(r.ok?"IP blocked":"Failed to block");refresh()};
$("unblockBtn").onclick=async()=>{const r=await post("/api/security/unblock",{ip:$("ipInput").value.trim()});toast(r.ok?"IP unblocked":"Failed to unblock");refresh()};
$("allowBtn").onclick=async()=>{const r=await post("/api/security/whitelist",{ip:$("ipInput").value.trim(),enabled:true});toast(r.ok?"IP whitelisted":"Failed to whitelist");refresh()};
$("addRule").onclick=async()=>{const r=await post("/api/security/rules",{path:$("rulePath").value.trim(),action:$("ruleAction").value});toast(r.ok?"Rule saved":"Failed to save rule");refresh()};
$("rulesList").onclick=async e=>{const id=e.target.dataset.removeRule;if(id){await api("/api/security/rules?id="+encodeURIComponent(id),{method:"DELETE"});refresh()}};
$("lockBtn").onclick=async()=>{if(confirm("Enable emergency lockdown?")){const r=await post("/api/security/lockdown",{enabled:true});toast(r.ok?"Lockdown enabled":"Failed to enable lockdown");refresh()}};
$("unlockBtn").onclick=async()=>{const r=await post("/api/security/lockdown",{enabled:false});toast(r.ok?"Lockdown disabled":"Failed to disable lockdown");refresh()};
$("search").oninput=()=>render(cache);
$("deleteHistory").onclick=async()=>{if(confirm("Delete all stored events?")){const r=await api("/api/security/history",{method:"DELETE"});toast(r.ok?"History cleared":"Failed to clear history");refresh()}};
$("changeToken").onclick=async()=>{const a=$("newToken").value,b=$("confirmToken").value;if(a.length<12){toast("Token must be at least 12 characters");return}if(a!==b){toast("Token confirmation does not match");return}const r=await post("/api/security/token",{token:a});if(r.ok){auth=a;$("newToken").value="";$("confirmToken").value="";toast("Login token changed successfully")}else toast("Failed to change token")};
$("export").onclick=()=>{const rows=[["IP","Country","Path","Status","Time"],...(cache.events||[]).map(r=>[r.ip,r.country,r.path,r.status,r.time])];const csv=rows.map(row=>row.map(v=>'"'+String(v??"").replace(/"/g,'""')+'"').join(",")).join("\\n");const u=URL.createObjectURL(new Blob(["\\ufeff"+csv],{type:"text/csv"}));const a=document.createElement("a");a.href=u;a.download="sepehrsky-report.csv";a.click();URL.revokeObjectURL(u)};
window.onresize=()=>drawMap(cache.countryCodes||[]);
$("countrySearch")?.addEventListener("input", ()=>renderCountries(cache.blockedCountries||[]));
$("countryFilter")?.addEventListener("change", ()=>renderCountries(cache.blockedCountries||[]));
</script></body></html>`;
}

async function handleSecurityAPI(request, env, url, ip, country, path) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { "allow": "GET, POST, DELETE, OPTIONS" } });
  if (!await adminOK(request, env, ip, country)) return json({ error: "Unauthorized" }, 401);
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
      await sendRubika(env, `🔑 <b>Admin Token Changed</b>\n\nBy IP: <code>${ip}</code>\nCountry: ${country || "XX"}\nTime: ${new Date().toISOString()}`);
      return json({ success: true });
    }
    if (url.pathname === "/api/security/block" && request.method === "POST") {
      const body = await bodyJSON(request); await blockIP(env, body.ip);
      await sendRubika(env, `🚫 <b>Manual IP Block</b>\n\nIP: <code>${body.ip}</code>\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, blocked: body.ip });
    }
    if (url.pathname === "/api/security/unblock" && request.method === "POST") {
      const body = await bodyJSON(request); await unblockIP(env, body.ip);
      await sendRubika(env, `✅ <b>IP Unblocked</b>\n\nIP: <code>${body.ip}</code>\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, unblocked: body.ip });
    }
    if (url.pathname === "/api/security/whitelist" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await setWhitelist(env, body.ip, body.enabled);
      await sendRubika(env, `${body.enabled ? "✅" : "❌"} <b>${body.enabled ? "Added to Whitelist" : "Removed from Whitelist"}</b>\n\nIP: <code>${body.ip}</code>\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, ip: body.ip, enabled: body.enabled });
    }
    if (url.pathname === "/api/security/country" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.code !== "string" || body.code.length !== 2 || typeof body.blocked !== "boolean") {
        return json({ error: "Invalid country payload" }, 400);
      }
      if (body.blocked) await blockCountry(env, body.code);
      else await unblockCountry(env, body.code);
      await sendRubika(env, `${body.blocked ? "🌍🚫" : "🌍✅"} <b>Country ${body.blocked ? "Blocked" : "Unblocked"}</b>\n\nCode: <code>${body.code.toUpperCase()}</code>\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, code: body.code.toUpperCase(), blocked: body.blocked });
    }
    if (url.pathname === "/api/security/history" && request.method === "DELETE") {
      let deleted = 0, cursor;
      do {
        const page = await env.SECURITY_KV.list({ prefix: "event:", limit: 100, ...(cursor ? { cursor } : {}) });
        await Promise.all(page.keys.map(key => env.SECURITY_KV.delete(key.name)));
        deleted += page.keys.length; cursor = page.list_complete ? undefined : page.cursor;
      } while (cursor);
      await sendRubika(env, `🗑️ <b>Event History Cleared</b>\n\n${deleted} event(s) deleted\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, deleted });
    }
    if (url.pathname === "/api/security/rules" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.path !== "string" || !body.path.startsWith("/") || body.path.length > 180 ||
          !["block", "monitor"].includes(body.action)) return json({ error: "Invalid rule" }, 400);
      const rules = await readRules(env);
      if (rules.length >= MAX_RULES) return json({ error: "Rule limit reached" }, 400);
      rules.push({ id: crypto.randomUUID(), path: body.path, action: body.action });
      await kvPut(env, "config:rules", JSON.stringify(rules));
      await sendRubika(env, `🔥 <b>New Firewall Rule</b>\n\nPath: <code>${body.path}</code>\nAction: ${body.action}\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, rules });
    }
    if (url.pathname === "/api/security/rules" && request.method === "DELETE") {
      const id = url.searchParams.get("id");
      const rules = (await readRules(env)).filter(rule => rule.id !== id);
      await kvPut(env, "config:rules", JSON.stringify(rules));
      await sendRubika(env, `🔥 <b>Firewall Rule Deleted</b>\n\nRule ID: <code>${id}</code>\nBy: <code>${ip}</code>\nTime: ${new Date().toISOString()}`);
      return json({ success: true, rules });
    }
    if (url.pathname === "/api/security/lockdown" && request.method === "POST") {
      const body = await bodyJSON(request);
      if (typeof body.enabled !== "boolean") return json({ error: "Invalid enabled" }, 400);
      await kvPut(env, "config:lockdown", body.enabled ? "1" : "0");
      await saveEvent(env, { ip, country, path, method: request.method, status: body.enabled ? "LOCKDOWN_ENABLED" : "LOCKDOWN_DISABLED" });
      await sendRubika(env, `${body.enabled ? "🚨" : "🔓"} <b>Lockdown ${body.enabled ? "ENABLED" : "DISABLED"}</b>\n\nBy: <code>${ip}</code>\nCountry: ${country || "XX"}\nTime: ${new Date().toISOString()}`);
      return json({ success: true, enabled: body.enabled });
    }
    return json({ error: "Not found" }, 404);
  } catch (error) {
    const status = error.message === "Invalid IP" || error.message === "BODY_TOO_LARGE" ? 400 : 500;
    return json({ error: error.message === "SECURITY_KV is not configured." ? error.message : "Invalid request or security storage error" }, status);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url), ip = getIP(request), country = getCountry(request), path = url.pathname;

    if (isTrustedBot(request, ip)) {
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
        return new Response("ASSETS binding is not configured.", { status: 503 });
      }
      return env.ASSETS.fetch(request);
    }

    if (path === "/api/ota/latest" && request.method === "GET") {
      return handleOtaLatest(request, env);
    }

    // ✅ Rubika webhooks
    if (path === "/api/rubika/webhook" && request.method === "POST") {
      return handleRubikaWebhook(request, env, ctx);
    }
    if (path === "/api/rubika/inline" && request.method === "POST") {
      return handleRubikaInlineWebhook(request, env, ctx);
    }

    if (path === "/security" && request.method === "GET") {
      return new Response(dashboardHTML(), { headers: {
        "content-type": "text/html; charset=UTF-8", "cache-control": "no-store",
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        "x-frame-options": "DENY", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"
      }});
    }
    if (path.startsWith("/api/security/")) return handleSecurityAPI(request, env, url, ip, country, path);
    try {
      if (await readLockdown(env)) {
        return renderErrorPage(
          503,
          "lockdown is active",
          "The service is temporarily unavailable due to emergency lockdown. Please try again later."
        );
      }
      if (await isBlocked(env, ip)) {
        await saveEvent(env, { ip, country, path, method: request.method, status: "BLOCKED_IP" });
        return renderErrorPage(
          403,
          "access denied",
          "Your client does not have permission to get URL / from this server."
        );
      }
      if (await isCountryBlocked(env, country)) {
        await saveEvent(env, { ip, country, path, method: request.method, status: "COUNTRY_BLOCKED", suspicious: true });
        return renderErrorPage(
          403,
          "this country is not available",
          "Your client does not have permission to get URL / from this server."
        );
      }
      const whitelisted = await isWhitelisted(env, ip);
      if (!whitelisted) {
        const count = await countRate(env, ip);
        if (count > RATE_LIMIT) {
          if (ip !== "unknown" && env.SECURITY_KV) await blockIP(env, ip, RATE_BAN_TTL_SECONDS);
          await suspiciousEvent(env, { ip, country, path, method: request.method, status: "RATE_LIMITED_24H" });
          await sendRubika(env, `⚡ <b>Rate Limit Exceeded</b>\n\nIP: <code>${ip}</code>\nCountry: ${country || "XX"}\nPath: <code>${path}</code>\nBlocked for 24h\nTime: ${new Date().toISOString()}`);
          return renderErrorPage(
            429,
            "too many requests",
            "You have exceeded the request limit. IP is blocked for 24 hours."
          );
        }
      }
      const rules = await readRules(env);
      const matchingRule = rules.find(rule => normalizePath(path).includes(normalizePath(rule.path)));
      if (!whitelisted && (isSuspicious(path) || matchingRule?.action === "block")) {
        await suspiciousEvent(env, { ip, country, path, method: request.method, status: "SUSPICIOUS", honeypot: isSuspicious(path) });
        return renderErrorPage(
          403,
          "request blocked",
          "Your client does not have permission to get URL / from this server."
        );
      }
      if (matchingRule?.action === "monitor") await saveEvent(env, { ip, country, path, method: request.method, status: "CUSTOM_RULE_MONITOR" });
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") return new Response("ASSETS binding is not configured.", { status: 503 });
      const response = await env.ASSETS.fetch(request);
      await saveEvent(env, { ip, country, path, method: request.method, status: `OK_${response.status}`, ua: request.headers.get("user-agent") || "", network: getNetwork(request) });
      return response;
    } catch (error) {
      return renderErrorPage(
        503,
        "service unavailable",
        "Service temporarily unavailable. Please try again later."
      );
    }
  }
};
