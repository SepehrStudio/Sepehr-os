```markdown
# 🛡️ Sepehr OS Security

> **A production-grade, cloud-native security layer for web applications — built by a 12-year-old developer on Cloudflare Workers.**

[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)
[![D1 Database](https://img.shields.io/badge/D1-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://developers.cloudflare.com/d1/)
[![KV Storage](https://img.shields.io/badge/KV-Storage-F38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://developers.cloudflare.com/kv/)
[![Security Test](https://img.shields.io/badge/Security%20Test-A%2B%20(100%25)-brightgreen?style=for-the-badge)](#-security-test-results)
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

---

## 📖 Table of Contents

- [Overview](#-overview)
- [Why This Project Exists](#-why-this-project-exists)
- [Architecture](#-architecture)
- [Features](#-features)
- [Security Model](#-security-model)
- [Quick Start](#-quick-start)
- [Configuration](#-configuration)
- [Dashboard](#-dashboard)
- [API Reference](#-api-reference)
- [Security Test Results](#-security-test-results)
- [Project Structure](#-project-structure)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Author](#-author)
- [License](#-license)

---

## 🌟 Overview

**Sepehr OS Security** is a lightweight, serverless security layer built on top of **Cloudflare Workers**. It sits in front of any web application and provides enterprise-grade protection without the need for dedicated infrastructure:

- 🛡️ **Googlebot Spoof Protection** — verifies both User-Agent and IP ranges
- ⚡ **Atomic Rate Limiting** — powered by D1 (SQLite at the edge) for accurate concurrent handling
- 🚫 **IP Block / Unblock** — manual and automatic blocking with TTL
- ✅ **Whitelist** — bypass all security checks for trusted IPs
- 🚨 **Emergency Lockdown** — instant 503 for public traffic while admin APIs remain available
- 🕶️ **Stealth Verification** — custom 4-square click pattern after token authentication
- 📊 **Real-time Dashboard** — live monitoring, traffic map, event logs, CSV export
- 🔐 **Token Authentication** — constant-time comparison, stored in KV (not hardcoded)
- 🌐 **Multi-language ready** — English UI, RTL/LTR support
- 🔄 **Graceful Degradation** — falls back to KV if D1 is unavailable

---

## 💡 Why This Project Exists

Security on the web is often an afterthought — especially for small projects and personal websites. Most developers rely on generic WAFs or skip security entirely because it seems too complex.

**Sepehr OS Security** was built to prove that:

1. **Security can be simple** — a single Worker file, no external dependencies
2. **Security can be free** — runs entirely on Cloudflare's free tier
3. **Security can be built by anyone** — even a 12-year-old developer

The project was created by **Sepehr**, a 12-year-old developer from Iran, who wanted to protect his own projects (like **SepehrOS**) from abuse, bots, and bad actors.

> *"I don't need a certificate to show I can build. My code is my certificate."*

---

## 🏗️ Architecture

```

┌─────────────────────────────────────────────────────────────┐
│                     Cloudflare Edge                          │
│  ┌───────────────────────────────────────────────────────┐  │
│  │            Sepehr OS Security Worker                  │  │
│  │                                                       │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐  │  │
│  │  │  isTrusted  │  │  countRate  │  │  isBlocked   │  │  │
│  │  │    Bot      │  │   (D1)      │  │  (KV)        │  │  │
│  │  └─────────────┘  └─────────────┘  └──────────────┘  │  │
│  │                                                       │  │
│  │  ┌─────────────────────────────────────────────────┐  │  │
│  │  │         Security Dashboard (Admin Panel)        │  │  │
│  │  │  Login → Stealth → Overview / IP / Rules / Admin │  │  │
│  │  └─────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────┘  │
│                                                              │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │    KV       │  │     D1      │  │      ASSETS         │  │
│  │  (config)   │  │  (rate)     │  │  (static files)     │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
└─────────────────────────────────────────────────────────────┘

```

---

## ✨ Features

### 🛡️ Bot Protection
- Detects trusted bots (`Googlebot`, `Bingbot`, `YandexBot`, `DuckDuckBot`, `Baiduspider`, `Applebot`, `Slurp`, `Twitterbot`, `facebookexternalhit`, `LinkedInBot`, `TelegramBot`)
- **Googlebot verification**: checks both User-Agent **and** official IP ranges (`66.249.64.0/19`, `64.233.160.0/19`, `72.14.192.0/18`)
- Spoofed Googlebot (UA without matching IP) falls through to normal security checks

### ⚡ Rate Limiting
- **30 requests per minute** per IP (configurable)
- **Atomic counting via D1** — concurrent requests are handled correctly
- **KV fallback** if D1 is unavailable
- Automatic 24-hour block after exceeding the limit

### 🚫 IP Management
- Manual block / unblock via dashboard or API
- Automatic blocking after 5 suspicious events in 10 minutes
- **Whitelist** — bypass all security checks
- Full IP validation (IPv4 + IPv6)

### 🚨 Emergency Lockdown
- One click to return **503** to all public traffic
- Admin APIs and dashboard remain accessible
- Useful during attacks or maintenance

### 🕶️ Stealth Verification
- After token login, a **4-square pattern** is required:
```

TL × 6  →  BR × 2  →  BL × 7  →  TL × 5  →  TR × 3

```
- Wrong pattern → 5-second lockout
- Pattern is stored in JavaScript (not configurable via UI)

### 📊 Dashboard
- **Overview**: 7-day requests, countries, suspicious events, blocked IPs, security score, health status
- **Traffic & Events**: live monitoring, search, CSV export, clear history
- **IP Management**: block / unblock / whitelist, risk scores
- **Firewall Rules**: path-based block/monitor rules
- **Admin Settings**: change token, auto-protection info
- **Threat Timeline**: recent suspicious/blocked events
- **Event Terminal**: raw log output

### 🔐 Authentication
- **Token-based** (constant-time comparison to prevent timing attacks)
- Token stored in **KV** (`config:admin_token`), not in code
- Fallback to `env.ADMIN_TOKEN` secret
- Last-resort fallback (should be removed in production): `"Sepehr.9094.m"`

---

## 🔐 Security Model

### Request Lifecycle

```

1. isTrustedBot(request, ip)
   ├─ Trusted bot? → ASSETS.fetch() → done
   └─ Not trusted → continue
2. /security + GET
   └─ Return dashboard HTML
3. /api/security/*
   └─ handleSecurityAPI() → adminOK() check → route
4. readLockdown(env)
   └─ Lockdown active? → 503
5. isBlocked(env, ip)
   └─ Blocked? → 403
6. isWhitelisted(env, ip)
   ├─ Whitelisted? → skip rate limit + rules
   └─ Not whitelisted → countRate()
7. countRate(env, ip) > RATE_LIMIT
   └─ Exceeded? → blockIP(ip, 24h) → 429
8. readRules(env)
   └─ Matching block rule? → suspiciousEvent() → 403
9. ASSETS.fetch(request)
   └─ OK → saveEvent() → 200

```

### Rate Limiting (D1)

```sql
INSERT INTO rate_limit (ip, window_start, count)
VALUES (?, ?, 1)
ON CONFLICT(ip, window_start)
DO UPDATE SET count = count + 1
RETURNING count
```

Why D1? KV is eventually consistent — concurrent requests all read 0 and write 1. D1's ON CONFLICT DO UPDATE is atomic, so concurrent requests are counted correctly.

Token Comparison

```js
function constantTimeEqual(a, b) {
  const left = new TextEncoder().encode(String(a));
  const right = new TextEncoder().encode(String(b));
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}
```

Prevents timing attacks by always comparing the full length.

---

🚀 Quick Start

Prerequisites

· Cloudflare account
· Wrangler CLI (optional)
· A domain or *.workers.dev subdomain

1. Clone & Install

```bash
git clone https://github.com/SepehrStudio/sepehrsky-os.git
cd sepehrsky-os
npm install -g wrangler
```

2. Create D1 Database

```bash
wrangler d1 create sepehr-security
```

Then run the schema:

```sql
CREATE TABLE IF NOT EXISTS rate_limit (
  ip TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (ip, window_start)
);
```

3. Create KV Namespace

```bash
wrangler kv:namespace create SECURITY_KV
```

4. Configure wrangler.jsonc

```jsonc
{
  "name": "sepehrsky-os",
  "main": "./worker.js",
  "compatibility_date": "2026-09-03",
  "assets": {
    "directory": ".",
    "binding": "ASSETS",
    "run_worker_first": true
  },
  "kv_namespaces": [
    { "binding": "SECURITY_KV", "id": "YOUR_KV_ID" }
  ],
  "d1_databases": [
    {
      "binding": "SECURITY_DB",
      "database_name": "sepehr-security",
      "database_id": "YOUR_D1_ID"
    }
  ]
}
```

5. Set Admin Token (Secret)

```bash
wrangler secret put ADMIN_TOKEN
# Paste a strong 32+ character token
```

6. Deploy

```bash
wrangler deploy
```

7. Access Dashboard

```
https://<your-worker>.workers.dev/security
```

---

⚙️ Configuration

All tuning values live at the top of worker.js:

Constant Default Description
RATE_LIMIT 30 Max requests per minute per IP
RATE_WINDOW_MS 60_000 Rate limit window (1 minute)
RATE_BAN_TTL_SECONDS 86_400 Block duration after rate limit (24h)
AUTO_BLOCK_THRESHOLD 5 Suspicious events before auto-block
AUTO_BLOCK_WINDOW_MS 600_000 Auto-block window (10 min)
AUTO_BLOCK_TTL_SECONDS 3_600 Auto-block TTL (1 hour)
EVENT_TTL_SECONDS 604_800 Event retention (7 days)
MAX_EVENTS 200 Max events returned to dashboard
MAX_RULES 100 Max firewall rules
MAX_BODY_BYTES 16_384 Max API body size

---

📊 Dashboard

The security dashboard is served at /security. It includes:

Tab Features
Overview 7-day requests, countries, suspicious events, blocked IPs, security score, health status
Traffic & Events Live monitoring, search, CSV export, clear history
IP Management Block / Unblock / Whitelist, risk scores, whitelist list
Firewall Rules Path-based block/monitor rules
Admin Settings Change token, auto-protection settings
Threat Timeline Recent suspicious/blocked events
Event Terminal Raw log output

---

🔌 API Reference

All API endpoints require Authorization: Bearer <token>.

Method Endpoint Description
GET /api/security/stats Full dashboard stats
POST /api/security/token Change admin token (min 12 chars)
POST /api/security/block Block an IP
POST /api/security/unblock Unblock an IP
POST /api/security/whitelist Add/remove from whitelist (enabled: true/false)
DELETE /api/security/history Clear all events
POST /api/security/rules Add firewall rule ({ path, action })
DELETE /api/security/rules?id=<id> Delete firewall rule
POST /api/security/lockdown Enable/disable lockdown ({ enabled: true/false })

Example: Block an IP

```bash
curl -X POST https://<your-worker>.workers.dev/api/security/block \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"ip":"1.2.3.4"}'
```

Example: Unblock an IP

```bash
curl -X POST https://<your-worker>.workers.dev/api/security/unblock \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"ip":"1.2.3.4"}'
```

---

🧪 Security Test Results

Automated test suite (security_test_pro.py) — run against the live deployment:

```
✅ Connectivity: HTTP 200
✅ Auth (valid/invalid): valid=200, invalid=401
✅ DDoS protection: codes={'200': 29, '429': 26, '403': 36, '503': 9}
✅ Block/Unblock: API responses
✅ Whitelist bypass: codes={'200': 35}
✅ Stealth UI: HTML presence
✅ D1/KV Health: {'kv': True, 'd1': True, 'assets': True}

Score: 100.0% — Grade: A+
7/7 checks passed
```

---

📁 Project Structure

```
sepehrsky-os/
├── worker.js              # Main Worker code (security + dashboard)
├── wrangler.jsonc         # Cloudflare configuration
├── README.md              # This file
├── sitemap.xml            # SEO sitemap
├── robots.txt             # Crawler rules
├── security_test_pro.py   # Automated security test suite
├── security_report.html   # Generated test report
└── assets/                # Static files (SepehrOS, etc.)
```

---

🗺️ Roadmap

☑ Googlebot spoof protection (UA + IP)
☑ Atomic rate limiting (D1)
☑ Block / Unblock / Whitelist
☑ Emergency Lockdown
☑ Stealth Verification (4-square pattern)
☑ Real-time dashboard
☑ CSV export
☑ Automated test suite
☐ WebAuthn support
☐ Face liveness detection
☐ Multi-language dashboard (FA / EN / AR)
☐ Geo-blocking by country
☐ IP reputation scoring (external API)
☐ Alert system (Email / Telegram)
☐ Audit log for admin actions
☐ Two-factor authentication (TOTP)

---

🤝 Contributing

Contributions are welcome! If you find a bug or want to add a feature:

1. Fork the repo
2. Create a branch (git checkout -b feature/amazing)
3. Commit your changes (git commit -m 'Add amazing feature')
4. Push (git push origin feature/amazing)
5. Open a Pull Request

Please make sure to:

· Test your changes with security_test_pro.py
· Keep the code style consistent
· Update the README if you add new features

---

👤 Author

Sepehr — 12-year-old developer, pianist, and founder of SepehrStudio.

· 🎹 Plays piano by ear (Shadmehr Aghili songs)
· 💻 Builds web OS and security systems with Cloudflare Workers
· 🌟 Believes that building is the best proof of skill

"I don't need a certificate to show I can build. My code is my certificate."

---

📄 License

MIT © SepehrStudio

---

🙏 Acknowledgments

· Cloudflare Workers — serverless platform
· D1 — SQLite at the edge
· KV — global key-value storage
· Font Awesome — icons
· Inter — typography

---

⭐ Show Your Support

If this project helped you or inspired you, please give it a ⭐ on GitHub!

---

Built with ❤️ by SepehrStudio — because age is just a number.

```
