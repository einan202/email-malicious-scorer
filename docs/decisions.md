# Architecture Decisions

## Use additional backend service with sqlite db

**Backend.** We chose FastAPI to manage Safe Browsing and VirusTotal in one place. We configure provider keys on the backend once, reuse cached lookups across scans, and test timeouts and provider failures without opening Gmail.

**SQLite** keeps the blocklist and history across restarts. Each backend key identifies one shared profile. Rescanning replaces the existing row for that profile and message.

**Pydantic** validates scan requests and keeps the score, verdict, and reasons consistent in API responses.

**Trade-offs.** FastAPI adds a service and tunnel to run for the demo. SQLite allows one writer at a time, so simultaneous scans can contend when saving history.

## Initialize SQLite tables on startup

**Decision.** Create the blocklist and history tables on startup with `CREATE TABLE IF NOT EXISTS`. Defer versioned migrations until the schema changes.

**Why.** The two tables are enough for the demo, and a fresh installation needs no separate database setup.

**Trade-off.** Startup leaves existing tables unchanged. We’ll need a migration to update their structure while preserving saved blocks and scan history.

## Use ngrok for the local FastAPI backend

**Decision.** Use ngrok's free development domain to connect the Gmail add-on to the local FastAPI backend.

**Why.** The URL stays the same between runs, so it is entered once in the add-on's settings card. The local inspector at `localhost:4040` helps debug requests.

**Trade-off.** ngrok requires a free account. Cloudflare Quick Tunnel can run without an account, but its temporary URL would need to be updated after a restart.

## Scoring strategy

Each email starts at 0. Warning signs add points, up to 100. Each category has a limit so similar warnings don’t add too many points.

**0–29** Low risk · **30–69** Suspicious · **70–100** Malicious

| Category | Warning signs and points | Limit |
| --- | --- | ---: |
| Authentication | DMARC failure +30, SPF failure +15 or soft failure +8, DKIM failure +10 | 40 |
| Sender | Lookalike domain or misleading address +25, brand impersonation or encoded domain +20, different reply domain or brand in domain +15 | 35 |
| Links | Misleading destination +30, script +25, IP address or hidden destination +20, encoded domain +15, shortened link or risky domain ending +5 | 40 |
| Attachments | Disguised or executable file +35, macro-enabled document +20, archive +5 | 40 |
| Wording | Urgency, requests for login details or payment +5 each | 20 |
| Reputation | Safe Browsing match +100, highest VirusTotal count for one item +25 (1–2 scanners) or +100 (3+) | 100 |
| Blocklist | Blocked sender or domain +100 | 100 |

**Example.** A misleading link (+30) and a different reply domain (+15) give **45/100 — Suspicious**.

**Trade-off.** Fixed rules are easy to explain but can miss threats or flag legitimate emails. Failed lookups show “Partly checked.”

## Summary of the main trade-offs

| Decision | Why | Trade-off |
| --- | --- | --- |
| Thin add-on, FastAPI backend | Provider keys stay on the server; logic is testable | A server and a tunnel to run |
| One shared API key, no default | Simple, and nothing secret is committed | No per-user identity; a Google ID token would be the next step |
| Hand-weighted rules | Every point can be explained | False positives and misses |
| Send as little as possible | Query strings and bodies hold secrets | Less exact link matching |
| SQLite | No database to set up | One server only |
| Create tables on startup | Simple first run | Existing tables need migrations when their structure changes |
