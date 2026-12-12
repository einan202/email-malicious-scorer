# Architecture Decisions

## Use additional backend service with sqlite db

**Backend.** We chose FastAPI to manage Safe Browsing and VirusTotal in one place. We configure provider keys on the backend once, reuse cached lookups across scans, and test timeouts and provider failures without opening Gmail.

**SQLite** keeps personal blocklists and scan history across restarts. A unique constraint keeps one history row per message per user, and the database runs inside the local service.

**Pydantic** validates scan requests and keeps the score, verdict, and reasons consistent in API responses.

**Trade-offs.** FastAPI adds a service and tunnel to run for the demo. SQLite allows one writer at a time, so simultaneous scans can contend when saving history.

## Use ngrok for the local FastAPI backend

**Decision.** Use ngrok's free development domain to connect the Gmail add-on to the local FastAPI backend.

**Why.** The URL stays the same between runs, so we can set `BACKEND_BASE_URL` once in Apps Script's Script Properties. The local inspector at `localhost:4040` helps debug requests.

**Trade-off.** ngrok requires a free account. Cloudflare Quick Tunnel can run without an account, but its temporary URL would need to be updated after a restart.

## Scoring strategy

**How it works.** Every signal that fires adds points and a plain-English reason. Points are summed per category, each category has a cap, and the total stops at 100. The points shown on the card always add up to the score.

**Verdicts.** 0–29 low risk, 30–69 suspicious, 70–100 malicious.

| Category (cap) | Signal | Points |
| --- | --- | --- |
| Authentication (40), from Gmail's own header only | DMARC fail / SPF fail / SPF softfail / DKIM fail | 30 / 15 / 8 / 10 |
| Sender (35) | Lookalike brand domain; sender name shows another domain's address | 25 |
| | Sender name claims a brand; punycode domain | 20 |
| | Reply-To on another domain; brand name inside the domain | 15 |
| Links (40) | Link text shows one domain, link opens another | 30 |
| | Script link | 25 |
| | Destination hidden before `@`; raw IP address | 20 |
| | Punycode domain / shortener / often-abused ending | 15 / 5 / 5 |
| Attachments (40) | Disguised double extension, or a type that can run code | 35 |
| | Office file with macros / archive | 20 / 5 |
| Content (20) | Urgency, credential request, payment request | 5 each |
| Reputation (100) | Google Safe Browsing match, or 3+ VirusTotal engines | 100 |
| | 1–2 VirusTotal engines | 25 |
| Blocklist (100) | You blocked the sender | 100 |

**Why.** Every point traces to one named signal, so a user can see why. Caps stop one noisy area from reaching "malicious" alone: that needs evidence from two areas. A known-bad link or file, or a blocked sender, is decisive on its own.

**Missing information.** Unknown authentication adds nothing. A lookup that fails, times out or is skipped marks the result "partial" and never lowers the score.

**Trade-offs.** The weights are hand-picked, not learned from data, so expect false positives and misses. Related signals can add up, limited only by the caps. A brand-new phishing page that no provider lists is caught only by the local rules.

**Alternatives not chosen.** An unbounded sum (hard to read), severity tiers (coarse), a trained model (no labelled data, hard to explain).

**Known limits.** Link paths (not query strings) are sent to Google and VirusTotal, and a path can carry a reset or unsubscribe token. Newsletter tracking links whose text shows another domain are flagged as mismatches. VirusTotal checks at most 4 items per scan.

## Summary of the main trade-offs

| Decision | Why | Trade-off |
| --- | --- | --- |
| Thin add-on, FastAPI backend | Provider keys stay on the server; logic is testable | A server and a tunnel to run |
| One shared API key, no default | Simple, and nothing secret is committed | No per-user identity; a Google ID token would be the next step |
| Hand-weighted rules | Every point can be explained | False positives and misses |
| Send as little as possible | Query strings and bodies hold secrets | Less exact link matching |
| SQLite | No database to set up | One server only |
