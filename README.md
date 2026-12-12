# Email Malicious Scorer

A Gmail add-on that checks the email you open and shows a maliciousness score (0–100), a verdict and the reasons behind it.

## Architecture

```
Gmail ──► Apps Script add-on ──HTTPS, x-api-key, via ngrok──► FastAPI backend (Docker)
          reads the email,                                     ├─ local rules and scoring
          shows the card                                       ├─ Safe Browsing, VirusTotal
                                                               └─ SQLite: blocklist, history
```

| Part | Where | Role |
| --- | --- | --- |
| Add-on | `frontend/` | `Code.gs` reads the message and draws the cards; `extract.js` parses it |
| API | `backend/app/api/` | Routes and the API key check |
| Services | `backend/app/services/` | Rules, scoring, reputation lookups, storage |

## APIs used

| API | Used for | Limits |
| --- | --- | --- |
| Gmail add-on, `GmailApp`, `CardService` | Read the open message and show the result | 30 seconds per action ([quotas](https://developers.google.com/apps-script/guides/services/quotas)) |
| `UrlFetchApp`, `PropertiesService` | Call the backend and keep its address and key | Only the ngrok domains in the manifest |
| [Google Safe Browsing v4](https://developers.google.com/safe-browsing/v4/lookup-api) | Is a link known phishing or malware? | Free key, non-commercial use |
| [VirusTotal v3](https://docs.virustotal.com/reference/overview) | Is a link or attachment hash flagged? | Free key: 4 requests/min, 500/day, non-commercial use |

Both reputation services are optional. Without a key, that check is off.

Backend endpoints (all except `/health` need the key): `GET /health`, `GET /api/v1/status`, `POST /api/v1/scan`, `GET|POST /api/v1/blocklist`, `DELETE /api/v1/blocklist/{value}`, `GET /api/v1/history`.

## Features

- **Email analysis:** Gmail's own SPF, DKIM and DMARC results; sender tricks (lookalike domains, brand impersonation, different Reply-To); deceptive links; risky attachments; urgency, password and payment wording.
- **Reputation:** known-bad links and files are marked malicious.
- **Explainable result:** score, verdict, advice and the points each signal added.
- **Personal blocklist:** block or unblock a sender from the card. Domains can be blocked through the API.
- **Scan history:** recent scans, one entry per message.
- **Settings:** connect the backend from the add-on and see which reputation checks are on.
- **Failure handling:** a failed lookup shows "partly checked"; an unreachable backend shows "Could not check this email", never "Low risk".

## Run it

You need Docker, [ngrok](https://ngrok.com/) and a Gmail account. Commands run from the repository root.

**1. Configure the backend.** This creates `backend/.env` with a random key:

```bash
[ -f backend/.env ] || sed "s/^BACKEND_API_KEY=$/BACKEND_API_KEY=$(openssl rand -hex 32)/" backend/.env.example > backend/.env
```

Optionally add `SAFE_BROWSING_API_KEY` and `VIRUSTOTAL_API_KEY` to that file.

**2. Start it and open a tunnel:**

```bash
docker compose up --build -d
```

```bash
ngrok http 8000
```

**3. Install the add-on.**

1. Create a project at [script.google.com](https://script.google.com/) and turn on **Show "appsscript.json" manifest file** in Project Settings.
2. Copy `frontend/Code.gs` into `Code.gs`, `frontend/extract.js` into a new script file named `extract`, and `frontend/appsscript.json` over the manifest.
3. Choose **Deploy → Test deployments → Install**.
4. Open an email in Gmail, click **Email Risk Scorer** in the sidebar and authorize it.
5. Paste the ngrok `https://` address and your `BACKEND_API_KEY`, then **Save and test**.

## Tests

```bash
docker compose run --rm --build tests
```

```bash
node --test frontend/test/*.test.js
```

The backend has unit tests and integration tests against a real server and a fake reputation provider. The add-on runs against fake Google services. GitHub Actions runs everything on each pull request.

## Scoring

Each signal adds points. Points are capped per category, the total stops at 100, and the reasons on the card add up to the score.

| Score | Verdict |
| --- | --- |
| 0–29 | Low risk |
| 30–69 | Suspicious |
| 70–100 | Malicious |

Category caps: authentication 40, sender 35, links 40, attachments 40, wording 20. A Safe Browsing match, three or more VirusTotal engines, or a sender on your blocklist scores 100 on its own. The caps stop a single noisy category from reaching "Malicious". The full signal table is in [docs/decisions.md](docs/decisions.md#scoring-strategy).

## Decisions and trade-offs

| Decision | Why | Trade-off |
| --- | --- | --- |
| Thin add-on, FastAPI backend | Provider keys stay on the server; logic is testable | A server and a tunnel to run |
| One shared API key, no default | Simple, and nothing secret is committed | No per-user identity; a Google ID token would be the next step |
| Hand-weighted rules | Every point can be explained | False positives and misses |
| Send as little as possible | Query strings and bodies hold secrets | Less exact link matching |
| SQLite | No database to set up | One server only |

More detail: [docs/decisions.md](docs/decisions.md).

## Privacy

- The backend receives the sender, subject, up to 5,000 characters of body text, links without query strings, and attachment names, types and hashes. File contents stay in Gmail.
- History stores the message ID, time, score, verdict and reasons. It does not store the subject or body.
- Google and VirusTotal receive only public links (no query strings) and file hashes.

## Known limitations

- Runs locally; the add-on stops working when the backend or ngrok is off.
- Automated tests use fake Google services and fake reputation providers, not the real ones.
- A new phishing page that no provider lists is caught only by the local rules.
- Link paths are sent to Google and VirusTotal, and a path can carry a reset or unsubscribe token.
- Newsletter tracking links whose text shows another domain are flagged as mismatches.
- VirusTotal checks at most 4 items per scan.
- Attachment contents are not analyzed, only names, types and hashes.
- The add-on allows ngrok domains only; another host needs a manifest change.
