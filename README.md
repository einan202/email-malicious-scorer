# Email Malicious Scorer

A Gmail add-on that analyzes an opened email and shows a maliciousness score, a clear verdict, and the reasons behind it.

## Quick start

You’ll need Git, Docker with Compose, and ngrok with a free account. The backend image includes Python and its dependencies.

### Run the backend

**Get the code and create your settings file**

```bash
git clone https://github.com/einan202/email-malicious-scorer.git
cd email-malicious-scorer
cp backend/.env.example backend/.env
```

**Fill in `backend/.env`** (no quotes or spaces around the values):

| Variable | Needed? | What to put |
| --- | --- | --- |
| `BACKEND_API_KEY` | Yes | A secret of at least 32 ASCII characters. `openssl rand -hex 32` makes one. |
| `SAFE_BROWSING_API_KEY` | Optional | A Google Cloud API key with Safe Browsing enabled. |
| `VIRUSTOTAL_API_KEY` | Optional | The API key from your VirusTotal profile. |

You can leave both provider keys blank. FastAPI still scores the email using local rules and the blocklist. The add-on always needs the backend and its `BACKEND_API_KEY`.

**Start it**

```bash
docker compose up --build -d --wait
```

The command returns once the server is healthy. You can browse and try the API at `http://localhost:8000/docs`. `docker compose down` stops it and keeps your blocklist and history.

### Gmail Add-on Setup (Frontend)

1. **Create an Apps Script project:** go to [script.google.com](https://script.google.com/), select **New project** and name it `email-malicious-scorer`.
2. **Copy the source code:** replace the contents of `Code.gs` with `frontend/Code.gs`.
3. **Configure the manifest:** in **Project Settings** (the gear icon) enable **Show "appsscript.json" manifest file in editor**, then replace the contents of `appsscript.json` with `frontend/appsscript.json` and save.
4. **Expose the backend to Gmail** with [ngrok](https://ngrok.com/). The first time, create a free account and run the `ngrok config add-authtoken` command from its dashboard. Then start the tunnel and leave it running:

   ```bash
   ngrok http 8000
   ```

5. **Install and connect:** select **Deploy** → **Test deployments** → **Install**. In Gmail, open an email, click **Email Risk Scorer** in the right sidebar and authorize it with **all** permissions. Enter the ngrok `https://` address and your `BACKEND_API_KEY`, then click **Save and test**. Reopen the email to see the score.

## About the project

### Architecture

- **Frontend (Google Apps Script and CardService).** Reads the selected Gmail message and renders the side-panel card.
- **Backend (FastAPI).** Scores email evidence and checks reputation with Safe Browsing and VirusTotal. The demo runs locally through ngrok.
- **Data layer (SQLite).** Stores the blocklist and scan history shared by everyone using the same backend key.
- **API validation (Pydantic).** Validates scan requests and defines the score, verdict, and reasons returned to the card.

### APIs and limits

| API | Why we use it | Known limits |
| --- | --- | --- |
| GmailApp and CardService | Read the open email and display its card. | 30 seconds per add-on execution. [Quotas](https://developers.google.com/apps-script/guides/services/quotas) |
| FastAPI | `POST /api/v1/scan` returns the score, verdict, and reasons. | Requires the local server and ngrok. |
| Google Safe Browsing v4 | Check links against known phishing and malware lists. [Lookup API](https://developers.google.com/safe-browsing/v4/lookup-api) | Optional key. Non-commercial use. |
| VirusTotal v3 | Look up links and attachment SHA-256 hashes. [API](https://docs.virustotal.com/reference/overview) | Optional key. Public API is non-commercial, with 4 requests/min and 500/day. |

VirusTotal gets at most four new requests per scan. Cached results don’t count toward this limit.

### Features

- **Contextual extraction:** Reads the open email's sender, Reply-To, Gmail's own SPF, DKIM and DMARC results, links and attachments, with no input from the user. Query strings are cut from links, and file contents stay in Gmail.
- **Sender and link checks:** Detects brand impersonation, lookalike domains, a different Reply-To, link text that shows one domain but opens another, raw IP addresses, shorteners and script links.
- **Attachment checks:** Flags files that can run code, disguised double extensions and macro documents, and sends only each file's SHA-256 for reputation lookup.
- **Threat intelligence:** Checks links with Google Safe Browsing and links and file hashes with VirusTotal. The score reaches 100 if Safe Browsing flags a link or at least three VirusTotal scanners flag the same item.
- **Transparent scoring:** A deterministic 0–100 score with a cap per category: low risk (0–29), suspicious (30–69) or malicious (70–100).
- **Explainable verdicts:** A score ring, one line of advice, and each signal in plain English with the points it added (for example, "A link shows a different domain from its destination. +30").
- **Blocklist.** Block or unblock a sender from the card. Reopen the email to see the updated verdict. Blocked senders score 100. Whole domains can be blocked through the API, except shared providers such as gmail.com.
- **Scan history:** One entry per email, rescans included, keeping the last 50 with time, score, verdict and reasons, without the subject or body.
- **Home screen and settings:** Totals of checked, suspicious and malicious emails, which reputation checks are on, recent scans and the backend connection.

### Known limitations

- Runs locally; it stops working when the backend or ngrok is off.
- Hand-picked scoring weights, so expect some false positives and misses.
- One shared API key, so there is no per-user identity. The demo sends message details through ngrok. See [what leaves Gmail](docs/features.md#privacy).
- There are no automatic retries. If a provider times out or rate-limits a request, the card shows “Partly checked” with the available results. If the backend is unreachable, the add-on shows an error. Reopen the email to try again.

### More documentation

- [Flow diagrams](docs/FLOWS.md)
- [Decisions and scoring](docs/decisions.md)
- [Features, privacy and limitations](docs/features.md)
- [Testing](docs/testing.md)
