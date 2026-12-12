# Email Malicious Scorer

A Gmail add-on that analyzes an opened email and shows a maliciousness score, a clear verdict, and the reasons behind it.

### Architecture

- **Frontend (Google Apps Script and CardService).** Reads the selected Gmail message and renders the side-panel card.
- **Backend (FastAPI).** Scores email evidence and checks reputation with Safe Browsing and VirusTotal. The demo runs locally through ngrok.
- **Data layer (SQLite).** Stores personal blocklists and scan history.
- **API validation (Pydantic).** Validates scan requests and defines the score, verdict, and reasons returned to the card.

### APIs and limits

| API | Why we use it | Known limits |
| --- | --- | --- |
| GmailApp and CardService | Read the open email and display its card. | 30 seconds per add-on execution. [Quotas](https://developers.google.com/apps-script/guides/services/quotas) |
| FastAPI | `POST /api/v1/scan` returns the score, verdict, and reasons. | Requires the local server and ngrok. |
| Google Safe Browsing v4 | Check links against known phishing and malware lists. [Lookup API](https://developers.google.com/safe-browsing/v4/lookup-api) | Optional key. Non-commercial use. |
| VirusTotal v3 | Look up links and attachment SHA-256 hashes. [API](https://docs.virustotal.com/reference/overview) | Optional key. Public API is non-commercial, with 4 requests/min and 500/day. |

If a provider times out or hits a rate limit, the scorer returns the local result and marks the scan as partial.

### Features

- Checks sender authentication, sender identity, links, attachments and wording.
- Shows a 0–100 score: low risk (0–29), suspicious (30–69) or malicious (70–100), as a colored ring with reasons.
- Personal blocklist, scan history and backend settings in the add-on.

### Known limitations

- Runs locally; it stops working when the backend or ngrok is off.
- Hand-picked scoring weights, so expect some false positives and misses.
- One shared API key, so there is no per-user identity.
- Apps Script cannot set a request timeout, so a hung backend ends in Gmail's own error after 30 seconds.

### Running Backend

You need Docker and [ngrok](https://ngrok.com/). Get the code with `git clone https://github.com/einan202/email-malicious-scorer.git && cd email-malicious-scorer`, and run these from that folder.

1. **Create the settings file** with a random key, then optionally add the provider keys to `backend/.env`:

   ```bash
   [ -f backend/.env ] || sed "s/^BACKEND_API_KEY=$/BACKEND_API_KEY=$(openssl rand -hex 32)/" backend/.env.example > backend/.env
   ```

2. **Start the backend** and check it answers `{"status":"ok"}`:

   ```bash
   docker compose up --build -d --wait
   ```

   ```bash
   curl http://127.0.0.1:8000/health
   ```

3. **Expose it to Gmail.** The first time only, create a free ngrok account and run the `ngrok config add-authtoken` command shown on its dashboard. Then start the tunnel, leave it running, and copy its `https://` address:

   ```bash
   ngrok http 8000
   ```

To stop, press Ctrl+C in the ngrok terminal and run `docker compose down`. The blocklist and history are kept. To start again, repeat the commands in steps 2 and 3; the add-on keeps its settings while the ngrok address stays the same.

### Running Frontend (Apps Script)

To run the frontend UI directly inside your Gmail inbox, you must deploy the Google Apps Script code to your Google account.

1. **Set up the project**
   - Open [Apps Script](https://script.google.com/), select **New project**, and name it `email-malicious-scorer`.
2. **Add the script**
   - In the editor, replace the starter `Code.gs` with the contents of `frontend/Code.gs`.
3. **Add the manifest**
   - Open **Project Settings** (the gear icon) and enable **"Show 'appsscript.json' manifest file in editor"**.
   - Return to the editor, replace the contents of `appsscript.json` with `frontend/appsscript.json`, and save.
4. **Install a test deployment**
   - Go to **Deploy** → **Test deployments**. Select **Google Workspace Add-on** as the type, then click **Install**.
5. **Connect it in Gmail**
   - Open an email, click **Email Risk Scorer** in the right sidebar, and authorize it with **all** permissions selected.
   - Enter the ngrok `https://` address and your `BACKEND_API_KEY`, then click **Save and test**. On macOS this copies the key:

     ```bash
     grep '^BACKEND_API_KEY=' backend/.env | cut -d= -f2 | tr -d '\n' | pbcopy
     ```

### More documentation

- [Decisions and scoring](docs/decisions.md)
- [Features, privacy and limitations](docs/features.md)
- [Testing](docs/testing.md)
