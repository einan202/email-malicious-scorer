# Email Malicious Scorer

A Gmail add-on designed to analyze an opened email and show a maliciousness score, a clear verdict, and the reasons behind it.

The current scaffold displays the selected email's subject and sender in the Gmail side panel. The architecture and APIs below describe the target design.

### Architecture

- **Frontend (Google Apps Script and CardService).** Reads the selected Gmail message and renders the side-panel card.
- **Backend (FastAPI).** Scores email evidence and checks reputation with Safe Browsing and VirusTotal. The demo runs locally through ngrok.
- **Data layer (SQLite).** Stores personal blocklists and scan history.
- **API validation (Pydantic).** Validates scan requests and defines the score, verdict, and reasons returned to the card.

See [decisions.md](decisions.md) for the rationale and trade-offs.

### APIs and limits

| API | Why we use it | Known limits |
| --- | --- | --- |
| GmailApp and CardService | Read the open email and display its card. | 30 seconds per add-on execution. [Quotas](https://developers.google.com/apps-script/guides/services/quotas) |
| FastAPI | `POST /api/v1/scan` returns the score, verdict, and reasons. | Requires the local server and ngrok. |
| Google Safe Browsing v5 | Check links using hash prefixes and verify full-hash matches. [Hash lookup](https://developers.google.com/safe-browsing/reference/rest/v5/hashes/search) | Covers known threats. Non-commercial use. [Overview](https://developers.google.com/safe-browsing/reference) |
| VirusTotal v3 | Look up known attachments by SHA-256 only. [File reports](https://docs.virustotal.com/reference/file-info) | Key required. Public API is non-commercial, with 4 requests/min and 500/day. [Limits](https://docs.virustotal.com/reference/public-vs-premium-api) |

If a provider times out or hits a rate limit, the scorer returns the local result and marks the scan as partial.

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
5. **Grant access in Gmail**
   - Open an email in Gmail and click **Email Risk Scorer** in the right sidebar.
   - Select **Authorize Access**, choose the Google account you used to install the add-on, and click **Allow**. The card will show the email's subject and sender.
