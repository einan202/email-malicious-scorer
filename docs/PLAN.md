# Part 1 — Email Malicious Scorer

## Current status

- The private `email-malicious-scorer` repo has the Apps Script scaffold on `main` at `e2f4f34`. It displays the selected email's subject and sender.
- Step 1 is complete on local branch `feat/backend-scan`. Commits `4014ab4` and `2bbd697` add Docker, `GET /health`, and an authenticated `POST /api/v1/scan` with Pydantic validation and local scoring rules.
- All 31 tests passed in Docker with networking disabled. The live container scored the clean fixture 0/100 and the suspicious fixture 45/100, rejected invalid and unauthorized requests, and remained healthy with zero restarts. The backend commits have not been pushed.

## Target architecture

Apps Script reads the open Gmail message and renders the result card. The local FastAPI service receives structured evidence through ngrok and returns a bounded score, verdict, reasons, and a partial-analysis flag. SQLite will store the blocklist and recent scan history. See [decisions.md](decisions.md) for the rationale and trade-offs.

The current scan contract accepts sender and Reply-To domains, authentication outcomes, link hosts, attachment metadata, and wording flags. Local scoring uses category caps and three bands: 0–29 low risk, 30–69 suspicious, and 70–100 malicious.

## Remaining milestones

| Step | Work | Acceptance check |
| --- | --- | --- |
| **2. Connect Gmail to FastAPI** | Extend the existing Apps Script trigger to extract the structured evidence and call the authenticated scan endpoint. Add current-message read access and external request permission. Set the stable ngrok URL and backend key in Script Properties, then update the manual test deployment. | A normal email and a synthetic suspicious email show different scores, verdicts, and reasons. Switching emails updates the card. An unavailable backend produces a clear error. |
| **3. Add reputation checks** | Extend the scan evidence for Google Safe Browsing v5 hash-prefix checks and VirusTotal SHA-256 attachment lookups. Compare returned full hashes for Safe Browsing and keep provider credentials on the backend. | Mocked tests cover matches, no matches, timeouts, rate limits, and exactly what is sent to providers. Provider failures preserve the local score and mark the result as partial. |
| **4. Add SQLite and user controls** | Add a backend-owned profile, personal blocklist, and history. Extend scan requests with the sender address and an opaque message identifier. Store the timestamp, score, verdict, and short reasons. | Blocking a sender changes the next verdict. Rescanning the same message updates one history record per profile and message. |
| **5. Verify and document** | Run the Docker test suite and live HTTP smoke checks. Repeat the Gmail demo with synthetic emails and finish the README with backend startup, ngrok setup, permissions, and limitations. | A reviewer can reproduce the demo from the README and understand what was verified. |

Test each backend change in Docker before committing. Keep commits focused and push only when requested.
