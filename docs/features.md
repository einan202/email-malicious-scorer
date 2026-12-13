# Features, privacy and limitations

## Features

- **Email analysis:** Gmail's own SPF, DKIM and DMARC results; sender tricks (lookalike domains, brand impersonation, different Reply-To); deceptive links; risky attachments; urgency, password and payment wording.
- **Reputation:** known-bad links and files are marked malicious.
- **Explainable result:** a score ring with the verdict, advice, and an icon and points for each signal. The backend draws the ring as a PNG, because Gmail cards cannot be styled and follow the reader's text direction; without it the card shows the score as text.
- **Blocklist.** Block or unblock a sender from the card, then reopen the email to rescan. The API also supports domain blocks. Removing an address leaves any matching domain block in effect.
- **Scan history:** recent scans, one entry per message.
- **Home screen:** a graphic with the number of checked, suspicious and malicious emails (from the stored history) and which reputation checks are on.
  - The totals count different emails, not views: reopening an email updates its one history entry, so the checked count does not change, though the suspicious and malicious counts can.
  - They cover at most the 50 most recent emails; older entries are dropped.
  - "On" next to a reputation check means a key is set, not that the last lookup succeeded.
- **Settings:** connect the backend from the add-on and see which reputation checks are on.
- **Failure handling:** a failed lookup shows "partly checked"; an unreachable backend shows "Could not check this email", never "Low risk".

## Backend endpoints

All except `/health` need the `x-api-key` header: `GET /health`, `GET /api/v1/status`, `POST /api/v1/scan`, `GET|POST /api/v1/blocklist`, `DELETE /api/v1/blocklist/{value}`, `GET /api/v1/history`.

## Privacy

- The backend receives the sender, subject, up to 5,000 characters of body text, links, and attachment names, types and hashes. Query strings and fragments are cut from URLs, also those written in the text. File contents stay in Gmail.
- The demo's traffic goes through ngrok, which decrypts it on its servers and can read these requests.
- Everyone using the same backend key shares the blocklist and history. History stores the message ID, time, score, verdict and reasons. It does not store the subject or body.
- Safe Browsing receives filtered URLs. VirusTotal receives reversible URL identifiers and attachment hashes. Both checks omit query strings and fragments.

## Known limitations

- Runs locally; the add-on stops working when the backend or ngrok is off.
- The default tests use fake Google services and reputation providers. Live provider tests are opt-in.
- A new phishing page that no provider lists is caught only by the local rules.
- Link paths are sent to Google and VirusTotal, and a path can carry a reset or unsubscribe token.
- Newsletter tracking links whose text shows another domain are flagged as mismatches.
- The backend makes up to four new VirusTotal requests per scan, checking file hashes before links. Cached results can cover more items.
- Attachment contents are not analyzed, only names, types and hashes.
- The add-on allows ngrok domains only; another host needs a manifest change.
