# Testing

## What we test

- **Gmail add-on.** Message parsing, permissions, settings, verdict cards and error handling using fake Google services.
- **Scoring.** Sender, header, link, attachment and wording checks, plus score limits, verdicts and reasons.
- **Backend API.** API keys, invalid requests, blocking senders and keeping one history entry per message.
- **Reputation.** Fake providers simulate known threats and failures. Tests also cover caching, lookup limits and scans without provider keys.

## Run the tests

Run these from the repository root. `backend/.env` must exist (see the README).

Backend tests, in Docker without network:

```bash
docker compose run --rm --build tests
```

Add-on tests (needs Node):

```bash
node --test frontend/test/*.test.js
```

GitHub Actions runs these tests on pull requests and pushes to `main`. It also starts the backend in Docker, checks its health and submits a scan.

## Live provider tests

These optional tests check known test threats and an ordinary link against Safe Browsing and VirusTotal. They use the keys in `backend/.env` and are skipped in CI.

```bash
docker compose run --rm --build live-tests
```

One run makes 3 VirusTotal lookups and 3 Safe Browsing requests. A throttle keeps VirusTotal at 4 calls a minute, across runs too, so a second run may wait. It does not see calls made by the running backend; if a provider answers "rate limit reached", the test is skipped.
