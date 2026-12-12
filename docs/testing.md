# Testing

Run these from the repository root. `backend/.env` must exist (see the README).

Backend tests, in Docker without network:

```bash
docker compose run --rm --build tests
```

Add-on tests (needs Node):

```bash
node --test frontend/test/*.test.js
```

The backend has unit tests and integration tests against a real server and a fake reputation provider. The add-on runs against fake Google services. GitHub Actions runs everything on each pull request.

## Live provider tests

These call the real Safe Browsing and VirusTotal APIs with the keys in `backend/.env`. They are opt-in and are skipped in CI.

```bash
docker compose run --rm --build live-tests
```

One run makes 3 VirusTotal lookups and 3 Safe Browsing requests. A throttle keeps VirusTotal at 4 calls a minute, across runs too, so a second run may wait. It does not see calls made by the running backend; if a provider answers "rate limit reached", the test is skipped.
