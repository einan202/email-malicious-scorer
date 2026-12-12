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
