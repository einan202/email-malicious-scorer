# Flow diagrams

Follow an email from Gmail to its verdict, or jump to setup, storage and deployment. Each diagram links to the code behind it.

| # | Diagram | Files |
|---|---|---|
| 1 | [Scanning an opened email](#1-scanning-an-opened-email) | [`frontend/Code.gs`](../frontend/Code.gs), [`backend/app/api/scan.py`](../backend/app/api/scan.py), [`services/intel.py`](../backend/app/services/intel.py) |
| 2 | [From signals to a verdict](#2-from-signals-to-a-verdict) | [`backend/app/services/rules.py`](../backend/app/services/rules.py), [`services/scoring.py`](../backend/app/services/scoring.py) |
| 3 | [Connecting the add-on and the home screen](#3-connecting-the-add-on-and-the-home-screen) | [`frontend/Code.gs`](../frontend/Code.gs), [`backend/app/api/scan.py`](../backend/app/api/scan.py), [`services/banner.py`](../backend/app/services/banner.py) |
| 4 | [Blocklist and history](#4-blocklist-and-history) | [`backend/app/api/user.py`](../backend/app/api/user.py), [`services/store.py`](../backend/app/services/store.py) |
| 5 | [Where everything runs](#5-where-everything-runs) | [`docker-compose.yml`](../docker-compose.yml), [`backend/Dockerfile`](../backend/Dockerfile) |
| 6 | [CI](#6-ci) | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) |

---

## 1. Scanning an opened email

```mermaid
sequenceDiagram
    autonumber
    participant G as Gmail
    participant O as Add-on (Apps Script)
    participant A as API (FastAPI)
    participant R as Reputation providers
    participant D as SQLite

    G->>O: Open message with the add-on active
    O->>O: Require all scopes and check the Gmail event
    alt Missing permissions
        O-->>G: Request authorization and stop
    else Missing message ID or access token
        O-->>G: Ask the user to open an email
    else Missing backend address or key
        O-->>G: Show connection settings
    else Configured
        O->>G: Read the current message using its access token
        O->>O: Extract evidence and hash eligible attachments
        O->>A: POST /api/v1/scan with x-api-key
        alt Connection error, rejected request or invalid verdict
            O-->>G: Show an error card without a verdict
        else Request accepted
            A->>D: Read the API key profile's blocklist
            D-->>A: Blocked addresses and domains
            A->>A: Match sender and parse links
            opt Enabled checks with uncached evidence
                A->>R: Check eligible URLs and file hashes by provider
                R-->>A: Results or lookup failure
            end
            A->>A: Combine local rules, reputation and blocklist
            A->>D: Try to save or replace this message's result
            A->>A: Render score banner if possible
            A-->>O: Score, verdict, reasons, partial flag and optional banner
            O-->>G: Show result and flag incomplete checks
        end
    end
```

**What leaves Gmail.** The backend receives the message ID, sender details, reply-to domain, authentication results, up to 500 subject characters, 5,000 body characters, 50 links and metadata for 20 attachments. Apps Script excludes inline images and prioritizes risky filenames. It hashes files up to 10 MiB in the first five positions. The backend never receives attachment bytes.

**Partial results.** The card says “Partly checked” for a missing sender domain, excess links, skipped attachment hashes, unparseable links, provider errors or exhausted lookup budgets. A disabled provider alone does not trigger the warning. SQLite errors while saving history and banner rendering errors still allow the API to return the verdict.

---

## 2. From signals to a verdict

```mermaid
flowchart TD
    local["Local rules<br/>Authentication 40 · Sender 35<br/>Links 40 · Attachments 40 · Wording 20"] --> rank
    rep["Reputation<br/>Cap 100"] --> rank
    block["Blocklist<br/>Cap 100"] --> rank
    rank["Sort findings by points, highest first"] --> cap["For each finding, award only the points<br/>left in its category and the overall 100"]
    cap --> band{"Final score"}
    band -->|"0–29"| low["Low risk"]
    band -->|"30–69"| sus["Suspicious"]
    band -->|"70–100"| mal["Malicious"]
```

The numbers above are category caps. Only findings that contribute points appear on the card, so the displayed points add up to the score. See [scoring rules](decisions.md#scoring-strategy).

**What can score 100 alone?** A blocklist match, a Safe Browsing hit or at least three VirusTotal engines flagging the same item. VirusTotal contributes a single finding based on the highest malicious engine count for any one item. A highest count of one or two is worth 25 points before caps.

---

## 3. Connecting the add-on and the home screen

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant O as Add-on
    participant P as Apps Script properties
    participant A as API
    participant D as SQLite

    U->>O: Open home or choose Save and test
    O->>P: Read user settings, falling back to script properties
    alt Home without a saved address
        O-->>U: Show setup
    else Invalid address or changed address without a new key
        O-->>U: Show form error without saving
    else Existing connection or valid form
        opt Save and test
            O->>P: Save HTTPS address and any supplied key
        end
        O->>A: GET /api/v1/status with x-api-key
        alt Missing or invalid key
            A-->>O: 401
            O-->>U: Show key error
        else Connection fails
            O-->>U: Show connection error
        else Key accepted
            A->>D: Count stored messages by verdict
            alt Counts available
                D-->>A: Verdict counts
                A->>A: Try to draw the home banner
            else SQLite error
                A->>A: Omit counts and banner
            end
            A-->>O: Enabled checks, optional totals and banner
            O-->>U: Show connected home with banner or text
        end
    end
```

**Connection settings.** The add-on saves valid form input before testing the connection. Leaving the key blank keeps the existing key only for the same normalized address. The [manifest](../frontend/appsscript.json) restricts requests to listed ngrok domains.

**Provider status.** The home screen shows which keys are configured. Opening it makes no calls to reputation providers.

---

## 4. Blocklist and history

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant O as Add-on
    participant A as API
    participant D as SQLite

    U->>O: Block sender
    O-->>U: Confirm the sender address
    U->>O: Confirm block
    O->>A: POST /api/v1/blocklist
    A->>D: Store the normalized address
    A-->>O: 201 Created
    O-->>U: Reopen the email to rescan
    U->>O: Reopen the email
    O->>A: POST /api/v1/scan
    A->>D: Read the profile's blocklist
    D-->>A: Entries include the address
    A->>A: Run the scan including enabled reputation checks
    A->>D: Replace the history entry for this message
    A-->>O: Malicious, 100 of 100
    O-->>U: Show verdict and Unblock sender button
    opt Remove the address
        U->>O: Unblock sender
        O->>A: DELETE /api/v1/blocklist/{value}
        A->>D: Delete address and read remaining entries
        A->>A: Check for a matching domain
        A-->>O: Remaining entries, if any
        O-->>U: Show whether a domain still blocks this sender
    end
    opt View recent scans
        U->>O: History on the result or Recent scans on home
        O->>A: GET /api/v1/history?limit=10
        A->>D: Read newest results first
        A-->>O: Up to ten scans
        O-->>U: Show each score, verdict and first reason
    end
```

**When does the verdict change?** Blocking or unblocking shows a notification. The next scan updates the verdict and history. Removing an address leaves any matching domain block in effect.

**Who shares history?** The backend derives a profile from the API key. People using the same key share the blocklist and the latest 50 message results. Each row stores the message ID, time, score, verdict and reason text. The subject and body are omitted.

---

## 5. Where everything runs

```mermaid
flowchart LR
    subgraph google["Google"]
        gmail["Gmail"] --> addon["Add-on in Apps Script"]
    end
    edge["ngrok public endpoint"]
    subgraph mac["Your computer"]
        ngrok["ngrok agent"]
        subgraph compose["Docker Compose"]
            api["FastAPI on container port 8000<br/>Non-root, read-only root filesystem"]
            vol[("volume scorer-data<br/>blocklist and history")]
        end
    end
    sb["Safe Browsing v4"]
    vt["VirusTotal v3"]
    addon -->|"HTTPS"| edge
    edge -->|"Tunnel"| ngrok
    ngrok -->|"127.0.0.1:8000 by default"| api
    api <-->|"SQLite reads and writes"| vol
    api -->|"Filtered URLs including paths"| sb
    api -->|"URL identifiers and SHA-256 hashes"| vt
```

**Provider data.** The backend strips query strings and fragments before sharing links. VirusTotal URL identifiers are reversible Base64 encodings. When enabled, Safe Browsing runs first. VirusTotal then checks file hashes before URLs, with up to four new requests per scan. Cached results do not count against that limit.

---

## 6. CI

```mermaid
flowchart LR
    push["Pull request opened, reopened or updated,<br/>or a push to main"] --> ci
    subgraph ci["GitHub Actions, three jobs side by side"]
        direction TB
        j1["backend<br/>ruff lint and format, unit tests, integration tests"]
        j2["addon<br/>node tests with fake Google services"]
        j3["docker<br/>tests without network, then start with Compose<br/>health check and one scan<br/>no restarts or tracebacks"]
    end
    ci --> result{"all three passed?"}
    result -->|"yes"| ok["CI passed"]
    result -->|"no"| fix["fix and push again"]
```

**Live checks.** CI uses no provider keys. The live tests are run by hand, see [testing.md](testing.md).
