# AuthScope v1.0 — API-first architecture

## Design goal

**API authorization testing is the primary graduation project contribution.** The integrated Recon Engine provides supplemental endpoint discovery, but does not claim to detect BOLA/BFLA/BOPLA from endpoint enumeration alone.

### API test flow

```text
Browser / Flask UI (CSRF-guarded, localhost)
  -> Project scope + API template inventory (SQLite)
  -> HAR metadata or sanitized request-template import
  -> Analyst chooses BOLA/BFLA/BOPLA & provides two *owned* identities
  -> authscope/services/api_engine.py
     - same-scope URL/port validation, limited DNS preflight
     - no cross-target redirects; no environment proxies
     - temporary Authorization/Cookie headers (no DB persistence)
     - bounded HTTPX GET baseline and candidate requests
     - response status, JSON path and redacted preview extraction
     - heuristic authorization comparison (potential/denied/inconclusive)
  -> SQLite api_test_runs with redacted evidence only
  -> Flask result view for manual verification
```

### Lab-only BOPLA write flow

```text
GET /api/profile as lab-alice
PATCH /api/profile {"role":"admin"}
GET /api/profile to check if role changed
PATCH /api/profile {"role":"user"} (restore attempt)
```

This mutation is only permitted in explicit loopback lab mode, with a hard-coded fixture endpoint. The four API categories tested in this MVP are BOLA, BFLA, BOPLA read-property and BOPLA mass assignment. These are **guided tests**, not automatic high-confidence vulnerabilities.

## Backend responsibility boundaries

- `routes/projects.py`: project creation, scope, one-click demo project.
- `routes/api_testing.py`: API endpoint inventory forms, HAR template import, UI actions and result views.
- `services/api_engine.py`: pure URL/identifier/body-analysis helpers, bounded HTTP client and test classification.
- `models.py`: schema for projects, templates and saved API test runs.
- `db.py`: application-specific SQLite connection lifecycle.
- `routes/recon.py`, `services/tools.py`, `services/jobs.py`, `worker.py`: retained Recon CLI subsystem, with its own worker.
- `routes/traffic.py`, `services/har_parser.py`: metadata-only HAR exploration and redaction.
- `samples/unsafe_api_lab.py`: standalone (stdlib) intentionally vulnerable HTTP API fixture.

## Data retention

**Do not persist tokens.** `api_templates` stores sanitized import paths or explicitly entered manual URL/body; `api_test_runs` stores selected result JSON with redacted previews, response keys and hashes. The analyst must protect local SQLite evidence from accidental publishing. `.gitignore` excludes `instance/` and databases.

## Engineering trade-offs

- **HTTPX rather than embedding Burp/ZAP:** single HTTP client dependency; enough for two-identity replay and response comparison. Burp/ZAP can export HAR for importing endpoints. We do not redistribute those tools or depend on paid features.
- **Synchronous bounded GET** for MVP: avoids storing tokens in a persistent worker queue, but blocks a Flask request briefly. Next phase should introduce supervised background API jobs with transient secret storage and rate controls.
- **Human-approved access matrix:** a 2xx for both identities is only suspicious, not proof. Role/resource ownership knowledge is supplied by the researcher.
- **SQLite instead of separate DB server:** easy local installation, stable for a single-user prototype.
- **Jinja2 and optional HTMX rather than SPA:** server-rendered forms with no JavaScript framework requirements.

## Further work

Automated test-case construction from traffic pairs, OpenAPI import, role/permission matrix, negative-test baselining, bearer token renewal, cookie jar/session support beyond simple header override, safe stage-only write tests with rollback, queue supervision, stronger network pinning, structured PDF finding export and external benchmarking on OWASP crAPI.
