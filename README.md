# AuthScope v1.0 — API Authorization Workbench (Academic MVP)

**Status: FUNCTIONAL ACADEMIC MVP; NOT A FINISHED PRODUCTION SECURITY SCANNER.**

AuthScope is a free, local-first Python / Flask / Jinja2 / HTMX-optional / SQLite project for **guided API authorization testing**. It preserves the v0.2 recon engine and adds an executable API testing module. The primary value is a repeatable analyst-controlled workflow for investigating **BOLA, BFLA, and BOPLA** rather than a claim to discover all API vulnerabilities automatically.

## What works in this release

- Projects and scope configuration, Flask blueprint architecture, SQLite persistence and local-only web UI.
- Recon tool adapters and command previews for **Subfinder, Katana, Nuclei, and dirsearch**, with a separate worker. External binaries must be installed separately.
- HAR traffic metadata explorer (v0.2) and **API endpoint template importer** (v1.0). The v1.0 importer discards **auth credentials, query strings, and request bodies**. It retains method and in-scope URL path; use manual templates for specific test parameters.
- Manual request templates and candidate object-ID highlighting in API URLs.
- **Multi-identity, bounded GET replay and authorization comparison** using Python HTTPX:
  - BOLA: compare an owner request with a non-owner's test identity.
  - BFLA: compare an administrator's request with a lower-privilege test identity.
  - BOPLA read: detect selected sensitive JSON response property names.
  - Single authenticated GET replay.
- **Lab-only mass-assignment test:** a controlled PATCH of `/api/profile` on the included `127.0.0.1:8765` fixture followed by GET verification and role restoration attempt.
- Saved, **redacted** test results, separate baseline/candidate response summaries, statuses, response keys and body hashes.
- A bundled intentionally vulnerable **loopback test API** with BOLA, BFLA, BOPLA-read and mass-assignment examples, plus protected endpoints to demonstrate expected denial.
- Automated tests for policy enforcement, template import sanitization, target validation, and real HTTP interactions with the local fixture.

## Important limits — read before publishing or demonstrating

- **Not an automatic BOLA/BFLA/BOPLA discovery engine:** the analyst must supply representative requests, **two owned test identities**, and expected access policy/object ownership. “Potential” is not a confirmed vulnerability.
- No discovery of unobserved admin functions, business-logic inference, authorization graph construction, OpenAPI importer, arbitrary PATCH/POST request replay, automatic token refresh, or automated exploitation.
- Public-target HTTP testing is **disabled by default**. It can be enabled using `AUTHSCOPE_ENABLE_PUBLIC_API_TESTS=1`, only for targets you have explicit permission to assess. On such targets this version allows **GET only** for replay and comparisons, with strict host scope, DNS checks, redirect blocking, timeout and response limits. DNS rebinding/pinning and other egress issues are **not** fully solved by application validation; use network namespace or OS firewall isolation for hostile targets.
- For extra safety, form-supplied credentials are **not saved** in SQLite or session. User-entered request templates are saved: do not put secrets/PII in templates or URLs. The UI masks fields with sensitive keys, but cannot guarantee all private information is removed from text or variable keys.
- API tests are synchronous, bounded request sets and may take a few seconds. A production version should move replay into a supervised worker queue and implement true traffic filtering/pinned networking, secret vault, and full audit trail.
- The bundled local vulnerable server is **INTENTIONALLY UNSAFE**. It binds to `127.0.0.1:8765`. Do not forward/host it publicly.
- Recon wrappers retain v0.2 dependencies, CLI version/format dependencies and the previously documented limitations. `htmx.min.js` is an optional placeholder until you run `./install-htmx.sh` (the UI's essential fallback still works without HTMX).
- **End-to-end Flask UI testing could not be executed in the offline build environment** because Flask was not installed. The Python engine, fixture HTTP tests, SQLite schema, Jinja parsing and older CLI worker tests were executed. Run the web smoke tests after installing dependencies on your Ubuntu machine.

## Install and run

See [INSTALL.md](INSTALL.md) and [LAB_GUIDE.md](LAB_GUIDE.md).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python samples/unsafe_api_lab.py   # terminal A: local intentionally vulnerable API
python run.py                     # terminal B: AuthScope web UI
# Optional: python worker.py      # terminal C: only needed for Recon Engine jobs
```

Open **http://127.0.0.1:5000** → **API Testing** → **Create prepared API lab project**.

## Tests

```bash
python -m unittest discover -s tests -v
```

At packaging: **22 passed / 2 skipped** (Flask-dependent UI tests skipped due to missing Flask in the offline build environment). The local fixture HTTP tests do run in this count.

## Structure

```text
run.py                   Flask web process
worker.py                Recon CLI worker only
samples/unsafe_api_lab.py  Intentionally vulnerable local API for demo
LAB_GUIDE.md             Reproducible test walkthrough
INSTALL.md               Setup, offline limits and dependencies
ARCHITECTURE.md          Module responsibilities, security notes
SECURITY.md              Threat model and safe-use constraints
authscope/
  routes/
    dashboard.py projects.py recon.py traffic.py api_testing.py
  services/
    api_engine.py har_parser.py jobs.py tools.py results.py security.py checklist.py
  models.py db.py decorators.py
  templates/  static/
tests/
```

## GitHub readiness

This folder includes source, tests, a minimal dependency list, documentation, `.gitignore`, and a license for AuthScope's original code. It does **not** include virtual environments, live credentials, databases, CLI binaries, or third-party code beyond an empty optional HTMX placeholder. You can push the source to a GitHub repository **as an academic MVP**. Do not advertise it as a validated production-grade scanner.

## Credits and dependencies

AuthScope code is distributed under the [MIT license](LICENSE). External tools (Flask, HTTPX, Subfinder, Katana, Nuclei, dirsearch, HTMX) retain their own respective licenses and are not relicensed by this repository. Inspired by established API security testing methodologies including OWASP API Security Top 10 and OWASP WSTG.
