# Security and Responsible Use

This application is a single-user **local research MVP**, **not** a production security scanner or multi-tenant SaaS. Bind to loopback only; never expose the Flask development server or intentionally vulnerable fixture to the network.

## Threats and boundaries

- **Authorization:** the analyst must own or have explicit permission to test the target and accounts. AuthScope has no means to infer business policy or ownership from a URL alone.
- **SSRF / egress:** scope-bound validation, loopback-only lab mode, reject user-info in URLs, DNS preflight, public target opt-in, redirect disabling, `trust_env=False`, connection timeouts and response size bounds are defense-in-depth, *not full DNS pinning or network isolation*. Restrict outbound packets with firewall/network namespaces before testing hostile remote targets.
- **Secrets:** supplied Bearer tokens/cookies are transient POST inputs and are neither inserted in SQLite nor sent in app-generated result pages. Logs are not explicitly configured to capture request bodies. Use a local system and avoid browser extensions that log form values.
- **Evidence:** response previews redact common sensitive key names, but not arbitrary sensitive data hidden behind unexpected field names. Results may still be sensitive: protect your local `instance/` folder and do not commit databases.
- **HAR:** endpoint template importer intentionally discards auth data, query strings and bodies. It accepts method and URL paths only. The separate Traffic Explorer parses and persists bounded metadata.
- **Mutations:** authorization comparison uses GET only. The mass-assignment demo is hard-wired to `127.0.0.1:8765/api/profile` and attempts rollback; do not rely on this as a generic remediation mechanism.
- **CLI scanners:** existing Recon Engine spawns third-party binaries which may follow URLs and have templates/plugins that leave declared scope despite preflight validation. Use only on authorized systems and enforce egress isolation independently. See ARCHITECTURE.md for worker mechanics.
- **Local UI:** CSRF, host restriction, HttpOnly cookie, SameSite cookie and CSP are in place. Authentication to the local interface itself is not implemented; do not expose it outside loopback.

## Known unimplemented production controls

Persistent credential vault with encryption, access-policy DSL, per-request egress DNS pinning, response body schema-aware PII scrubbing, job queue for API replays, network isolation, audit logging, OpenAPI import and role/organization models. These are out of scope of the academic MVP.
