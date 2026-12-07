# AuthScope — Local API Security Test Walkthrough

**Audience:** instructor demo or student validation. Use only your **own loopback lab**.

## 1. Install and start

Open two terminals at the extracted project root.

**Terminal 1 — vulnerable API (no dependencies):**

```bash
python3 samples/unsafe_api_lab.py
```

Look for `INTENTIONALLY VULNERABLE AuthScope Lab at http://127.0.0.1:8765`.

**Terminal 2 — AuthScope UI:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

Navigate to **http://127.0.0.1:5000** → **API Testing** → **Create prepared API lab project**. The button creates a scope-restricted `127.0.0.1` project with four endpoints. No internet access or Nuclei/Subfinder/etc. is necessary to try API testing.

## 2. Test BOLA — Object Level Authorization

The lab has two accounts: Alice owns order `101`; Bob owns order `202`. The vulnerable endpoint does not validate ownership.

- Template: `GET http://127.0.0.1:8765/api/orders/101`
- Test type: `BOLA: owner vs. non-owner`
- Auth type: `Bearer token`
- Identity A: `lab-alice`
- Identity B: `lab-bob`
- Confirm authorized test scope; click **Run selected authorization test**.

Expected evidence: both A and B receive **HTTP 200** with the same order `101`; verdict **potential**. This is intentionally a BOLA case because Bob is not an owner of the order. The report says “potential” because AuthScope cannot prove domain-specific business policy in general.

**Negative control:** Add a manual `GET` template for `http://127.0.0.1:8765/api/secure-orders/101` and repeat with the same identities. Expected: Alice **200**, Bob **403**, verdict **denied**.

## 3. Test BFLA — Function Level Authorization

- Template: `GET http://127.0.0.1:8765/api/admin/users`
- Test type: `BFLA: privileged vs. unprivileged`
- Identity A (admin): `lab-admin`
- Identity B (normal user): `lab-alice`

Expected: both receive HTTP **200**, verdict **potential** because normal Alice should not reach a privileged user listing. The actual policy is known because we control the lab implementation.

**Negative control:** Add `GET http://127.0.0.1:8765/api/secure-admin/users`. Expected: **admin 200**, **Alice 403**, verdict **denied**.

## 4. Test BOPLA read — Property Level Authorization

- Template: `GET http://127.0.0.1:8765/api/profile`
- Test type: `BOPLA (read): sensitive JSON fields`
- Identity A: `lab-alice`
- **BOPLA response fields:** `internal_score`

Expected: HTTP **200** includes the internal property `internal_score`; verdict **potential**. This is an intentionally exposed internal field, but in a real application you must establish whether the field is confidential under the access policy.

As a negative control, check `nonexistent_sensitive_field`: verdict **not_observed**.

## 5. Test BOPLA write — Mass assignment (loopback only)

- Select any template (for UI form validation).
- Test type: `Mass assignment (local demo ONLY)`
- Identity A: `lab-alice`
- Confirm scope and run.

This **state-changing test is only available for an explicitly configured loopback lab project**. AuthScope reads Alice's `role`, PATCHes `{"role":"admin"}`, verifies with GET, then attempts to restore `role` to `user`. Expected: **potential**, with saved response summaries and a restoration message. Restart the lab server to reset all memory state if needed.

## 6. What to show your instructor

1. Project scope, API inventory and four request templates.
2. Two owned test identities and one-click BOLA / BFLA comparisons.
3. The redacted baseline/candidate response records and **potential** verdict.
4. A **negative control**, to show the tool can recognize explicit denial (403).
5. The BOPLA-read and loopback-only mass-assignment demonstrations.
6. Recon modules as a *supporting* capability rather than the core research claim.

## CLI verification (without Flask UI)

```bash
# With the demo server running:
curl -s -H 'Authorization: Bearer lab-alice' http://127.0.0.1:8765/api/orders/101
curl -s -H 'Authorization: Bearer lab-bob'   http://127.0.0.1:8765/api/orders/101
curl -i -H 'Authorization: Bearer lab-bob'   http://127.0.0.1:8765/api/secure-orders/101
```

Expected: the first two calls expose the same order; the third is denied with 403.

## If the browser fails

- `ModuleNotFoundError: No module named 'flask'`: confirm virtualenv is active and run `pip install -r requirements.txt` while online.
- `Network request failed: ConnectError`: verify the fixture is running on port **8765**.
- HTTP 401: use the precise lab tokens above; the app inserts `Bearer ` automatically.
- HTTP 400 on POST: re-open the form to refresh the local CSRF token; do not construct POSTs without CSRF.
- `Public API replay is disabled`: expected for non-lab scopes; do not enable public targeting for this demonstration.
- If recon tool reports missing binary, install the separate tool (see original recon setup), or omit recon from this API-only demo.
