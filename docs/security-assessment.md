# Security assessment

This document records what was implemented, what was tested, and what remains open. It does **not** declare the system secure or production-ready.

Assessment date: 29 December 2026.

## Scope

Local Streamlit application with a file-backed identity store, in-memory datasets, and an optional OpenAI integration. No corporate identity provider was available.

## Checklist

| Area | Implemented control | Test performed | Result |
|---|---|---|---|
| Authentication weaknesses | bcrypt hashes, generic login errors, no plaintext password storage | Hash inspection; failed login | Passed. Stored hash is not the demo password. |
| Brute-force protection | Failure counter and temporary lockout | Three failed logins then a valid password | Passed after the lockout counter was committed before the error response. |
| Session management | Random tokens, SHA-256 token hashes, expiry, logout revocation | Login, resolve, logout | Passed. Revoked tokens are rejected. |
| Authorization failures | Server-side permission checks on upload, run, download, admin actions | Viewer upload/run; analyst admin action | Passed. Hidden buttons are not the only control. |
| Cross-user leakage / IDOR | Ownership checks on dataset IDs, execution IDs, and downloads | Second analyst requested another user's IDs | Passed. Requests were denied. |
| Viewer access | Reports visible only after an explicit share | Viewer access before and after share | Passed. Dataset IDs remained unavailable to the viewer. |
| File upload | Extension allow-list, content sniffing, empty/oversize rejection, macro rejection | CSV/XLSX checks, `.exe`, empty file, macro workbook | Passed. |
| Path traversal | Filename sanitizing and workspace path resolution | `../secret.csv` and escaped temp path | Passed. |
| Prompt injection | Instruction-like cell text flagged and treated as data; external AI stays gated | Injection fixture; monkeypatched OpenAI call | Passed. No external call occurred. |
| Sensitive data exposure | Sensitive column detection and masking; audit log redaction | Masking test; audit log scan for email and national ID | Passed. Masking is not anonymization. |
| API key leakage | Keys read from the environment; logs redact key-like strings | Code and log review | Implemented. No live key was present. |
| Unsafe file processing | No upload execution; Excel macros rejected; originals kept byte-identical | Workflow original-bytes check | Passed. |
| Unauthorized external AI | External calls require opt-in, provider approval, key, and sensitive-data approval | Monkeypatched client with AI off, and with sensitive data unapproved | Passed. Call count stayed 0. |
| Insecure logging | Audit rows store stage metadata, not cell values | Audit scan after a sensitive-file run | Passed for the tested values. |
| Retention and deletion | Temp run folders removed after execution; user cleanup is scoped | Temp folder absence; cleanup of one user while another user's marker remained | Passed. |
| Access-control bypasses | Resource lookups fail closed when the ID is unknown or owned by someone else | IDOR tests | Passed for the tested paths. |
| Dependency vulnerabilities | Direct dependencies pinned only by lower bounds | No corporate scanner or `pip-audit` run in this environment | Not tested. Treat as an open risk. |

## Automated tests executed

Command:

```bash
pytest -q
```

Result: **34 passed**.

Covered areas include file validation, CSV and Excel ingestion, missing values, duplicates, cleaning, schema comparison, relationship detection, statistics, agent outputs, workflow transitions, failure handling, masking, file cleanup, prompt-injection resistance, unauthorized external AI calls, authentication, RBAC, and user isolation.

## Workflow execution

```bash
python workflow.py sample_data/orders.csv sample_data/customers.csv sample_data/products.xlsx
```

Result: status `completed`, 14 KPIs.

A second run on `orders_dirty.csv` without destructive cleaning completed and reported quality issues for missing values and duplicates.

## External AI

No `OPENAI_API_KEY` was available. The integration is present and gated. Live OpenAI calls were **not** tested.

## Known vulnerabilities and remaining risks

- The Streamlit process holds every signed-in user's in-memory tables. A process compromise would expose those tables.
- Local demo passwords are documented for first start. They must be replaced.
- SQLite identity data is protected only by host filesystem permissions.
- Session tokens live in Streamlit server-side session state for the browser session. This is not a hardened cookie architecture with rotation policies beyond expiry and logout.
- There is no CSRF review beyond Streamlit defaults, no WAF, and no centralized monitoring.
- Masked values can still be identifying in small tables.
- Relationship and cleaning approvals are enforced in application logic; a future UI change must keep the server-side checks.
- Dependency vulnerabilities were not scanned.

## Required remediation before any corporate use

1. Replace local login with an approved identity provider such as Microsoft Entra ID.
2. Move secrets to a managed secret store.
3. Add centralized authentication logs and alerting.
4. Run dependency and container scanning.
5. Define organization retention and deletion procedures.
6. Perform an independent penetration test.
7. Review hosting, TLS, and network exposure.

## Implemented vs prepared vs infrastructure

**Implemented and tested**

- Local authentication, sessions, lockout
- RBAC for Administrator, Analyst, and Viewer
- Ownership checks and share-based viewer access
- Upload validation, masking, injection handling, AI gating
- Audit trail without raw confidential values

**Architecturally prepared**

- `IdentityProvider` protocol for a later Entra ID adapter
- Configurable approved AI provider name
- Environment-based secrets

**Requires additional corporate infrastructure**

- Enterprise SSO, conditional access, and MFA
- Central secret management
- Multi-host session and workspace storage
- Organization monitoring, backup, and retention enforcement
- Formal compliance assessment
