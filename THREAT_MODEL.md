# Threat model: secure-upload-api

Method: **STRIDE**, applied to each element of the data flow below.
Every mitigation that is code has a test, named with the threat id (for example `E1_aClientCannotReadOrDeleteAnotherClientsFile`).

## What the system does

Clients (other services, scripts) upload files with an API key, list their own files, download them and delete them. Files are stored on local disk; metadata is in memory.

## Data flow and trust boundaries

```
                 trust boundary 1: internet ──► app
 ┌──────────┐   HTTPS + X-API-Key   ┌─────────────────────────────────────────────┐
 │  Client  │ ────────────────────► │ Spring Security filter chain                 │
 │ (script, │ ◄──────────────────── │   ApiKeyFilter → authorization → headers     │
 │ service) │   JSON / file bytes   │ FileController                               │
 └──────────┘                       │   RateLimiter → FileValidator → FileStore    │
                                    └───────────────┬─────────────────────────────┘
                                                    │ trust boundary 2: app ──► disk
                                              ┌─────▼─────┐      ┌───────────┐
                                              │ uploads/  │      │ AUDIT log │
                                              │ <uuid>    │      └───────────┘
                                              └───────────┘
```

## Assets

| Asset | Why it matters |
|---|---|
| Uploaded files | May hold confidential client data |
| API keys | Whoever holds one acts as that client |
| Service availability | Other systems depend on it |
| Audit log | Evidence of who did what |

## Threats and mitigations

| Id | STRIDE | Threat | Mitigation | Where | Test |
|---|---|---|---|---|---|
| S1 | Spoofing | Caller pretends to be a client without a key, or guesses one | Every endpoint except `/health` needs a valid `X-API-Key`. Keys are stored only as SHA-256 hashes and compared in constant time. No keys configured means nobody gets in (fail closed) | `ApiKeyRegistry`, `SecurityConfig` | `S1_requestsWithoutAValidKeyAreRejected`, `ApiKeyRegistryTest` |
| T1 | Tampering | Uploaded HTML or script is served back and runs in a browser (stored XSS) | Content type comes from our allowlist, not the uploader. Downloads are `attachment` with `nosniff` and `Content-Security-Policy: default-src 'none'` | `FileType`, `FileController`, `SecurityConfig` | `T1_downloadsAreServedSafely` |
| T2 | Tampering | File name like `../../etc/cron.d/x` writes outside the storage folder (path traversal) | Files are saved as a random UUID; the original name is only display text, stripped to `[A-Za-z0-9._-]`. Path is checked to stay under the root | `FileStore`, `FileValidator.safeDisplayName` | `T2_pathTraversalInTheFileNameCannotEscapeStorage`, `FileValidatorTest` |
| T3 | Tampering | Executable renamed to `.pdf`, or `invoice.pdf.exe` | Extension allowlist (last extension counts) plus magic-byte check that the content really is that type | `FileValidator` | `T3_aProgramRenamedToPdfIsRefused`, `FileValidatorTest` |
| R1 | Repudiation | Client denies uploading or deleting a file; attacker forges log lines | Audit log of client, action, file id and result for every upload, download, delete, denied access and failed login. CR/LF stripped from logged values | `Audit` | `AuditTest` |
| I1 | Information disclosure | Error responses leak stack traces, class names or server paths | Central handler returns short messages; unexpected errors get a reference id and are logged server side. `include-stacktrace: never` | `ApiExceptionHandler`, `application.yml` | `I1_errorsRevealNoInternals` |
| I2 | Information disclosure | API key or file content ends up in logs | Audit logs ids and client names only, never keys or content | `Audit`, `ApiKeyFilter` | code review |
| D1 | Denial of service | Huge uploads fill memory or disk | 5 MB limit enforced by the servlet container and again by the validator | `application.yml`, `FileValidator` | `FileValidatorTest.rejectsEmptyAndOversizedFiles` |
| D2 | Denial of service | One client floods uploads | 20 uploads per minute per client, then `429` with `Retry-After` | `RateLimiter` | `D2_tooManyUploadsAreThrottled`, `RateLimiterTest` |
| E1 | Elevation of privilege | Client reads or deletes another client's file by guessing its id (IDOR) | Every lookup is scoped to the caller. Someone else's file returns `404`, the same as a missing one, so ids can't be probed | `FileStore.find`, `FileController` | `E1_aClientCannotReadOrDeleteAnotherClientsFile` |
| E2 | Elevation of privilege | Vulnerable dependency or compromised CI action gives an attacker code execution | Trivy and Snyk fail the build on high/critical dependency issues; CodeQL and Semgrep SAST; GitHub Actions pinned to commit SHAs; Dependabot; least-privilege workflow permissions | `.github/workflows/ci.yml`, `.github/dependabot.yml` | CI |
| E3 | Elevation of privilege | Secret committed to the repo | Gitleaks scans full git history on every push | CI | CI |

## Accepted risks and next steps

These are known gaps, written down on purpose rather than hidden:

1. **No malware scanning.** A real PDF can still contain malicious content. Next: scan with ClamAV before storing, and quarantine until clean.
2. **API keys don't expire or rotate.** Next: OAuth 2.0 client credentials with short-lived tokens, or key expiry plus rotation.
3. **TLS is not handled by the app.** It is expected to run behind a load balancer or reverse proxy that terminates HTTPS and sets HSTS.
4. **Files are not encrypted at rest by the app.** Rely on disk or bucket encryption (for example Cloud Storage or S3 server-side encryption).
5. **Rate limits and metadata are in memory.** With more than one instance, move them to Redis and a database.
6. **Polyglot files** (valid as two types at once) pass the magic-byte check. The `attachment` + `nosniff` + CSP headers limit the damage.

## Security testing in CI

| Kind | Tool | Fails the build when |
|---|---|---|
| Unit and API security tests | JUnit, Spring Security Test | any test fails |
| SAST | CodeQL (`security-extended` queries) | findings appear in the Security tab |
| SAST | Semgrep (Java and OWASP Top 10 rules) | an ERROR-severity finding |
| Dependency scanning (SCA) | Trivy | a fixable HIGH or CRITICAL CVE is found |
| Dependency scanning (SCA) | Snyk (runs once `SNYK_TOKEN` is set) | a HIGH or CRITICAL issue is found |
| Secret scanning | Gitleaks | a secret is found anywhere in history |
| DAST | OWASP ZAP baseline against the running app | a security header rule in `.zap/rules.tsv` fails |
