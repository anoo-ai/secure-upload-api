# secure-upload-api

A small file upload API in **Java 21 + Spring Boot + Spring Security**, built security-first:
a **STRIDE threat model**, a test for each threat, and **SAST, dependency, secret and DAST scanning in CI**.

File upload is one of the riskiest features a web app can have (stored XSS, path traversal, malware, IDOR, denial of service), which makes it a good small example of designing the defences in from the start.

## What's here

| File | What it shows |
|---|---|
| [THREAT_MODEL.md](THREAT_MODEL.md) | Data flow, trust boundaries, assets, STRIDE threats with mitigations, and accepted risks |
| `security/ApiKeyRegistry` | API keys stored as SHA-256 hashes, constant-time comparison, fails closed |
| `security/SecurityConfig` | Stateless Spring Security chain, CSP and anti-clickjacking headers, JSON 401s |
| `files/FileValidator` | Extension allowlist plus magic-byte check, UTF-8 check, size limit, safe display names |
| `files/FileStore` | Files saved under random UUIDs (no path traversal), every lookup scoped to its owner (no IDOR) |
| `security/RateLimiter` | Per-client upload limit, `429` with `Retry-After` |
| `security/Audit` | Who did what, with log-injection protection |
| `web/ApiExceptionHandler` | Errors with no stack traces or paths |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Tests, CodeQL, Semgrep, Trivy, Snyk, Gitleaks and OWASP ZAP, with actions pinned to commit SHAs |

## Run it

Needs Java 21 and Maven 3.9+.

```bash
# pick a key and give the app only its hash
KEY=my-demo-key
export API_KEYS="demo:$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)"
mvn spring-boot:run
```

```bash
curl -H "X-API-Key: $KEY" -F file=@some.pdf localhost:8080/files      # upload  -> 201 with id and sha256
curl -H "X-API-Key: $KEY" localhost:8080/files                         # list your files
curl -H "X-API-Key: $KEY" -OJ localhost:8080/files/<id>                # download
curl -H "X-API-Key: $KEY" -X DELETE localhost:8080/files/<id>          # delete  -> 204
curl localhost:8080/files                                              # no key  -> 401
```

Allowed types: PDF, PNG, JPEG and UTF-8 text, up to 5 MB.

## API

| Method | Path | Auth | Result |
|---|---|---|---|
| `GET` | `/health` | none | `{"status":"ok"}` |
| `POST` | `/files` | key | multipart `file` → `201`; `400` if rejected; `429` if rate limited |
| `GET` | `/files` | key | your files only |
| `GET` | `/files/{id}` | key | the file as an attachment; `404` if missing or not yours |
| `DELETE` | `/files/{id}` | key | `204`; `404` if missing or not yours |

## Tests

```bash
mvn test
```

20 tests. The API tests are named after the threat they cover (`S1_...`, `T1_...`, `E1_...`), so you can go from a row in the threat model straight to the test that proves it.

## License

MIT
