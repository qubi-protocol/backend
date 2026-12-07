# API contract

All API responses are JSON. The public demo routes accept no user file or key inputs and require no credentials. Cross-origin callers use a credential-free request. Use `application/json` for POST requests and keep each body under 1,024 bytes.

| Route | Purpose |
| --- | --- |
| `GET /api/health` | Reports process liveness and version. |
| `GET /api/status` | Checks the primary signed fixture and both pinned receipt artifacts. Returns the service, backend version, imported `sdkVersion`, profile, and capabilities. |
| `POST /api/demo` | Generates a fresh synthetic SDK batch, checks its audit and recovery, and exercises tamper rejection. |
| `POST /api/verify` | Checks an archived public delivery and receipt pairing. |

## SDK demo

Send:

```json
{"scenario":"seal-audit-recover"}
```

A successful run returns `status: "complete"`, an array of ordered `checks`, elapsed `durationMs`, and evidence containing the imported `sdkVersion`, suite, encoded batch length, item count, recipient-open count, exact-recovery result, and tamper-rejection result. The check rows describe operations performed during that request. `evidence.auditMode` is `local-private-witness`.

## Public evidence

Send:

```json
{"delivery":"primary","receipt":"generic"}
```

Choose `primary` or `alternate` for the delivery and `generic` or `grouped` for the receipt. Each supported pairing returns HTTP 200. The `status` field is `match` for either receipt paired with the primary delivery and `mismatch` for either receipt paired with the alternate delivery.

Each result contains:

- The selected IDs and pinned guest/verifier profile.
- Checks with `label`, `status` and `mode`. Live checks run in Node. Pinned checks validate the archived artifact and literal journal. The archived row reports the earlier native replay.
- SHA-256 values for the delivery journal, receipt journal and raw receipt. `archivedNativeReplay` is the recorded result for the selected pairing.

## HTTP errors

| Status | Example |
| --- | --- |
| 400 | Unknown fixture ID, additional JSON fields, or malformed JSON |
| 404 | Unknown API route |
| 413 | Body exceeds 1,024 bytes |
| 415 | Unsupported request media type or encoding |
| 503 | SDK execution or pinned-evidence validation failed |

Error responses use `{ "status": "error", "error": { "code": "...", "message": "..." } }`. They omit caller-supplied values.
