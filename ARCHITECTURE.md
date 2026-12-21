# Architecture (repo map)

One-page map so a new contributor (human or AI) understands Ashlink at first read.

## What it is
End-to-end encrypted file sharing. The browser encrypts the file; the server stores only ciphertext. The key travels in the link fragment (`#...`), which never reaches the server. Optional password, expiry and burn-after-read.

## Runtime pieces
| Piece | Where | Hosting |
|---|---|---|
| Frontend (vanilla TS + Vite, ES/EN) | `index.html`, `src/` | Cloudflare Pages |
| API | `functions/api/files/[id].ts`, `functions/api/files/[id]/meta.ts` → `server/handlers.ts` | Cloudflare Pages Functions |
| Encrypted blobs | KV namespace `FILES` (with TTL) | Cloudflare KV |
| Metadata, burn claims, rate limits | `server/db.ts` (tables `files`, `rl`) | Cloudflare D1, binding `DB` |

## Folder map
- `src/crypto.ts`: **all the crypto, browser only**. Blob = `"ASH1" | salt | iv | AES-256-GCM`. `fileKey = HKDF(linkKey [+ PBKDF2-SHA256(password, 600k)])`; AAD binds the ciphertext to the file id; padding to size buckets hides the exact size; the name and type are encrypted inside the frame. `claimToken()` derives the proof of link possession.
- `src/main.ts`, `src/api.ts`, `src/i18n.ts`, `src/shared.ts`: UI, API client, translations, shared limits (`MAX_FILE_BYTES` 20 MiB, `MAX_UPLOAD_BYTES` 22 MiB).
- `server/handlers.ts`: `PUT /api/files/:id` upload, `GET /api/files/:id/meta`, `GET /api/files/:id` download, `DELETE /api/files/:id` revoke (delete token). Rate limits per hashed IP.
- `server/db.ts`: D1 schema and queries (`claimBurn`, `unclaim`, expiry). `server/env.ts`: bindings and `DEFAULT_LIMITS`.
- `functions/api/_middleware.ts`: JSON errors. `test/`: Vitest.

## Data flow
Upload: pick file → encrypt in the browser → `PUT` with headers `X-Ashlink-Burn` and `X-Ashlink-Claim` (only its SHA-256 is stored) → blob to KV with `expirationTtl`, row to D1 → link `/#id.key` plus a private delete token.
Download: open link → `GET meta` → `GET` with the claim (a wrong claim looks like a missing file) → if burn, the D1 claim is set atomically before sending (released if delivery fails) → decrypt in the browser.

## Security boundaries
- The server never sees the key, password, file name or contents. Losing the link means losing the file.
- Ids can't be probed without the link key. Burn is atomic in D1.
- Limits: 12 uploads/IP/h, 120 reads/IP/h, 500 uploads/day, about 800 MB stored in total (below the KV 1 GB free tier). `RL_SALT` secret for IP hashing.

## Run / test / deploy
```sh
npm ci
npm run check        # typecheck + vitest + build
npm run dev
```
CI: `ci.yml`, `codeql.yml`. Deploy: Cloudflare Pages with the `FILES` KV and `DB` D1 bindings (`wrangler.toml`).

## Gotchas
- KV allows 25 MiB per value, hence the 20 MiB file cap. Larger files need chunking (planned).
- KV is eventually consistent; D1 is the source of truth for burn and expiry.
- The crypto format (`ASH1`) is versioned: any change needs a new magic/version.
