# Ashlink

**Encrypted in your browser. Gone after one read.**

Ashlink shares a file through a link that only the link can open. The file is encrypted in the sender's browser with AES-256-GCM before upload; the key lives in the URL fragment (after `#`), which browsers never send to a server. Links expire, can burn after the first download, and can carry an extra password.

Live: https://ashlink.pages.dev

## Features

- Client-side AES-256-GCM through the Web Crypto API, no crypto libraries
- File name and type encrypted along with the content
- Ciphertext padded to size buckets so the server only sees a rough size
- Expiry: 10 min, 1 hour, 1 day, 7 days
- Burn after read: one download, enforced atomically on the server
- Optional password: PBKDF2-SHA256 (600k iterations) mixed into the key
- Revoke link for the sender
- Rate limits per hashed IP, storage budget, strict CSP, no analytics, no cookies
- English and Spanish UI, keyboard and screen-reader friendly, reduced-motion aware
- Honest limit: 20 MB per file (free-tier storage)

## How it works

```
 sender browser                          Cloudflare Pages + Functions                 receiver browser
 ──────────────                          ────────────────────────────                 ────────────────
 file ─┐
       │ random 256-bit link key K
       │ salt, IV  (random)
       │ HKDF(K [+ PBKDF2(password)], salt) → AES key
       │ AES-GCM(name|type|bytes|padding), AAD = "ASH1"+id
       ▼
 ASH1|salt|iv|ciphertext ──PUT /api/files/:id──▶  KV: blob (TTL)
                                                  D1: expiry, burn flag, size,
                                                      hash(delete token)
 link: https://ashlink.pages.dev/f/:id#K[~p]
        └──────── shared out of band ────────────────────────────────────────────▶  opens link
                                                  ◀──GET /api/files/:id── fetch ciphertext
                                                  burn? claim row atomically,
                                                  delete blob
                                                                                    decrypt with K
                                                                                    (+ password)
```

The server only ever handles ciphertext and a random id. It never sees the key, the password, the file name, or the type.

## Threat model

**Protects against**

- The server operator, the host, or anyone who dumps storage: they get ciphertext only.
- Network observers: TLS plus encryption at rest in the blob itself.
- Tampering: AES-GCM authenticates every byte, and the AAD binds each blob to its id, so swapping or editing blobs fails to decrypt.
- Burning or fetching by id alone: downloads must send a claim token derived from the link key (HKDF, `ashlink/v1/claim`); the server stores only its hash and answers 404 otherwise.
- Replays of burn links: the first download claims the row in one atomic SQL update; any other request gets 410.
- Link guessing: ids are 128-bit random, keys 256-bit random.
- Brute force on passwords from stolen ciphertext: PBKDF2 with 600k iterations, and the link key is still needed.

**Does not protect against**

- A leaked link. Whoever has the full link has the file. Use a password and send it through a different channel.
- A malicious or compromised server serving bad JavaScript. Like every web crypto app, you trust the code the site serves. The code is open so anyone can check it.
- Metadata: the server sees padded size, upload and download times, and a salted hash of IP addresses (kept one hour for rate limits).
- A compromised device on either end.
- Link previewers that open links in chat apps. They do not run the page's JavaScript, so they cannot burn a link, but some fetch the HTML.

## Architecture

| Part | Where |
|---|---|
| UI and crypto | `src/` — TypeScript, Vite, no framework |
| Blob format and key derivation | `src/crypto.ts` |
| API | `functions/api/` (Cloudflare Pages Functions) → `server/handlers.ts` |
| Ciphertext storage | Workers KV with TTL |
| Metadata, burn claims, rate limits | D1 (SQLite) |
| Headers and CSP | `public/_headers` |

Blob layout: `"ASH1" | salt (16) | iv (12) | AES-GCM ciphertext + tag`. Inside the ciphertext: a small header with name and type, the bytes, then zero padding.

## Run it

```sh
npm install
npm run check        # typecheck + tests + build
npx wrangler pages dev dist
```

Live end-to-end tests against a deployment:

```sh
ASHLINK_URL=https://ashlink.pages.dev npx vitest run test/live.test.ts
```

## Deploy (free tier)

1. Create a Cloudflare Pages project from this repo. Build: `npm run build`, output: `dist`.
2. Create a KV namespace and a D1 database and put their ids in `wrangler.toml` (bindings `FILES` and `DB`).
3. Add a secret `RL_SALT` with a long random string.

The D1 tables are created on first use.

## Tests

- Crypto: round trip, wrong key, flipped bits, truncation, id binding, password layer, padding, link parsing, file-name sanitising
- API: validation, origin check, overwrite, rate limits, storage budget, expiry, burn, racing burn downloads, revoke
- Live: the same checks against the real deployment

## License

MIT
