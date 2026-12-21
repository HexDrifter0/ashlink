# Ashlink

**Encrypted in your browser. Gone after one read.**

Ashlink shares a file through a link that only the link can open. The file is encrypted in the sender's browser with AES-256-GCM before upload; the key lives in the URL fragment (after `#`), which browsers never send to a server. Links expire, can burn after the first download, and can carry an extra password.

Live: https://ashlink.pages.dev

## Features

- Client-side AES-256-GCM through the Web Crypto API, no crypto libraries
- File name and type encrypted along with the content
- Files up to 100 MB, encrypted and uploaded in 8 MB chunks, so a phone never holds the whole file in memory
- Every chunk is its own AES-GCM message with its index and the chunk count in the AAD: no reordering, swapping, dropping or adding chunks
- Ciphertext padded to size buckets so the server only sees a rough size
- Expiry: 10 min, 1 hour, 1 day, 7 days (files over 20 MB: up to 1 day)
- Burn after read: one download, enforced atomically on the server, then every chunk is deleted
- Optional password: PBKDF2-SHA256 (600k iterations) mixed into the key
- Revoke link for the sender
- Rate limits per HMAC-hashed IP (IPv6 per /64), daily MB quota per IP, a global daily cap sized to the KV free tier (1,000 writes/day), a storage budget, strict CSP, no analytics, no cookies
- English and Spanish UI, keyboard and screen-reader friendly, reduced-motion aware
- Honest limits: 100 MB per file, and when the free tier is full the app says so

## How it works

```
 sender browser                          Cloudflare Pages + Functions                 receiver browser
 ──────────────                          ────────────────────────────                 ────────────────
 random 256-bit link key K, salt
 HKDF(K [+ PBKDF2(password)], salt) → AES key
 stream = header(name,type,size) | file | padding
 cut into 8 MB chunks, each:
   iv | AES-GCM(chunk), AAD = "ASH2"|id|index|total
                         POST /api/files/:id ───────▶  D1: size, chunks, salt, expiry, burn,
                         (claim = HKDF(K,"claim"))         hash(claim), hash(delete token)
                         PUT  /chunks/0..n-1 ───────▶  KV: one value per chunk (TTL)
 link: https://ashlink.pages.dev/f/:id#K[~p]
        └──────── shared out of band ────────────────────────────────────────────▶  opens link
                                                  ◀── POST /open (claim) ── burn: gets a ticket
                                                  burn? atomic claim in D1
                                                  ◀── GET /chunks/i (claim/ticket) ── decrypt each chunk
                                                  all chunks decrypted → POST /ack:
                                                  delete every chunk                save file
```

The server only ever handles ciphertext, a random id and a public salt. It never sees the key, the password, the file name or the type.

## Threat model

**Protects against**

- The server operator, the host, or anyone who dumps storage: they get ciphertext only.
- Network observers: TLS plus encryption at rest in the blob itself.
- Tampering: AES-GCM authenticates every byte. The AAD binds each chunk to its file id, its position and the total chunk count, so editing, reordering, swapping, dropping or adding chunks fails to decrypt.
- Burning or fetching by id alone: opening a file needs a claim token derived from the link key (HKDF, `ashlink/v1/claim`); the server stores only its hash and answers 404 otherwise. Chunks need that claim too; for burn links they need the short-lived ticket that the atomic open returns.
- Replays of burn links: the first open claims the row in one atomic SQL update; any other request gets 410. The file is only wiped after the receiver's browser has decrypted every chunk and confirms (`POST /ack`), so a dropped connection doesn't destroy it. If the claimer vanishes before any chunk was served, the claim is a 10-minute lease and the link can be opened again; once a chunk has been served it counts as burned. The ticket slides forward while a download is active, so slow connections can finish.
- Wrong passwords: with a password, the claim token is derived from the link key and the password, so a wrong password is refused by the server (same 404 as a missing file) and burns nothing. Guessing online is rate-limited; offline guessing needs the 256-bit link key.
- Free-tier exhaustion: rate-limit counters stop writing once a key is over its limit, KV writes are counted per stored chunk, and uploads that never finish stop holding space after 30 minutes.
- Link guessing: ids are 128-bit random, keys 256-bit random.
- Brute force on passwords from stolen ciphertext: PBKDF2 with 600k iterations, and the link key is still needed.

**Does not protect against**

- A leaked link. Whoever has the full link has the file. Use a password and send it through a different channel.
- A malicious or compromised server serving bad JavaScript. Like every web crypto app, you trust the code the site serves. The code is open so anyone can check it.
- Metadata: the server sees padded size, chunk count, upload and download times, and an HMAC of IP addresses (kept up to a day for rate limits and quotas).
- Very large files on the receiving side: decrypted chunks are kept as Blobs until the download is saved, so the browser needs room for the file.
- A compromised device on either end.
- Link previewers that open links in chat apps. They do not run the page's JavaScript, so they cannot burn a link, but some fetch the HTML.

## Architecture

| Part | Where |
|---|---|
| UI and crypto | `src/` — TypeScript, Vite, no framework |
| Blob format and key derivation | `src/crypto.ts` |
| API | `functions/api/` (Cloudflare Pages Functions) → `server/handlers.ts` |
| Ciphertext storage | Workers KV, one value per 8 MB chunk, with TTL |
| Metadata, chunk records, burn claims, rate limits | D1 (SQLite) |
| Headers and CSP | `public/_headers` |

Format v2: the plaintext stream is `u32 header length | header JSON {name, type, size} | file bytes | zero padding`, cut into 8 MiB chunks. Each chunk on the wire is `iv (12) | AES-GCM ciphertext + tag (16)` with AAD `"ASH2" | id | u32 index | u32 total`.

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
2. Create a KV namespace and a D1 database and put their ids in `wrangler.toml` (bindings `FILES` and `DB`). Tables are created on first use.
3. Add a secret `RL_SALT` with a long random string.


## Tests

- Crypto: round trip, wrong key, flipped bits, truncation, id binding, multi-chunk round trip, chunk reorder / drop / duplicate / cross-file swap, max-size limits, streaming reads, password layer, padding, link parsing, file-name sanitising
- API: validation, origin check, chunk auth and sizes, overwrite, per-IP rate limit and daily MB quota, global daily cap, atomic storage budget, 1-day cap for big files, tickets, expiry, burn and chunk deletion, racing burn opens, KV failure retry, burn lease, revoke
- Live: the same checks against the real deployment

## License

MIT
