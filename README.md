# TikTok Video Downloader — complete website

Paste a public TikTok link, get the video without the watermark (HD
when TikTok serves one), with-watermark MP4, or just the sound as MP3.
Photo-slideshow posts return each image individually. No signup, no
app to install.

## Stack

- **Frontend** — the TikTok downloader UI (single page in
  `static/index.html`: paste link, Get video, download buttons,
  how-to steps, formats table, FAQ). It calls the site's own backend
  at `/api/download` on the same origin. No third-party download API.
- **Backend** — Python + Flask + yt-dlp (`app.py`), served by
  gunicorn (2 workers) on `127.0.0.1:8000` only.
- **Nginx gateway** — nginx on `$PORT` in front of gunicorn
  (`nginx.conf`, `start.sh`), same pattern as TwitterDown's live
  gateway: security headers, per-IP rate limits, real client IP via
  Render's trusted private ranges **plus the Cloudflare edge ranges**
  (restored 2026-11-29 — the P1/P2 removal of the Cloudflare ranges
  was wrong: live responses prove Render is behind Cloudflare, and
  without the ranges nginx saw a varying edge IP instead of the true
  client IP, breaking IP-bound page tokens intermittently; refresh
  the ranges from https://www.cloudflare.com/ips-v4 and /ips-v6
  periodically), hidden/internal files blocked.
- **No dashboard, no telemetry, no database** — by design.

## How downloads work

`POST /api/download {"url": "<tiktok-url>"}` extracts the post with
yt-dlp and returns metadata plus short-lived (10-minute) tokens —
never raw TikTok CDN URLs. `GET /get?token=…` resolves a token and
serves the file: it first tries a direct server-side fetch of the CDN
URL; if TikTok's CDN refuses that, it falls back to downloading that
one format with yt-dlp and serving the local file. Token files live in
a shared temp dir so both gunicorn workers can mint and read them.
`/get` tokens are bound to the IP + User-Agent that minted them and
are multi-use within their 10-minute window (re-click/retry works);
sharing a link shares the download for 10 minutes to that same
visitor only.

## Abuse protection — why another site can't just use our API

Per-IP rate limiting alone does not stop this: a site that embeds
our API gets a fresh IP (and a fresh 10/min budget) for every one of
its visitors. So `/api/download` now requires two things a foreign
site cannot provide from its visitors' browsers:

1. **Strict Origin/Referer check.** Only
   `https://tiktok-downloader-hcqb.onrender.com`,
   `https://95f802f5.tiktokdown-4im.pages.dev` and
   `http://localhost:*` are allowed. A browser on another site sends
   that site's Origin/Referer and gets 403 — on `/api/download`,
   `/get` and `/api/page-token`. CORS is equally strict (no wildcard).
2. **Single-use homepage token.** On page load the frontend fetches
   `GET /api/page-token` and gets an HMAC-signed token (payload
   version `v1`, 5-minute expiry, bound to the visitor's IP +
   User-Agent hash, stored as a file in the shared token dir).
   Every `/api/download` call must send it as header
   `X-Download-Token`; the backend claims the token atomically
   (`os.rename` — parallel duplicates cannot both pass), verifies
   the HMAC *before* consuming it, then deletes it — reuse, expiry
   or mismatch → 403. The frontend fetches a fresh token for
   each submit (cached tokens are treated as stale after 4 minutes).
3. **Rate limiting, both layers.** Nginx `limit_req` is
   authoritative (shared across workers): 10/min download,
   30/min get. Flask's in-memory limiter is per-worker
   defence-in-depth, so its effective ceiling is 2× nominal with
   2 workers; its bucket dict is pruned on every call. Minting a
   page token is rate-limited in both layers, and at most 5
   outstanding page tokens per IP are allowed (429 above that).
4. **Client IP hardening.** Flask trusts proxy headers only when
   the socket peer is local nginx (`127.0.0.1` / `::1`), prefers
   the `X-Real-IP` header nginx sets, and normalises IPs with
   `ipaddress` before storing/comparing them. Nginx resolves the
   real client IP with `real_ip` over the Cloudflare edge ranges
   plus Render's private ranges (see `nginx.conf` — the Cloudflare
   ranges were restored 2026-11-29 after their P1/P2 removal broke
   IP-bound tokens; refresh them from cloudflare.com/ips-v4 and
   /ips-v6 periodically). User-Agent binding
   is a soft fingerprint only, not authentication — a User-Agent
   is trivially spoofed.
5. **Storage limits.** Token files are written atomically
   (temp file + `os.replace`) and pruned eagerly — page tokens on
   every download request, expired `/get` tokens (record + cached
   media) the moment they are presented. The token dir has a hard
   cap of 2000 files; minting refuses with 429 above it.

**Honest limit — read this before relying on it.** This stops casual
integration and browser-based abuse, but it does not make the API
100% un-stealable. Origin/Referer headers are trivially forgeable
outside a browser, and a determined attacker calling server-side
with curl can fetch a homepage token and use it. What they cannot do
is silently ride our API from their own website's visitors' browsers.
The next hardening step, if abuse continues, is a CAPTCHA
(e.g. Cloudflare Turnstile) on the homepage before Get video — not
wired up yet, no keys were provided.

`SECRET_KEY` (env var, at least 32 characters) signs the homepage
tokens. **Set it on Render** — the app fails fast at startup
without it (or with a key shorter than 32 chars), so a bad deploy
is loud instead of serving intermittent 403s. For local dev only,
set `ALLOW_DEV_SECRET=1` to use a random per-process key; never
set that in production. Tokens minted before a deploy that changes
the HMAC payload version (`v1`) are invalid afterwards — with a
5-minute TTL that hard cutover is acceptable.

## Endpoints

| Route | Method | Notes |
| --- | --- | --- |
| `/` | GET | The downloader page |
| `/privacy`, `/terms`, `/dmca`, `/about`, `/contact` | GET | Standalone pages (files under `static/`) |
| `/how-to-download-tiktok-videos-iphone`, `…-android`, `…-pc` | GET | Device how-to pages |
| `/favicon.svg`, `/favicon.ico` | GET | Favicon (SVG only; `/favicon.ico` serves the same SVG so browsers don't 404) |
| `/robots.txt` | GET | Allows all crawlers; disallows `/api/` and `/get`; points at the sitemap |
| `/sitemap.xml` | GET | Homepage + all 8 standalone pages, lastmod 2026-11-29 |
| `/health` | GET | `{"status": "ok"}` — Render health check |
| `/api/page-token` | GET | Mints a single-use homepage token (5 min); Origin/Referer-checked; rate-limited; max 5 outstanding per IP; 429 when capped |
| `/api/download` | GET `?url=` / POST `{"url":}` | 10/min per IP (nginx authoritative); requires allowed Origin/Referer + `X-Download-Token`; 400 non-TikTok, 403 forbidden, 404 private/deleted, 429 rate/cap |
| `/get?token=` | GET | 30/min per IP; requires allowed Origin/Referer + matching IP/UA binding; 410 expired/invalid token; streams as attachment |

## Run locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# SECRET_KEY is required (min 32 chars), or ALLOW_DEV_SECRET=1 for local dev:
SECRET_KEY=$(python3 -c 'import secrets;print(secrets.token_hex(32))') python app.py
# Flask on http://127.0.0.1:5000
```

Test with a real link (a token + an allowed Origin are required now):

```bash
curl "http://127.0.0.1:5000/health"
TOKEN=$(curl -s -H 'Referer: http://localhost:5000/' \
  http://127.0.0.1:5000/api/page-token | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -X POST http://127.0.0.1:5000/api/download \
  -H 'Content-Type: application/json' \
  -H "X-Download-Token: $TOKEN" \
  -H 'Origin: http://localhost:5000' \
  -d '{"url": "https://www.tiktok.com/@xpinkfeeling/video/7689900570802474273"}'
# then: curl -o video.mp4 -H 'Referer: http://localhost:5000/' \
#   "http://127.0.0.1:5000/get?token=<token from no_watermark>"
```

## Deploy (Render, Docker — NOT deployed yet)

1. Create a Render Web Service from repo
   `Ch-israr/tiktok-downloader`, Docker runtime, no Docker Command
   (the Dockerfile `CMD` runs `start.sh`).
2. Set env var `SECRET_KEY` to a long random string (e.g.
   `python3 -c 'import secrets;print(secrets.token_hex(32))'`) — it
   signs the homepage tokens, and both gunicorn workers must share
   it. Render sets `$PORT`; nginx listens on it and gunicorn on
   `127.0.0.1:8000` inside the container.
3. Watch the deploy logs for `nginx ... syntax is ok` and gunicorn
   listening on `127.0.0.1:8000`, then check live: homepage 200,
   `POST /api/download` with a real TikTok URL returns tokens, a
   `/get?token=` download streams, `/.git/config` → 403,
   `/Dockerfile` → 404, and the `Server` header is plain `nginx`.

The old static frontend on Cloudflare Pages
(`https://95f802f5.tiktokdown-4im.pages.dev/`, tikwm.com API) is left
untouched until this service is live and verified — then the site can
be pointed at it or the Pages site retired.
