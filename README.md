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
  Cloudflare ranges, hidden/internal files blocked.
- **No dashboard, no telemetry, no database** — by design.

## How downloads work

`POST /api/download {"url": "<tiktok-url>"}` extracts the post with
yt-dlp and returns metadata plus short-lived (10-minute) tokens —
never raw TikTok CDN URLs. `GET /get?token=…` resolves a token and
serves the file: it first tries a direct server-side fetch of the CDN
URL; if TikTok's CDN refuses that, it falls back to downloading that
one format with yt-dlp and serving the local file. Token files live in
a shared temp dir so both gunicorn workers can mint and read them.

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
   `GET /api/page-token` and gets an HMAC-signed token (5-minute
   expiry, bound to the visitor's IP + User-Agent hash, stored as a
   file in the shared token dir). Every `/api/download` call must
   send it as header `X-Download-Token`; the backend validates the
   signature, expiry and IP/UA binding, then deletes it — reuse,
   expiry or mismatch → 403. The frontend fetches a fresh token for
   each submit (cached tokens are treated as stale after 4 minutes).

**Honest limit — read this before relying on it.** This stops casual
integration and browser-based abuse, but it does not make the API
100% un-stealable. Origin/Referer headers are trivially forgeable
outside a browser, and a determined attacker calling server-side
with curl can fetch a homepage token and use it. What they cannot do
is silently ride our API from their own website's visitors' browsers.
The next hardening step, if abuse continues, is a CAPTCHA
(e.g. Cloudflare Turnstile) on the homepage before Get video — not
wired up yet, no keys were provided.

`SECRET_KEY` (env var) signs the homepage tokens. **Set it on Render**
— without it each gunicorn worker generates its own random key and
tokens minted by one worker fail on the other. Local dev only: a
random key is generated per process if `SECRET_KEY` is unset.

## Endpoints

| Route | Method | Notes |
| --- | --- | --- |
| `/` | GET | The downloader page |
| `/health` | GET | `{"status": "ok"}` — Render health check |
| `/api/page-token` | GET | Mints a single-use homepage token (5 min); Origin/Referer-checked |
| `/api/download` | GET `?url=` / POST `{"url":}` | 10/min per IP; requires allowed Origin/Referer + `X-Download-Token`; 400 non-TikTok, 403 forbidden, 404 private/deleted |
| `/get?token=` | GET | 30/min per IP; requires allowed Origin/Referer; 410 expired/invalid token; streams as attachment |

## Run locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py          # Flask on http://127.0.0.1:5000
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
