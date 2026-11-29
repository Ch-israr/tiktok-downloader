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

## Endpoints

| Route | Method | Notes |
| --- | --- | --- |
| `/` | GET | The downloader page |
| `/health` | GET | `{"status": "ok"}` — Render health check |
| `/api/download` | GET `?url=` / POST `{"url":}` | 10/min per IP; 400 non-TikTok, 404 private/deleted |
| `/get?token=` | GET | 30/min per IP; 410 expired/invalid token; streams as attachment |

## Run locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py          # Flask on http://127.0.0.1:5000
```

Test with a real link:

```bash
curl "http://127.0.0.1:5000/health"
curl -X POST http://127.0.0.1:5000/api/download \
  -H 'Content-Type: application/json' \
  -d '{"url": "https://www.tiktok.com/@xpinkfeeling/video/7689900570802474273"}'
# then: curl -o video.mp4 "http://127.0.0.1:5000/get?token=<token from no_watermark>"
```

## Deploy (Render, Docker — NOT deployed yet)

1. Create a Render Web Service from repo
   `Ch-israr/tiktok-downloader`, Docker runtime, no Docker Command
   (the Dockerfile `CMD` runs `start.sh`).
2. No env vars are required. Render sets `$PORT`; nginx listens on
   it and gunicorn on `127.0.0.1:8000` inside the container.
3. Watch the deploy logs for `nginx ... syntax is ok` and gunicorn
   listening on `127.0.0.1:8000`, then check live: homepage 200,
   `POST /api/download` with a real TikTok URL returns tokens, a
   `/get?token=` download streams, `/.git/config` → 403,
   `/Dockerfile` → 404, and the `Server` header is plain `nginx`.

The old static frontend on Cloudflare Pages
(`https://95f802f5.tiktokdown-4im.pages.dev/`, tikwm.com API) is left
untouched until this service is live and verified — then the site can
be pointed at it or the Pages site retired.
