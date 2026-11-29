"""TikTok Video Downloader — complete website (frontend + backend).

Own backend for the TikTok Video Downloader site. Replaces the
third-party tikwm.com API the static frontend used to call.

Stack: Python + Flask + yt-dlp, served by gunicorn behind nginx
(see Dockerfile / nginx.conf / start.sh). No auth, no dashboard,
no telemetry, no database — by design.

Endpoints:
    GET  /                        -> the downloader page (static/index.html)
    GET  /health                  -> {"status": "ok"}
    GET  /api/download?url=<tiktok-url>
    POST /api/download  {"url": "<tiktok-url>"}
    GET  /get?token=<token>       -> proxied media download (10-min token)

How downloads work (TwitterDown pattern):
  /api/download extracts the post with yt-dlp and returns short-lived
  tokens, NOT raw TikTok CDN URLs. /get resolves a token and serves
  the file: it first tries a direct server-side fetch of the CDN URL
  (browser User-Agent + Referer); if TikTok's CDN refuses that
  (earlier test: direct v19/v16 CDN URLs returned 403 from this VM),
  it falls back to downloading that one format with yt-dlp and
  serving the local file. Either way the visitor's browser only ever
  talks to this server, so download buttons work even when TikTok's
  CDN blocks direct browser fetches. Token files live in a shared
  temp dir so both gunicorn workers can mint and read them.

Config (env vars only, no secrets in code):
    PORT       — public port for nginx (Render sets this)
    TOKEN_DIR  — where token files + cached media live
                 (default: system temp dir / tiktok-tokens)
    SECRET_KEY — HMAC key for signed homepage tokens. REQUIRED:
                 must be set (at least 32 chars) or the app fails
                 fast at startup. Local dev only: set
                 ALLOW_DEV_SECRET=1 to use a random per-process key.
    ALLOW_DEV_SECRET — "1" allows the ephemeral random-key fallback
                 for local development only. Never set it in
                 production: each gunicorn worker would generate its
                 own key and tokens minted by one worker would fail
                 on the other.

Abuse protection (see README for the honest limit):
  * Strict Origin/Referer check on /api/download, /get and
    /api/page-token — only this site's own origins are allowed.
  * Single-use homepage tokens: the page fetches one token on load
    and must send it (X-Download-Token) with /api/download. A token
    is HMAC-signed (payload version "v1"), expires in 5 minutes, is
    bound to the visitor's IP + User-Agent hash, and is claimed
    atomically (os.rename) so it can only be used once, even by
    parallel requests. HMAC is verified BEFORE the token is
    consumed, so a forged token does not burn a legitimate one.
  * Download (/get) tokens are bound to the same IP + User-Agent
    hash, expire in 10 minutes, and are multi-use within that
    window so re-click/retry still works. Sharing a link shares
    the download for 10 minutes to that same IP/UA.
  * Rate limiting is enforced in nginx (authoritative, shared) and
    in Flask (per-worker defence-in-depth, 2x effective with
    2 workers — see README).
  This stops casual integration into other websites and browser-based
  abuse. It does NOT make the API 100% un-stealable: a determined
  attacker calling server-side with curl can fetch a homepage token,
  spoof Origin/Referer, and use it — Origin headers are trivially
  forgeable outside a browser. Real bot protection would need a
  CAPTCHA (e.g. Cloudflare Turnstile, not wired up — no keys given).
  User-Agent binding is a soft fingerprint only, not authentication:
  a User-Agent is trivially spoofed.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import tempfile
import time
import urllib.request
from collections import deque
from urllib.parse import urlparse

import yt_dlp
from flask import Flask, jsonify, request, send_file, send_from_directory

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tiktok-website")

app = Flask(__name__, static_folder="static", static_url_path="/static")

TOKEN_TTL_SECONDS = 600  # 10 minutes, like TwitterDown
TOKEN_DIR = os.environ.get(
    "TOKEN_DIR", os.path.join(tempfile.gettempdir(), "tiktok-tokens")
)
os.makedirs(TOKEN_DIR, exist_ok=True)

# --- Homepage (page) tokens ----------------------------------------------
# HMAC key: env var, REQUIRED. NEVER hardcode a real secret here.
# F7/F10: fail fast if the key is missing or too short, so a bad
# deploy is loud instead of serving intermittent 403s. The random
# per-process fallback exists ONLY for local development, gated
# behind ALLOW_DEV_SECRET=1 — never set that in production.
SECRET_KEY = os.environ.get("SECRET_KEY")
if SECRET_KEY:
    if len(SECRET_KEY) < 32:
        raise SystemExit(
            "SECRET_KEY must be at least 32 characters long; "
            "set a long random SECRET_KEY env var."
        )
elif os.environ.get("ALLOW_DEV_SECRET") == "1":
    SECRET_KEY = secrets.token_hex(32)
    logger.warning(
        "SECRET_KEY not set — using an ephemeral random key "
        "because ALLOW_DEV_SECRET=1 (local dev only). Never set "
        "ALLOW_DEV_SECRET in production: tokens minted by one "
        "gunicorn worker will fail on the other."
    )
else:
    raise SystemExit(
        "SECRET_KEY is not set. Set the SECRET_KEY env var to a "
        "long random string (at least 32 characters), or set "
        "ALLOW_DEV_SECRET=1 for local development only."
    )
PAGE_TOKEN_TTL_SECONDS = 300  # 5 minutes, single-use
MAX_PAGE_TOKENS_PER_IP = 5  # F4: outstanding page tokens per IP
MAX_TOKEN_FILES = 2000  # F6: hard cap on files in TOKEN_DIR

# --- CORS -----------------------------------------------------------------
# Same-origin in the deployed site (Flask serves the page and the API),
# so CORS only matters for the old Cloudflare Pages frontend during the
# transition, plus local development. Nothing else is allowed.
ALLOWED_ORIGINS = {
    "https://tiktok-downloader-hcqb.onrender.com",
    "https://95f802f5.tiktokdown-4im.pages.dev",
}


def _origin_allowed(origin):
    if not origin:
        return False
    if origin in ALLOWED_ORIGINS:
        return True
    try:
        parsed = urlparse(origin)
    except Exception:
        return False
    # Local development: any http://localhost:<port>
    return parsed.scheme == "http" and parsed.hostname == "localhost"


@app.after_request
def _cors_headers(response):
    origin = request.headers.get("Origin")
    if origin and _origin_allowed(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Download-Token"
    return response


def _header_origin(header_value):
    """Origin (scheme://host[:port]) of an Origin/Referer header value."""
    if not header_value:
        return None
    try:
        parsed = urlparse(header_value)
    except Exception:
        return None
    if not parsed.scheme or not parsed.hostname:
        return None
    origin = "%s://%s" % (parsed.scheme.lower(), parsed.hostname.lower())
    if parsed.port:
        origin += ":%d" % parsed.port
    return origin


def _origin_check_ok():
    """Strict Origin/Referer check for browser requests.

    At least one of Origin / Referer must be present, and every one
    present must be an allowed origin. Missing headers -> 403: a real
    browser always sends Origin on a fetch POST and Referer on a
    navigation / download link, so a request with neither is not
    coming from our page in a browser.
    Honest limit: this only binds browser requests. curl / server-side
    callers can forge any Origin header, so this is not proof of
    origin — it is one layer, alongside the single-use token.
    """
    origin = request.headers.get("Origin")
    referer = request.headers.get("Referer")
    if not origin and not referer:
        return False
    for value in (origin, referer):
        if not value:
            continue
        origin_value = _header_origin(value)
        if origin_value in ALLOWED_ORIGINS:
            continue
        # Local dev: http://localhost:<port> (any port)
        if origin_value and origin_value.startswith("http://localhost"):
            continue
        return False
    return True


# --- Rate limiting ---------------------------------------------------------
# Simple in-memory per-IP limits, per process, like TwitterDown.
# /api/download 10/min, /get 30/min. /health is unlimited.
# F3: nginx limit_req is the AUTHORITATIVE limiter (shared across
# workers); this Flask limiter is per-worker defence-in-depth, so
# with 2 gunicorn workers its effective ceiling is 2x the nominal
# limit. The dict is pruned on every call so rotating IPs cannot
# grow it without bound.
_RATE_LIMITS = {"download": (10, 60), "get": (30, 60)}
_requests_by_ip = {}


def _rate_limited(ip, bucket):
    limit, window_seconds = _RATE_LIMITS[bucket]
    now = time.time()
    # F3: drop stale buckets so _requests_by_ip cannot grow forever.
    for key in list(_requests_by_ip):
        b, _ip = key
        _, w = _RATE_LIMITS[b]
        window = _requests_by_ip[key]
        while window and window[0] <= now - w:
            window.popleft()
        if not window:
            del _requests_by_ip[key]
    key = (bucket, ip)
    window = _requests_by_ip.setdefault(key, deque())
    while window and window[0] <= now - window_seconds:
        window.popleft()
    if len(window) >= limit:
        return True
    window.append(now)
    return False


def _normalize_ip(value):
    """Normalise an IP string (IPv4/IPv6) for storage and comparison.
    Returns the canonical string, or None if it is not a valid IP."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _client_ip():
    """Real client IP, hardened (F5/F8).

    Flask only ever talks to local nginx (gunicorn binds
    127.0.0.1), so proxy headers are trusted ONLY when the socket
    peer is the loopback address. Otherwise the socket address
    itself is the client — an attacker cannot spoof it.
    When the request did come from local nginx, prefer X-Real-IP
    (nginx sets it to $remote_addr after its own real_ip logic)
    over the X-Forwarded-For chain.
    User-Agent binding (see _ua_hash) is a soft fingerprint only,
    not authentication: a User-Agent is trivially spoofed.
    """
    remote = request.remote_addr or "unknown"
    if remote not in ("127.0.0.1", "::1"):
        return _normalize_ip(remote) or "unknown"
    real_ip = _normalize_ip(request.headers.get("X-Real-IP"))
    if real_ip:
        return real_ip
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        # Nginx appends its $remote_addr (the true client, after
        # real_ip) to the end of the chain, so the last entry is
        # the client — but only because we verified the peer is
        # local nginx above.
        last = forwarded.split(",")[-1].strip()
        return _normalize_ip(last) or "unknown"
    return _normalize_ip(remote) or "unknown"


# --- Single-use homepage tokens -------------------------------------------
# Token format: <nonce>.<exp>.<hmac-hex>
#   hmac = HMAC-SHA256(SECRET_KEY, "v1|nonce|exp|ip|ua_hash")
#   (F7: "v1" version prefix — tokens minted before this change are
#   invalid after deploy; with a 5-minute TTL that hard cutover is
#   acceptable and is documented in the README.)
# The nonce's record lives as a file in TOKEN_DIR (same shared-dir
# pattern as /get tokens, so both gunicorn workers see it):
#   page-<nonce>.json  {"exp", "ip", "ua_hash"}
# F1: validation claims the record atomically with os.rename() —
# only the caller whose rename succeeds owns the token, so two
# parallel requests presenting the same token cannot both pass.
# The HMAC is verified BEFORE the token is consumed: a forged
# token does not burn a legitimate one (the claimed file is
# restored on any validation failure).
# Expiry is 5 minutes; expired records are pruned on mint.

_PAGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}\.\d+\.[0-9a-f]{64}$")


def _ua_hash():
    ua = request.headers.get("User-Agent") or ""
    return hashlib.sha256(ua.encode("utf-8")).hexdigest()[:16]


def _page_token_path(nonce):
    return os.path.join(TOKEN_DIR, "page-%s.json" % nonce)


def _token_dir_file_count():
    try:
        return len(os.listdir(TOKEN_DIR))
    except OSError:
        return 0


def _outstanding_page_tokens(ip):
    """Number of live (unexpired) page-token records for one IP."""
    now = time.time()
    count = 0
    try:
        names = os.listdir(TOKEN_DIR)
    except OSError:
        return 0
    for name in names:
        if not name.startswith("page-") or not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(TOKEN_DIR, name)) as fh:
                record = json.load(fh)
        except (ValueError, OSError):
            continue
        if record.get("ip") == ip and record.get("exp", 0) >= now:
            count += 1
    return count


def _mint_page_token(ip, ua_hash):
    """Mint a page token, or return None if a cap refuses it (F4/F6).
    The record is written to a temp file and atomically renamed
    into place (os.replace), so no reader ever sees a partial file."""
    if _token_dir_file_count() > MAX_TOKEN_FILES:
        return None
    nonce = secrets.token_urlsafe(24)
    exp = int(time.time()) + PAGE_TOKEN_TTL_SECONDS
    payload = "v1|%s|%d|%s|%s" % (nonce, exp, ip, ua_hash)
    sig = hmac.new(
        SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    record = {"exp": exp, "ip": ip, "ua_hash": ua_hash}
    tmp_path = os.path.join(
        TOKEN_DIR, "page-%s.tmp-%d-%s" % (nonce, os.getpid(), secrets.token_hex(4))
    )
    final_path = _page_token_path(nonce)
    with open(tmp_path, "w") as fh:
        json.dump(record, fh)
    os.replace(tmp_path, final_path)
    return "%s.%d.%s" % (nonce, exp, sig)


def _prune_page_tokens():
    now = time.time()
    try:
        names = os.listdir(TOKEN_DIR)
    except OSError:
        return
    for name in names:
        if not name.startswith("page-"):
            continue
        path = os.path.join(TOKEN_DIR, name)
        # F1: claimed files left behind by a crashed validator are
        # stale after 10 minutes; fresh ones are in-flight, leave
        # them alone.
        if ".claimed-" in name:
            try:
                if os.path.getmtime(path) < now - 600:
                    os.remove(path)
            except OSError:
                pass
            continue
        if not name.endswith(".json"):
            continue
        try:
            with open(path) as fh:
                record = json.load(fh)
            if record.get("exp", 0) >= now:
                continue
        except (ValueError, OSError):
            pass
        try:
            os.remove(path)
        except OSError:
            pass


def _validate_page_token(token, ip, ua_hash):
    """Validate + consume a single-use homepage token. Returns True
    only for a genuine, unexpired, IP/UA-bound token used once.

    F1: the record is claimed atomically (os.rename). Only the
    caller whose rename succeeds owns the token; parallel
    duplicates get FileNotFoundError and fail. The HMAC is
    verified BEFORE the token is consumed — on any failure the
    claimed file is restored, so a forged presentation does not
    burn the legitimate token.
    """
    if not token or not _PAGE_TOKEN_RE.match(token):
        return False
    nonce, exp_str, sig = token.split(".")
    try:
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < time.time():
        return False
    path = _page_token_path(nonce)
    claimed = "%s.claimed-%d-%s" % (path, os.getpid(), secrets.token_hex(4))
    try:
        os.rename(path, claimed)
    except OSError:
        return False  # already claimed / does not exist
    try:
        with open(claimed) as fh:
            record = json.load(fh)
    except (ValueError, OSError):
        try:
            os.remove(claimed)
        except OSError:
            pass
        return False
    valid = (
        record.get("exp", 0) == exp
        and record.get("ip") == ip
        and record.get("ua_hash") == ua_hash
        and hmac.compare_digest(
            hmac.new(
                SECRET_KEY.encode("utf-8"),
                ("v1|%s|%d|%s|%s" % (nonce, exp, ip, ua_hash)).encode("utf-8"),
                hashlib.sha256,
            ).hexdigest(),
            sig,
        )
    )
    if valid:
        # Consumed: the claimed file is deleted, the token is gone.
        try:
            os.remove(claimed)
        except OSError:
            pass
        return True
    # Not valid: restore the record so a forged presentation does
    # not burn the legitimate token.
    try:
        if os.path.exists(path):
            os.remove(claimed)
        else:
            os.rename(claimed, path)
    except OSError:
        pass
    return False


# --- URL validation ---------------------------------------------------------
ALLOWED_HOSTS = {
    "tiktok.com",
    "www.tiktok.com",
    "m.tiktok.com",
    "vm.tiktok.com",
    "vt.tiktok.com",
}


def is_tiktok_url(url):
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host in ALLOWED_HOSTS or host.endswith(".tiktok.com")


# --- yt-dlp extraction ------------------------------------------------------

def _is_watermarked(f):
    """yt-dlp labels TikTok's watermarked file as format_id 'download'
    with format_note 'watermarked' (or a 'wm' id on some posts)."""
    fid = (f.get("format_id") or "").lower()
    note = (f.get("format_note") or "").lower()
    return "wm" in fid or "watermark" in note or fid == "download"


def _video_formats(formats, watermarked):
    """mp4 video formats, watermarked or not, highest resolution first."""
    candidates = []
    for f in formats:
        if f.get("ext") != "mp4":
            continue
        if f.get("vcodec") in (None, "none"):
            continue
        if _is_watermarked(f) != watermarked:
            continue
        candidates.append(f)
    candidates.sort(key=lambda f: (f.get("height") or 0, f.get("filesize") or 0), reverse=True)
    return candidates


def _best_video(formats, watermarked):
    videos = _video_formats(formats, watermarked)
    return videos[0] if videos else None


def _best_audio(formats):
    candidates = []
    for f in formats:
        if f.get("vcodec") not in (None, "none"):
            continue
        if f.get("acodec") in (None, "none"):
            continue
        candidates.append(f)
    if not candidates:
        return None
    candidates.sort(key=lambda f: f.get("abr") or 0, reverse=True)
    return candidates[0]


def extract_info(url):
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": 30,
    }
    with yt_dlp.YoutubeDL(ydl_opts) as ydl:
        return ydl.extract_info(url, download=False)


# --- Tokens -----------------------------------------------------------------
# Token file: <TOKEN_DIR>/<token>.json  {"kind", "tiktok_url",
# "format_url", "format_id", "filename", "content_type", "expires"}
# Cached media: <TOKEN_DIR>/<token>.<ext> (downloaded once, served
# until the token expires, then pruned).

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_KIND_EXT = {
    "no_watermark": ("mp4", "video/mp4"),
    "hd_no_watermark": ("mp4", "video/mp4"),
    "with_watermark": ("mp4", "video/mp4"),
    "mp3": ("mp3", "audio/mpeg"),
    "image": ("jpg", "image/jpeg"),
}


def _delete_token_files(token):
    """Delete a download token's record and any cached media for it."""
    for suffix in (".json", ".mp4", ".mp3", ".jpg"):
        try:
            os.remove(os.path.join(TOKEN_DIR, token + suffix))
        except OSError:
            pass


def _mint_token(kind, tiktok_url, format_url=None, format_id=None,
                filename=None, ip=None, ua_hash=None):
    """Mint a /get download token, or None if the dir cap refuses it.
    F2: the record is bound to the minting IP + UA hash (when given).
    F6: the record is written to a temp file and atomically renamed
    into place, so no reader ever sees a partial file."""
    if _token_dir_file_count() > MAX_TOKEN_FILES:
        return None
    token = secrets.token_urlsafe(24)
    ext, content_type = _KIND_EXT[kind]
    if not filename:
        filename = "tiktok-%s.%s" % (kind.replace("_", "-"), ext)
    record = {
        "kind": kind,
        "tiktok_url": tiktok_url,
        "format_url": format_url,
        "format_id": format_id,
        "filename": filename,
        "content_type": content_type,
        "expires": time.time() + TOKEN_TTL_SECONDS,
        "ip": ip,
        "ua_hash": ua_hash,
    }
    tmp_path = os.path.join(
        TOKEN_DIR, "%s.tmp-%d-%s" % (token, os.getpid(), secrets.token_hex(4))
    )
    final_path = os.path.join(TOKEN_DIR, token + ".json")
    with open(tmp_path, "w") as fh:
        json.dump(record, fh)
    os.replace(tmp_path, final_path)
    return token


def _read_token(token, ip=None, ua_hash=None):
    """Read a /get download token. F2: when the record carries an
    IP/UA binding, the caller must match it. F6: an expired or
    corrupt token is deleted (record + cached media) immediately
    instead of waiting for the next prune pass."""
    if not _TOKEN_RE.match(token or ""):
        return None
    path = os.path.join(TOKEN_DIR, token + ".json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as fh:
            record = json.load(fh)
    except (ValueError, OSError):
        _delete_token_files(token)
        return None
    if record.get("expires", 0) < time.time():
        _delete_token_files(token)
        return None
    # F2: bound tokens only serve the IP/UA that minted them.
    # Records without a binding (minted before this change) are
    # allowed through — all tokens minted after this deploy carry
    # one, and download tokens only live 10 minutes.
    if record.get("ip") is not None and ip is not None and record.get("ip") != ip:
        return None
    if record.get("ua_hash") is not None and ua_hash is not None and record.get("ua_hash") != ua_hash:
        return None
    return record


def _prune_tokens():
    """Delete expired token files and their cached media. Cheap: only
    runs when a token is minted or served, and the dir stays small.
    F6: page-token records (page-*.json) are skipped — they are
    pruned by _prune_page_tokens() and use "exp", not "expires",
    so this function must not delete them. Orphaned media files
    (no matching .json) are also removed."""
    now = time.time()
    try:
        names = os.listdir(TOKEN_DIR)
    except OSError:
        return
    json_names = {n for n in names if n.endswith(".json")}
    for name in names:
        path = os.path.join(TOKEN_DIR, name)
        if name.startswith("page-"):
            continue
        if name.endswith(".json"):
            try:
                with open(path) as fh:
                    record = json.load(fh)
                if record.get("expires", 0) >= now:
                    continue
            except (ValueError, OSError):
                pass
            _delete_token_files(name[:-5])
        elif name.endswith((".mp4", ".mp3", ".jpg")):
            stem = name.rsplit(".", 1)[0]
            if stem + ".json" not in json_names:
                try:
                    os.remove(path)
                except OSError:
                    pass


def _cached_path(token, kind):
    ext, _ = _KIND_EXT[kind]
    return os.path.join(TOKEN_DIR, "%s.%s" % (token, ext))


_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


def _direct_fetch(url, dest_path):
    """Fetch a CDN URL server-side with browser headers. Returns True
    on a successful download of a non-empty file."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": _BROWSER_UA, "Referer": "https://www.tiktok.com/"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            if resp.status != 200:
                return False
            size = 0
            with open(dest_path, "wb") as out:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    out.write(chunk)
            return size > 0
    except Exception as exc:  # noqa: BLE001 - fall back to yt-dlp
        logger.info("direct fetch failed for %s: %s", url, exc)
        return False


def _ytdlp_download(record, dest_path):
    """Download one format with yt-dlp into dest_path. Returns True on
    a successful non-empty file."""
    kind = record["kind"]
    url = record["tiktok_url"]
    if kind == "image":
        return False
    ydl_opts = {
        "quiet": True,
        "no_warnings": True,
        "noplaylist": True,
        "socket_timeout": 60,
        "outtmpl": dest_path,
    }
    if kind == "mp3":
        ydl_opts["format"] = "bestaudio/best"
        ydl_opts["postprocessors"] = [{
            "key": "FFmpegExtractAudio",
            "preferredcodec": "mp3",
            "preferredquality": "192",
        }]
        # FFmpegExtractAudio appends .mp3 to outtmpl; use a stem instead.
        ydl_opts["outtmpl"] = dest_path[:-4]
    elif record.get("format_id"):
        ydl_opts["format"] = record["format_id"]
    else:
        ydl_opts["format"] = "best"
    try:
        with yt_dlp.YoutubeDL(ydl_opts) as ydl:
            ydl.download([url])
    except Exception as exc:  # noqa: BLE001
        logger.warning("yt-dlp download failed for %s (%s): %s", url, kind, exc)
        return False
    return os.path.isfile(dest_path) and os.path.getsize(dest_path) > 0


def _resolve_media(token, record):
    """Return the local path of the media for this token, downloading
    it on first use. None if it cannot be obtained."""
    kind = record["kind"]
    dest = _cached_path(token, kind)
    if os.path.isfile(dest) and os.path.getsize(dest) > 0:
        return dest
    if record.get("format_url") and _direct_fetch(record["format_url"], dest):
        logger.info("token %s: served via direct CDN fetch", token[:8])
        return dest
    if os.path.isfile(dest):
        os.remove(dest)
    if _ytdlp_download(record, dest):
        logger.info("token %s: served via yt-dlp download", token[:8])
        return dest
    return None


def _build_response(info, tiktok_url, ip=None, ua_hash=None):
    """Metadata + tokenised download links for one post.
    F2: every /get token minted here is bound to the caller's IP +
    UA hash, so a leaked link only works for that same visitor."""
    _prune_tokens()
    entries = info.get("entries")
    if info.get("_type") == "playlist" and entries:
        images = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            img = entry.get("url") or entry.get("thumbnail")
            if img:
                images.append(img)
        first = entries[0] if entries else {}
        image_tokens = []
        for img in images:
            tok = _mint_token("image", tiktok_url, format_url=img,
                              ip=ip, ua_hash=ua_hash)
            if tok:
                image_tokens.append("/get?token=" + tok)
        return {
            "author": info.get("uploader") or first.get("uploader"),
            "title": info.get("title") or info.get("description"),
            "duration": None,
            "thumbnail": info.get("thumbnail") or first.get("thumbnail"),
            "view_count": info.get("view_count"),
            "like_count": info.get("like_count"),
            "comment_count": info.get("comment_count"),
            "share_count": info.get("repost_count"),
            "no_watermark": None,
            "hd_no_watermark": None,
            "with_watermark": None,
            "mp3": None,
            "images": image_tokens,
        }

    formats = info.get("formats") or []
    wm = _best_video(formats, watermarked=True)
    clean_videos = _video_formats(formats, watermarked=False)
    audio = _best_audio(formats)

    # Standard no-watermark URL: yt-dlp's top-level URL for a TikTok
    # post is the no-watermark play URL.
    no_wm_fmt = clean_videos[-1] if clean_videos else None
    no_watermark_url = info.get("url") or (no_wm_fmt or {}).get("url")
    hd_fmt = clean_videos[0] if clean_videos else None
    hd_url = (hd_fmt or {}).get("url") or no_watermark_url

    def token_for(kind, fmt, url):
        if not url:
            return None
        tok = _mint_token(
            kind, tiktok_url, format_url=url,
            format_id=(fmt or {}).get("format_id"),
            ip=ip, ua_hash=ua_hash,
        )
        return "/get?token=" + tok if tok else None

    images = []
    if not no_watermark_url and not (wm or {}).get("url"):
        for thumb in info.get("thumbnails") or []:
            if thumb.get("url"):
                images.append(thumb["url"])
    image_tokens = []
    for img in images:
        tok = _mint_token("image", tiktok_url, format_url=img,
                          ip=ip, ua_hash=ua_hash)
        if tok:
            image_tokens.append("/get?token=" + tok)

    return {
        "author": info.get("uploader") or info.get("channel"),
        "title": info.get("title") or info.get("description"),
        "duration": info.get("duration"),
        "thumbnail": info.get("thumbnail"),
        "view_count": info.get("view_count"),
        "like_count": info.get("like_count"),
        "comment_count": info.get("comment_count"),
        "share_count": info.get("repost_count"),
        "no_watermark": token_for("no_watermark", no_wm_fmt, no_watermark_url),
        "hd_no_watermark": token_for(
            "hd_no_watermark", hd_fmt,
            hd_url if hd_url != no_watermark_url else no_watermark_url,
        ),
        "with_watermark": token_for("with_watermark", wm, (wm or {}).get("url")),
        "mp3": token_for("mp3", audio, (audio or {}).get("url")),
        "images": image_tokens,
    }


# --- Routes -----------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


# --- Static site files: favicon, robots.txt, sitemap.xml, pages ----------
# The favicon is SVG-only (no PNG/ICO binary exists). /favicon.ico
# serves the same SVG so browsers that request it automatically
# don't 404. Standalone pages live as files under static/ and are
# served by their slug; unknown slugs 404 rather than leaking any
# other file.
_STATIC_PAGES = {
    "privacy": "privacy.html",
    "terms": "terms.html",
    "dmca": "dmca.html",
    "about": "about.html",
    "contact": "contact.html",
    "how-to-download-tiktok-videos-iphone": "how-to-download-tiktok-videos-iphone.html",
    "how-to-download-tiktok-videos-android": "how-to-download-tiktok-videos-android.html",
    "how-to-download-tiktok-videos-pc": "how-to-download-tiktok-videos-pc.html",
}


@app.route("/favicon.svg")
def favicon_svg():
    return send_from_directory(
        app.static_folder, "favicon.svg", mimetype="image/svg+xml"
    )


@app.route("/favicon.ico")
def favicon_ico():
    return send_from_directory(
        app.static_folder, "favicon.svg", mimetype="image/svg+xml"
    )


@app.route("/robots.txt")
def robots_txt():
    return send_from_directory(
        app.static_folder, "robots.txt", mimetype="text/plain"
    )


@app.route("/sitemap.xml")
def sitemap_xml():
    return send_from_directory(
        app.static_folder, "sitemap.xml", mimetype="application/xml"
    )


@app.route("/<page>")
def static_page(page):
    filename = _STATIC_PAGES.get(page)
    if not filename:
        return jsonify({"error": "Not found."}), 404
    return send_from_directory(app.static_folder, filename)


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/page-token")
def page_token():
    # Minting is itself Origin/Referer-checked: a browser on another
    # site cannot read the response (CORS), and a same-origin page
    # always sends Origin/Referer. Server-side callers can still
    # fetch a token with curl — see the honest limit in the docstring.
    if not _origin_check_ok():
        return jsonify({"error": "Forbidden — this API is only for this website."}), 403
    _prune_page_tokens()
    ip = _client_ip()
    # F3: Flask rate limit on minting too (nginx enforces it first,
    # this is per-worker defence-in-depth).
    if _rate_limited(ip, "download"):
        return jsonify({"error": "Too many requests — please wait a minute and try again."}), 429
    # F4: at most 5 outstanding (live) page tokens per IP — a
    # farmer cannot stockpile tokens for later use.
    if _outstanding_page_tokens(ip) >= MAX_PAGE_TOKENS_PER_IP:
        return jsonify({"error": "Too many requests — please wait a minute and try again."}), 429
    token = _mint_page_token(ip, _ua_hash())
    if not token:
        # F6: token-dir cap hit — refuse until pruning catches up.
        return jsonify({"error": "Server busy — please try again shortly."}), 429
    return jsonify({"token": token, "expires_in": PAGE_TOKEN_TTL_SECONDS})


@app.route("/api/download", methods=["GET", "POST", "OPTIONS"])
def download():
    if request.method == "OPTIONS":
        return ("", 204)

    # F6: eager cleanup on every download request.
    _prune_page_tokens()
    ip = _client_ip()
    # 1) Strict Origin/Referer: only this site's own pages may call
    #    the API from a browser. Blocks casual integration into
    #    another website (their visitors' browsers send that site's
    #    Origin, and the call is refused before any video data).
    if not _origin_check_ok():
        return jsonify({"error": "Forbidden — this API is only for this website."}), 403
    # 2) Single-use homepage token (header X-Download-Token), bound
    #    to this visitor's IP + User-Agent, 5-min expiry. Consumed
    #    on first use — reuse, expiry or IP/UA mismatch -> 403.
    if not _validate_page_token(
        request.headers.get("X-Download-Token"), ip, _ua_hash()
    ):
        return jsonify({"error": "Forbidden — fetch the video from this website's homepage first."}), 403
    if _rate_limited(ip, "download"):
        return jsonify({"error": "Too many requests — please wait a minute and try again."}), 429

    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        url = (data.get("url") or "").strip()
    else:
        url = (request.args.get("url") or "").strip()

    if not url:
        return jsonify({"error": "No URL provided. Paste a TikTok link."}), 400
    if not is_tiktok_url(url):
        return jsonify({"error": "Please paste a link from tiktok.com (or vm.tiktok.com / vt.tiktok.com)."}), 400

    try:
        info = extract_info(url)
    except yt_dlp.utils.DownloadError as exc:
        message = str(exc).lower()
        logger.warning("yt-dlp download error for %s: %s", url, exc)
        if any(word in message for word in ("private", "deleted", "unavailable", "not available", "removed", "login required", "sign in")):
            return jsonify({"error": "This video is private, deleted, or unavailable."}), 404
        return jsonify({"error": "Could not fetch this video. Check the link and try again."}), 400
    except Exception:  # noqa: BLE001 - never leak internals to the client
        logger.exception("extraction failed for %s", url)
        return jsonify({"error": "Could not fetch this video. Please try again later."}), 400

    if not info:
        return jsonify({"error": "Could not fetch this video. Check the link and try again."}), 400

    # F6: refuse new download tokens while the token dir is over
    # its hard cap, rather than writing unboundedly.
    if _token_dir_file_count() > MAX_TOKEN_FILES:
        return jsonify({"error": "Server busy — please try again shortly."}), 429

    result = _build_response(info, url, ip=ip, ua_hash=_ua_hash())
    if not any([result["no_watermark"], result["with_watermark"], result["images"]]):
        return jsonify({"error": "No downloadable video or photos found for this link."}), 404
    return jsonify(result)


@app.route("/get")
def get_file():
    token = (request.args.get("token") or "").strip()
    ip = _client_ip()
    # Same strict Origin/Referer check as /api/download: download
    # links are only meant to be followed from this site's own page
    # (a browser click / image load sends this site as Referer).
    if not _origin_check_ok():
        return jsonify({"error": "Forbidden — this download is only for this website."}), 403
    if _rate_limited(ip, "get"):
        return jsonify({"error": "Too many requests — please wait a minute and try again."}), 429
    # F2: /get tokens are bound to the IP/UA that minted them; a
    # token presented from another IP/UA is rejected (410, same as
    # an expired token). Multi-use within the 10-minute window is
    # kept, so re-click/retry still works for the same visitor.
    record = _read_token(token, ip=ip, ua_hash=_ua_hash())
    if not record:
        return jsonify({"error": "This download link has expired or is invalid. Fetch the video again."}), 410
    path = _resolve_media(token, record)
    if not path:
        return jsonify({"error": "Could not download this file. Fetch the video again."}), 400
    return send_file(
        path,
        mimetype=record["content_type"],
        as_attachment=True,
        download_name=record["filename"],
        max_age=0,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
