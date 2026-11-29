#!/bin/bash
# TikTok Video Downloader — start Nginx (public) + Gunicorn/Flask (loopback only).
#
# Supervision: this script is PID 1. It starts both processes, waits for
# the API to answer, then waits for either process to exit. If either
# process dies unexpectedly, the other is killed and the script exits 1,
# so Render restarts the container (fail safe). On SIGTERM/SIGINT both
# processes are stopped and the script exits 0 (clean shutdown).
#
# Ports: Nginx listens on 0.0.0.0:$PORT (Render's public port).
#        Gunicorn listens only on 127.0.0.1:$INTERNAL_API_PORT (default 8000)
#        and is reachable only from inside this container.
# Same pattern as TwitterDown's live gateway (2026-11-28).

set -u

INTERNAL_API_PORT="${INTERNAL_API_PORT:-8000}"
PUBLIC_PORT="${PORT:-8000}"
NGINX_CONF_SRC="/app/nginx.conf"
NGINX_CONF="/etc/nginx/nginx.conf"

# Fail fast on a bad SECRET_KEY config, before starting anything:
# the app itself also fails fast on import, but this gives the
# reason in the log up front instead of a 30s health-check timeout.
# Local dev uses ALLOW_DEV_SECRET=1 (see app.py / README).
if [ -z "${SECRET_KEY:-}" ] && [ "${ALLOW_DEV_SECRET:-}" != "1" ]; then
    echo "start.sh: SECRET_KEY is not set. Set the SECRET_KEY env var to a long random string (at least 32 characters), or ALLOW_DEV_SECRET=1 for local development only." >&2
    exit 1
fi
if [ -n "${SECRET_KEY:-}" ] && [ "${#SECRET_KEY}" -lt 32 ]; then
    echo "start.sh: SECRET_KEY must be at least 32 characters long." >&2
    exit 1
fi

# Render the Nginx config from its template (Nginx cannot read $PORT itself).
sed -e "s/@PUBLIC_PORT@/${PUBLIC_PORT}/g" \
    -e "s/@INTERNAL_API_PORT@/${INTERNAL_API_PORT}/g" \
    "$NGINX_CONF_SRC" > "$NGINX_CONF"

nginx -t -c "$NGINX_CONF" || { echo "start.sh: nginx config test failed" >&2; exit 1; }

# Gunicorn on loopback only — never the public port.
gunicorn app:app --bind "127.0.0.1:${INTERNAL_API_PORT}" --workers 2 --timeout 120 &
GUNICORN_PID=$!

# Wait for the API to answer (up to 30 s) before exposing Nginx.
# Fail fast: if Gunicorn never comes up, exit 1 instead of serving 502s.
API_UP=0
for _ in $(seq 1 30); do
    if python3 -c "import sys, urllib.request; urllib.request.urlopen('http://127.0.0.1:${INTERNAL_API_PORT}/health', timeout=2)" 2>/dev/null; then
        API_UP=1
        break
    fi
    sleep 1
done
if [ "$API_UP" != "1" ]; then
    echo "start.sh: gunicorn did not answer on 127.0.0.1:${INTERNAL_API_PORT} within 30s" >&2
    kill "$GUNICORN_PID" 2>/dev/null
    wait "$GUNICORN_PID" 2>/dev/null
    exit 1
fi

nginx -g 'daemon off;' &
NGINX_PID=$!

shutdown() {
    kill "$NGINX_PID" "$GUNICORN_PID" 2>/dev/null
    wait "$NGINX_PID" "$GUNICORN_PID" 2>/dev/null
    exit 0
}
trap shutdown TERM INT

# Either process exiting is a failure: kill the other and exit 1.
wait -n "$NGINX_PID" "$GUNICORN_PID"
kill "$NGINX_PID" "$GUNICORN_PID" 2>/dev/null
wait "$NGINX_PID" "$GUNICORN_PID" 2>/dev/null
exit 1
