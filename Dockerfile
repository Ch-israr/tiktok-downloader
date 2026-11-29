FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# ffmpeg is used by yt-dlp for merging / converting audio; nginx is the
# public security gateway in front of gunicorn.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg nginx \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/nginx/sites-enabled/default

RUN ffmpeg -version

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# COPY every Python file and the frontend explicitly — the image only
# contains what is listed here, so a new .py file needs its own COPY
# line or the deployed app fails at boot with ModuleNotFoundError.
COPY app.py ./
COPY static ./static/
COPY nginx.conf start.sh ./
RUN chmod +x start.sh

EXPOSE 8000

CMD ["./start.sh"]
