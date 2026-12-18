FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=10000 \
    RENDER_EXTERNAL_URL=https://ragnarhosting.onrender.com

WORKDIR /app

# Sistem araçları + Node.js (JS botları da gerçekten çalıştırabilmek için)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    git \
    ca-certificates \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# Geniş Python kütüphane seti (bot & otomasyon & API geliştirme için)
RUN pip install --no-cache-dir \
    flask \
    gunicorn \
    requests \
    httpx \
    aiohttp \
    urllib3 \
    certifi \
    charset-normalizer \
    idna \
    python-dotenv \
    pydantic \
    psutil \
    aiogram \
    python-telegram-bot \
    telethon \
    pyrogram \
    discord.py \
    websocket-client \
    websockets \
    beautifulsoup4 \
    lxml \
    pillow \
    sqlite-utils \
    orjson \
    ujson \
    rich \
    click \
    schedule \
    apscheduler

COPY app.py /app/app.py
COPY index.html /app/index.html

RUN mkdir -p /app/storage/files /app/storage/data

EXPOSE 10000

CMD ["gunicorn", "--bind", "0.0.0.0:10000", "--workers", "1", "--threads", "8", "--timeout", "120", "app:app"]
