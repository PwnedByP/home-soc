# Home SOC network watcher: Python's standard library and nmap, nothing else.
FROM python:3.13-alpine

# nmap-scripts: version detection (-sV on new ports) needs nmap's script engine.
RUN apk add --no-cache nmap nmap-scripts tzdata \
 && adduser -D -H -u 10001 watcher \
 && mkdir /data && chown watcher /data

WORKDIR /app
COPY watcher ./watcher

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 WATCHER_DATA_DIR=/data
USER watcher
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"

CMD ["python", "-m", "watcher", "serve"]
