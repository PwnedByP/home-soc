# Home SOC assistant: Python's standard library only. The model, if any, runs elsewhere (Ollama, LM Studio...).
FROM python:3.13-alpine

RUN apk add --no-cache tzdata \
 && adduser -D -H -u 10002 soc \
 && mkdir -p /data/uploads /inbox /events && chown -R soc /data \
 # /events is shared with the front door, which writes it as uid 1000 (node). Whichever container mounts the
 # volume first sets its owner, so it is the front door's here too.
 && chown 1000:1000 /events

WORKDIR /app
COPY soc ./soc

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SOC_DATA_DIR=/data
USER soc
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"

CMD ["python", "-m", "soc", "serve"]
