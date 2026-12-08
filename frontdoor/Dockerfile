# Home SOC front door. No dependencies to install: Node's standard library only.
FROM node:24-alpine

ENV NODE_ENV=production \
    PORT=8080 \
    HOMESOC_CONFIG_DIR=/app/config \
    HOMESOC_DATA_DIR=/app/data \
    HOMESOC_EVENTS_FILE=/app/events/frontdoor.jsonl

WORKDIR /app
COPY package.json server.js ./
COPY src ./src
COPY scripts ./scripts
COPY public ./public
COPY config ./config

# People and the session secret live in /app/data, a volume, so they survive rebuilds.
# Failed sign-ins go to /app/events, a volume the SOC assistant reads (and only that).
RUN mkdir -p /app/data /app/events && chown -R node:node /app/data /app/events
USER node

EXPOSE 8080 8081 8082 8083
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1

CMD ["node", "server.js"]
