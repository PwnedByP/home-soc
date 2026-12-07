# Home SOC front door. No dependencies to install: Node's standard library only.
FROM node:24-alpine

ENV NODE_ENV=production \
    PORT=8080 \
    HOMESOC_CONFIG_DIR=/app/config \
    HOMESOC_DATA_DIR=/app/data

WORKDIR /app
COPY package.json server.js ./
COPY src ./src
COPY scripts ./scripts
COPY public ./public
COPY config ./config

# People and the session secret live in /app/data, a volume, so they survive rebuilds.
RUN mkdir -p /app/data && chown -R node:node /app/data
USER node

EXPOSE 8080 8081 8082 8083
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1

CMD ["node", "server.js"]
