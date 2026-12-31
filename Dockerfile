# syntax=docker/dockerfile:1

FROM node:26-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runtime
LABEL org.opencontainers.image.source="https://github.com/rouing/doorking-mcp" \
      org.opencontainers.image.description="Model Context Protocol (MCP) server for DoorKing telephone-entry gates"
WORKDIR /app

# Readable for the runtime user whatever permissions the source folder has (for example a clone made with umask 077).
COPY --chmod=a+rX package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --chmod=a+rX src ./src

USER node

ENV NODE_ENV=production \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8081 \
    DOORKING_API_URL=http://api:8080 \
    DOORKING_ALLOW_WRITES=false \
    DOORKING_ALLOW_PHYSICAL=false

EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.MCP_PORT || 8081) + '/mcp/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "src/http.ts"]
