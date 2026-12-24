FROM node:24-slim AS builder

WORKDIR /app
COPY package.json package-lock.json tsconfig.json tsconfig.ui.json ./
COPY scripts ./scripts
COPY src ./src
COPY tests/unit ./tests/unit

RUN npm ci --no-audit --no-fund && npm run build

FROM node:24-slim AS runtime

WORKDIR /app
ENV NODE_ENV=production \
    QUERY_DESK_HOST=0.0.0.0 \
    QUERY_DESK_PORT=3410 \
    QUERY_DESK_ALLOW_CONTAINER_BIND=true \
    QUERY_DESK_DB_DIALECT=sqlite \
    QUERY_DESK_SQLITE_PATH=/app/data/demo-portfolio.sqlite \
    QUERY_DESK_STATE_DB_PATH=/app/data/query-desk-state.sqlite \
    QUERY_DESK_BYOK_ENABLED=false \
    QUERY_DESK_ALLOW_HEADER_ROLE_SWITCH=false

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/dist/src ./dist/src

RUN mkdir -p /app/data && chown -R node:node /app
USER node

EXPOSE 3410

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "const p = process.env.QUERY_DESK_PORT || 3410; fetch('http://127.0.0.1:' + p + '/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "--no-warnings", "dist/src/index.js"]
