FROM node:24-trixie-slim AS builder
WORKDIR /app
COPY package*.json ./
COPY gateway/package.json gateway/
COPY protected-app/package.json protected-app/
COPY frontend/package.json frontend/
COPY security-service/package.json security-service/
RUN npm ci --workspace frontend --include-workspace-root=false --no-audit --no-fund
COPY frontend/ frontend/
RUN npm run build -w frontend
FROM caddy:2.11-alpine
RUN apk upgrade --no-cache
COPY --from=builder /app/frontend/dist /srv
COPY frontend/Caddyfile /etc/caddy/Caddyfile
EXPOSE 80 443
HEALTHCHECK --interval=15s --timeout=3s CMD wget -q --spider http://127.0.0.1:2016/alive || exit 1
