FROM node:24-trixie-slim AS base
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /app
FROM base AS builder
ENV SCARF_ANALYTICS=false
COPY package*.json ./
COPY gateway/package.json gateway/
COPY protected-app/package.json protected-app/
COPY frontend/package.json frontend/
COPY security-service/package.json security-service/
RUN npm ci --no-audit --no-fund
COPY prisma/ prisma/
RUN npx prisma generate --config prisma/store/prisma.config.js \
  && npm prune --omit=dev --no-audit --no-fund
FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ca-certificates libstdc++6 \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd -g 1000 node && useradd -m -u 1000 -g node node
COPY --from=base /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/node_modules node_modules
COPY --from=builder /app/prisma prisma
COPY scripts/service-entry.sh /usr/local/bin/cloudshield-entry
COPY protected-app/ protected-app/
COPY security-service/ security-service/
USER node
EXPOSE 8081
ENTRYPOINT ["sh", "/usr/local/bin/cloudshield-entry", "store"]
CMD ["node", "protected-app/src/index.js"]
