# Multi-stage hardened non-root Docker build for SecureAuth Backend
FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json nest-cli.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine AS runner
RUN addgroup -S secureauth && adduser -S secureauth -G secureauth
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3000

COPY --from=builder --chown=secureauth:secureauth /app/node_modules ./node_modules
COPY --from=builder --chown=secureauth:secureauth /app/dist ./dist
COPY --from=builder --chown=secureauth:secureauth /app/src/database/migrations ./migrations

RUN mkdir -p /app/data/backup-blobs && chown -R secureauth:secureauth /app/data
USER secureauth

EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/health | grep -q '"service":"secureauth-backend"' || exit 1

CMD ["node", "dist/main.js"]
