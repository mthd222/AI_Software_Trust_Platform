# Preflight — production image (multi-stage, non-root, standalone Next.js)
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM node:22-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    DATA_DIR=/app/data

RUN addgroup -S preflight && adduser -S preflight -G preflight \
    && mkdir -p /app/data && chown preflight:preflight /app/data

COPY --from=builder --chown=preflight:preflight /app/.next/standalone ./
COPY --from=builder --chown=preflight:preflight /app/.next/static ./.next/static
# bundled demo project used by the "scan the sample" feature
COPY --from=builder --chown=preflight:preflight /app/samples ./samples

USER preflight
EXPOSE 3000
CMD ["node", "server.js"]
