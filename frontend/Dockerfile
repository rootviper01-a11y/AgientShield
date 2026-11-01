FROM node:20-alpine AS base
RUN corepack enable && corepack prepare pnpm@9.15.5 --activate

WORKDIR /app

# Dependency layer (cached unless package.json changes)
FROM base AS deps
COPY package.json pnpm-lock.yaml* ./
RUN pnpm install --frozen-lockfile

# Build layer
FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm build

# Production runtime
FROM node:20-alpine AS runner
RUN corepack enable && corepack prepare pnpm@9.15.5 --activate

WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system agentshield && adduser --system --ingroup agentshield agentshield

COPY --from=builder --chown=agentshield:agentshield /app/.next/standalone ./
COPY --from=builder --chown=agentshield:agentshield /app/.next/static ./.next/static
COPY --from=builder --chown=agentshield:agentshield /app/public ./public

USER agentshield
EXPOSE 3000

CMD ["node", "server.js"]

