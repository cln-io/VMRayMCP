# syntax=docker/dockerfile:1
# Two stages: build (dev dependencies, tsc) → runtime (production dependencies only, non-root).
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:24-alpine
ARG VMRAY_MCP_VERSION=""
ARG VMRAY_MCP_GIT_SHA=""
ARG VMRAY_MCP_BUILD_DATE=""
ENV NODE_ENV=production \
    VMRAY_MCP_VERSION=${VMRAY_MCP_VERSION} \
    VMRAY_MCP_GIT_SHA=${VMRAY_MCP_GIT_SHA} \
    VMRAY_MCP_BUILD_DATE=${VMRAY_MCP_BUILD_DATE} \
    VMRAY_MCP_DB_PATH=/data/vmraymcp.db \
    PORT=3000
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
# Documentation topics are read at runtime (src/topics.ts resolves ../docs/topics from dist/)
COPY docs/topics ./docs/topics
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:3000/healthz || exit 1
CMD ["node", "dist/index.js"]
