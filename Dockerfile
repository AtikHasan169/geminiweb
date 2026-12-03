# geminiweb — Gemini Gateway (Railway only)
FROM node:22-slim

WORKDIR /app

# Install all dependencies (runtime: MongoDB driver for e-Passport state;
# dev: Vite/React/Tailwind to build the studio UI), build the UI into
# dist/, then prune dev dependencies so the runtime image stays slim.
# package*.json also picks up package-lock.json when one exists.
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY ui ./ui
RUN npm run build:ui && npm prune --omit=dev --no-audit --no-fund
COPY server.mjs ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts

# The Go backend verifies Google's TLS certificate against the system CA
# bundle, and node:22-slim ships without one — without it every check of
# a cookie fails with "x509: certificate signed by unknown authority".
# (Node itself bundles Mozilla roots, so the download below works either
# way; the Go binary does not.) sqlite3 provides the online-backup
# capture of the live backend DB for the MongoDB snapshot.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates sqlite3 && rm -rf /var/lib/apt/lists/*

# Download + SHA-256-verify the gemini-web2api-go backend binary at build time.
RUN node scripts/download-binary.mjs

# Runtime data (config/secrets, backend DB, usage counters) lives in the
# ephemeral container filesystem: MongoDB is the durable store. At cold
# start the backend DB snapshot (rotated cookie pool) is downloaded from
# MongoDB into this dir before the backend spawns, and rotations upload
# back in the background — no Railway Volume needed. The binary itself
# stays in the image layer where the build downloaded it.
ENV GEMINIWEB_DATA_DIR=/tmp/geminiweb-data
ENV GEMINIWEB_BINARY_PATH=/app/data/bin/gemini-web2api-go
ENV NODE_ENV=production

EXPOSE 8080
CMD ["node", "server.mjs"]
