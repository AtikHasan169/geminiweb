# geminiweb — Gemini Gateway (Railway only)
FROM node:22-slim

WORKDIR /app

# No runtime dependencies — only the Node standard library is used.
COPY package.json ./
COPY server.mjs ./
COPY src ./src
COPY public ./public
COPY scripts ./scripts

# The Go backend verifies Google's TLS certificate against the system CA
# bundle, and node:22-slim ships without one — without it every check of
# a cookie fails with "x509: certificate signed by unknown authority".
# (Node itself bundles Mozilla roots, so the download below works either
# way; the Go binary does not.)
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*

# Download + SHA-256-verify the gemini-web2api-go backend binary at build time.
RUN node scripts/download-binary.mjs

# Runtime data (binary copy, config/secrets, backend DB, usage counters).
# On Railway, attach a Volume mounted at /data and set GEMINIWEB_DATA_DIR=/data.
ENV GEMINIWEB_DATA_DIR=/data
ENV NODE_ENV=production

EXPOSE 8080
CMD ["node", "server.mjs"]
