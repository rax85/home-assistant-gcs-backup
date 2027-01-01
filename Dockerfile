FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS tsbuild

WORKDIR /build
COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY src ./src
COPY public ./public
RUN npm run build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS nodebin

FROM ghcr.io/hassio-addons/base:22.0.0@sha256:126144576d12ebb4482d79095dd04065d506a51e35059237d01d6ce76991575b

# Install Node.js runtime deps and su-exec for privilege drop (no npm/npx/corepack)
RUN apk add --no-cache libstdc++ bash su-exec \
 && addgroup -g 10001 -S gcsbackup \
 && adduser -u 10001 -S -D -H -h /data -s /sbin/nologin -G gcsbackup gcsbackup

COPY --from=nodebin /usr/local/bin/node /usr/local/bin/node
COPY --from=tsbuild /build/package.json /app/package.json
COPY --from=tsbuild /build/dist /app/dist
COPY --from=tsbuild /build/public /app/public
COPY gcs_backup/docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod 0755 /docker-entrypoint.sh \
 && chmod -R a+rX /app

# Verify bashio functions exist, non-root node runs, and npm/npx/corepack/node_modules are absent
RUN bash -c 'source /usr/lib/bashio/bashio.sh; \
    for name in $(grep -oE "bashio::[a-z0-9_.]*[a-z0-9_]" /docker-entrypoint.sh | sort -u); do \
      declare -F "$name" > /dev/null || { echo "$name is not in the base image" >&2; exit 1; }; \
    done' \
 && su-exec gcsbackup:gcsbackup /usr/local/bin/node --version \
 && command -v curl >/dev/null \
 && test ! -e /app/node_modules \
 && ! command -v npm && ! command -v npx && ! command -v corepack

ENV SUPERVISOR_TOKEN=""
ARG PACKAGE_VERSION="1.0.0"
ENV APP_VERSION="${PACKAGE_VERSION}"

LABEL \
  io.hass.version="$PACKAGE_VERSION" \
  io.hass.type="addon" \
  io.hass.arch="aarch64|amd64" \
  org.opencontainers.image.source="https://github.com/rax85/home-assistant-gcs-backup"

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD su-exec gcsbackup:gcsbackup curl -fsS "http://127.0.0.1:${INGRESS_PORT:-8099}/api/health" >/dev/null || exit 1

CMD ["/docker-entrypoint.sh"]
