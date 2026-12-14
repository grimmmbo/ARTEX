# syntax=docker/dockerfile:1
#
# Gate-conforming ARTEX engine, built from this checkout (never a prebuilt
# image). Same pinned builder images and build path as the repository's own
# Dockerfile, but the runtime stage carries NO recon toolbox (nmap, hydra,
# nuclei, bbot, playwright, node, python): the shell/file/web tools are removed
# in the engine (see agent/toolpolicy.go), and the gate is the only way to act,
# so there is nothing for those binaries to serve.
#
# Build context is the repository root:
#   docker build -f gate/Dockerfile -t artex-gate:local .

FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
ARG TARGETOS
ARG TARGETARCH
RUN ARTEX_SKIP_FRONTEND=1 ARTEX_SKIP_NPM_CI=1 ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" ARTEX_REVISION="${ARTEX_REVISION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ARG ARTEX_VERSION=dev
ARG ARTEX_REVISION=
LABEL org.opencontainers.image.title="ARTEX (gate profile)" \
      org.opencontainers.image.version="${ARTEX_VERSION}" \
      org.opencontainers.image.revision="${ARTEX_REVISION}" \
      org.opencontainers.image.licenses="AGPL-3.0"
# bash and procps: start.sh is a /bin/sh script, the engine's isolation
# self-test inspects /proc. ca-certificates: TLS to the LLM endpoint.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates procps \
    && rm -rf /var/lib/apt/lists/*
# Entry for the agent executor uid (the engine's default -exec-uid/-exec-gid).
RUN groupadd --gid 10001 artex-exec \
    && useradd --uid 10001 --gid 10001 --no-create-home \
       --home-dir /app/data/exec-home --shell /usr/sbin/nologin artex-exec
WORKDIR /app
COPY --from=build /out/artex /app/artex
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh && mkdir -p -m 0700 /app/keys \
    && chmod 0711 /root \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
COPY skills/ /app/skills/
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
