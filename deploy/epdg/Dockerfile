# The EasyCore ePDG, built from this repository (build context: the repository root; install.sh builds it).
FROM golang:1.26-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang llvm libbpf-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
ARG VERSION=dev
# bin/ is left out of the context (.dockerignore), so the upstream prebuilt binary is never used.
RUN make build VERSION=${VERSION} GOCACHE=/tmp/gocache GOMODCACHE=/tmp/gomod && rm -rf /tmp/gocache /tmp/gomod
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates procps && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/bin/epdg /opt/vectorcore/epdg/bin/epdg
ENTRYPOINT ["/opt/vectorcore/epdg/bin/epdg", "-c", "/etc/vectorcore/epdg/epdg.yaml"]
