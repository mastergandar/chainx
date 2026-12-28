# Stage 1: Build React/Vite SPA
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install
COPY web/ ./
RUN npm run build

# Stage 2: Build pure-Go ChainX binary with embedded SPA
FROM golang:1.24-alpine AS go
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web /src/internal/server/dist ./internal/server/dist
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /out/chainx ./cmd/chainx

# Stage 3: Minimal runtime with Xray-core
FROM alpine:3.21
ARG TARGETARCH
RUN apk add --no-cache ca-certificates curl unzip tzdata
WORKDIR /opt/chainx
RUN XRAY_ARCH=$(if [ "$TARGETARCH" = "arm64" ]; then echo "arm64-v8a"; else echo "64"; fi) \
  && mkdir -p /opt/chainx/bin /opt/chainx/data \
  && curl -fsSL "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${XRAY_ARCH}.zip" -o /tmp/xray.zip \
  && unzip -qo /tmp/xray.zip xray geoip.dat geosite.dat -d /opt/chainx/bin \
  && chmod +x /opt/chainx/bin/xray \
  && rm -f /tmp/xray.zip
COPY --from=go /out/chainx /opt/chainx/bin/chainx
ENV CHAINX_DATA_DIR=/opt/chainx/data \
    CHAINX_XRAY_BIN=/opt/chainx/bin/xray \
    CHAINX_LISTEN=0.0.0.0 \
    CHAINX_PORT=48080 \
    CHAINX_XRAY_API_PORT=40999
EXPOSE 48080
CMD ["/opt/chainx/bin/chainx"]
