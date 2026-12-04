# Stage 1: Build single static Go binary
FROM golang:1.27-alpine AS builder

WORKDIR /app
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/ ./web/

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/go-fileshare ./cmd/server

# Stage 2: Minimal non-root runtime image
FROM alpine:3.21

RUN adduser -D -H -u 10001 appuser && \
    mkdir -p /var/lib/go-fileshare && \
    chown 10001:10001 /var/lib/go-fileshare

COPY --from=builder /out/go-fileshare /usr/local/bin/go-fileshare

USER 10001:10001
ENV PORT=8080 \
    STORAGE_DIR=/var/lib/go-fileshare \
    MAX_UPLOAD_MB=10 \
    FILE_TTL_HOURS=24

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/go-fileshare"]
