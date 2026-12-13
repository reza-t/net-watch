# syntax=docker/dockerfile:1

FROM golang:1.21-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/netwatch ./cmd/netwatch

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S netwatch \
    && adduser -u 10001 -S -G netwatch -H netwatch \
    && mkdir -p /data \
    && chown -R netwatch:netwatch /data

WORKDIR /app
COPY --from=builder /out/netwatch /usr/local/bin/netwatch

ENV BIND_ADDR=0.0.0.0:8080 \
    DB_PATH=/data/netwatch.db \
    LOG_FORMAT=json

VOLUME ["/data"]
EXPOSE 8080

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/netwatch"]
