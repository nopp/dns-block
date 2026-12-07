# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/dns-block .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/dns-block /usr/local/bin/dns-block

ENV DNS_BLOCK_HTTP_ADDR=:80 \
    DNS_BLOCK_DNS_ADDR=:53 \
    DNS_BLOCK_WEBHOOK_ADDR=:8888 \
    DNS_BLOCK_DATA_DIR=/app/data

EXPOSE 53/udp 53/tcp 80/tcp 8888/tcp
VOLUME ["/app/data"]

ENTRYPOINT ["/usr/local/bin/dns-block"]
