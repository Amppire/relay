# Build stage
FROM golang:1.27.1-alpine AS builder

WORKDIR /app

# Install build dependencies
RUN apk add --no-cache git ca-certificates tzdata

# Cache go modules
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build single static binary
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /relay ./cmd/relay
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o /relayctl ./cmd/relayctl

# Final runtime stage: scratch/unprivileged
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S relay && adduser -S relay -G relay

WORKDIR /home/relay

COPY --from=builder /relay /usr/local/bin/relay
COPY --from=builder /relayctl /usr/local/bin/relayctl

# Data directory for SQLite & local storage
RUN mkdir -p /home/relay/data && chown -R relay:relay /home/relay

USER relay

EXPOSE 8080

ENTRYPOINT ["relay"]
CMD ["-port=8080", "-db=/home/relay/data/relay.db"]
