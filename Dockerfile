FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o /threatscanner ./cmd/

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /threatscanner /usr/local/bin/threatscanner
EXPOSE 8090
CMD ["threatscanner"]
