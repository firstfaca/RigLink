FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY internal ./internal
COPY coord ./coord
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/riglink-coord ./coord

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=builder /out/riglink-coord /usr/local/bin/riglink-coord
ENV COORD_LISTEN=:8790
ENV COORD_ENABLE_RELAY=false
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/riglink-coord"]
