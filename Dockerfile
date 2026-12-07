FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY check ./check
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/postcurve-api ./cmd/postcurve-api

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 app && mkdir -p /data && chown app /data
COPY --from=build /out/postcurve-api /usr/local/bin/postcurve-api
USER app
ENV PORT=8080 DATA_DIR=/data
EXPOSE 8080
CMD ["postcurve-api"]
