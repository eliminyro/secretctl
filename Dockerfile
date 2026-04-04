FROM golang:1.25-alpine AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /secretctl -ldflags="-s -w" .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /secretctl /usr/local/bin/secretctl
RUN mkdir -p /data
VOLUME /data
EXPOSE 8400
ENTRYPOINT ["secretctl"]
CMD ["serve", "--dsn", "/data/secretctl.db"]
