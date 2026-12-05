# hasr engine image. Used by Cloudflare Containers (`hasr serve`) and by
# institutions directly:  docker run --rm -v "$PWD/out:/out" ghcr.io/mohaxad/hasr scan example.com --out /out
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux TARGETARCH=amd64 VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY rules ./rules
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /hasr ./cmd/hasr && mkdir /out

# distroless static: CA certificates, tzdata, uid 65532, no shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /hasr /usr/local/bin/hasr
COPY --from=build --chown=65532:65532 /out /out
WORKDIR /out
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hasr"]
CMD ["serve"]
