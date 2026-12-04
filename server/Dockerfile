FROM golang:1.25 AS build
WORKDIR /src
COPY server/ server/
COPY docs/index.html server/web/index.html
WORKDIR /src/server
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cbom-server .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cbom-server /cbom-server
EXPOSE 10000
ENTRYPOINT ["/cbom-server"]
