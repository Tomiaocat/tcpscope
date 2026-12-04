FROM golang:1-alpine AS build
WORKDIR /src
COPY . .
RUN go test ./... && CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/tcpscope .

FROM alpine:3
RUN adduser -D -u 1000 app && mkdir /home/app/data && chown app:app /home/app/data
COPY --from=build /out/tcpscope /usr/local/bin/tcpscope
COPY --chmod=0755 hf-start.sh /usr/local/bin/hf-start
USER 1000:1000
EXPOSE 7860
ENTRYPOINT ["/usr/local/bin/hf-start"]
