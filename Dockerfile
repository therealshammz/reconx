# ReconX Docker Image
# Build: docker build -t reconx:2.0 .
# Run:   docker run --rm -v $(pwd)/output:/output reconx:2.0 --target 192.168.1.0/24

FROM golang:1.25-alpine AS builder
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod ./
RUN if [ -f go.sum ]; then go mod download; fi
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /reconx ./cmd/reconx/
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /reconx-gui ./cmd/reconx-gui/

FROM alpine:3.20
RUN apk add --no-cache nmap nmap-scripts whois bind-tools curl \
    samba-client openssh-client net-snmp-tools openldap-clients
COPY --from=builder /reconx /usr/local/bin/reconx
COPY --from=builder /reconx-gui /usr/local/bin/reconx-gui
WORKDIR /workspace
VOLUME ["/output"]
ENTRYPOINT ["reconx"]
CMD ["--help"]