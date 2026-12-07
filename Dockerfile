FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends iproute2 ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY dist/xdp-guard /usr/local/bin/xdp-guard
RUN chmod +x /usr/local/bin/xdp-guard

ENTRYPOINT ["/usr/local/bin/xdp-guard"]
