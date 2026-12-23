FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y --no-install-recommends ca-certificates curl gpg dbus socat iproute2 procps nftables && \
    curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg -o /tmp/cloudflare-key.asc && \
    gpg --dearmor -o /usr/share/keyrings/cloudflare-warp.gpg /tmp/cloudflare-key.asc && \
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/cloudflare-warp.gpg] https://pkg.cloudflareclient.com/ noble main" > /etc/apt/sources.list.d/cloudflare-client.list && \
    apt-get update -o APT::Update::Error-Mode=any -qq && apt-get install -y --no-install-recommends cloudflare-warp && \
    apt-get clean
