# syntax=docker/dockerfile:1

# vpn-server has no runtime dependencies: Node runs the TypeScript sources directly.
FROM ghcr.io/openasy/base-agent:0.1.0
RUN apt-get update \
  && apt-get install -y --no-install-recommends openvpn iptables \
  && rm -rf /var/lib/apt/lists/*
COPY package.json ./
COPY agent ./agent
ENV VPN_STATE_DIR=/var/lib/openasy-vpn
# 1194/udp by default; set OPENVPN_PROTO and OPENVPN_PORT for others, such as tcp/443.
EXPOSE 1194/udp 443/tcp 9100
# OpenVPN needs root, NET_ADMIN and /dev/net/tun to create the tunnel; see compose.yaml in vpn.
