FROM ubuntu:26.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    iproute2 \
    iptables \
    iputils-ping \
    nftables \
    procps \
    python3 \
    && rm -rf /var/lib/apt/lists/*

FROM runtime AS simulator
COPY python/ /usr/local/share/mesh-sim/
ENV PYTHONPATH=/usr/local/share/mesh-sim

COPY .bin/mesh-node /usr/local/bin/mesh-node
COPY .bin/mesh-relay /usr/local/bin/mesh-relay
COPY scripts/router.sh /usr/local/share/mesh-sim/router.sh
COPY scripts/relay.sh /usr/local/share/mesh-sim/relay.sh
COPY scripts/wan_impair.py /usr/local/share/mesh-sim/wan_impair.py

RUN chmod +x \
    /usr/local/bin/mesh-node \
    /usr/local/bin/mesh-relay \
    /usr/local/share/mesh-sim/router.sh \
    /usr/local/share/mesh-sim/relay.sh \
    /usr/local/share/mesh-sim/wan_impair.py

WORKDIR /state
