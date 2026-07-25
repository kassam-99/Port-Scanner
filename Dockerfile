# PortScanner - reproducible dependency image.
#
# NOTE: This image is for reproducible dependencies, NOT for isolation.
# The scanner's raw-packet scans (SYN/ACK/Window/FIN/Xmas/NULL), ARP host
# discovery and OS detection use scapy raw sockets, which require host
# networking plus NET_RAW/NET_ADMIN capabilities. See README "Running with
# Docker" for the required `docker run` flags.
FROM python:3.12-slim

# System packages:
#   libpcap0.8       - libpcap runtime, used by scapy for raw send/receive
#   iproute2         - `ip` command, used by scapy for route/interface lookups
#   iputils-ping     - ping utility used for host reachability checks
#   net-tools        - legacy net utilities (ifconfig/netstat) some scapy paths use
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        iproute2 \
        iputils-ping \
        net-tools \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install Python dependencies first for better layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application source.
COPY PortScanner.py ReportGenerator.py ./

# Reports (CSV/TXT/JSON) are written to the working directory at runtime.
# Mount a volume here to persist them on the host (see docker-compose.yml).
VOLUME ["/app/reports"]

# Raw-socket scans require root effective capabilities; because this image is
# run with --net=host and explicit caps (NET_RAW/NET_ADMIN) and is meant for
# reproducible deps rather than isolation, the process runs as root so scapy
# raw sockets work. The `connect` scan type also works without any privileges.
ENTRYPOINT ["python3", "PortScanner.py"]
