FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm

ENV DEBIAN_FRONTEND=noninteractive

# The upstream image currently carries a Yarn APT source whose rotated signing
# key can break otherwise unrelated apt installs. Sentinel does not need Yarn.
# Also avoid the interactive Wireshark/dumpcap package prompt during creation.
RUN rm -f /etc/apt/sources.list.d/yarn.list \
    && echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        inetutils-ftp \
        iproute2 \
        libcap2-bin \
        nmap \
        openssh-client \
        python3-pip \
        python3-venv \
        smbclient \
        tshark \
    && (setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap || true) \
    && rm -rf /var/lib/apt/lists/*

ENV DEBIAN_FRONTEND=
