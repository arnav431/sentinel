FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm

ENV DEBIAN_FRONTEND=noninteractive

# Avoid the interactive Wireshark/dumpcap package prompt during image creation.
RUN echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections \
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
        smbclient \
        tshark \
    && (setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap || true) \
    && rm -rf /var/lib/apt/lists/*

ENV DEBIAN_FRONTEND=
