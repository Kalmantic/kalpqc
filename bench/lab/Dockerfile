FROM debian:trixie-slim

# Lab image only. OpenSSL 3.5 can serve TLS 1.0, SHA-1 certificates, and X25519MLKEM768.
# OpenSSH in this release can offer group1-sha1, ssh-rsa, sntrup761, and mlkem768x25519.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl openssl-provider-legacy openssh-server ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /lab

COPY start.sh /usr/local/bin/start-lab
RUN chmod +x /usr/local/bin/start-lab

EXPOSE 443 22
ENTRYPOINT ["/usr/local/bin/start-lab"]
