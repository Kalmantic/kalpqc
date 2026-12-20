#!/bin/sh
# Start one planted lab target. The role is the first argument.
# These listeners exist only so scanners can observe known weaknesses.
set -eu

ROLE="${1:-}"
HOST="${ROLE}"
DAYS=60
BITS=2048
SIG="-sha256"
GROUPS=""
PROTO=""
CIPHER=""
CURVE=""

make_rsa_cert() {
  # SHA-1 certificates need the legacy provider on OpenSSL 3.
  openssl req -x509 -newkey "rsa:${BITS}" -keyout /lab/key.pem -out /lab/cert.pem \
    -days "${DAYS}" -nodes -subj "/CN=${HOST}" ${SIG} \
    -addext "subjectAltName=DNS:${HOST}" >/dev/null 2>&1
}

make_ec_cert() {
  openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:${CURVE}" \
    -keyout /lab/key.pem -out /lab/cert.pem -days "${DAYS}" -nodes \
    -subj "/CN=${HOST}" -addext "subjectAltName=DNS:${HOST}" >/dev/null 2>&1
}

start_tls() {
  # Bind IPv4 explicitly. A bare "-accept 443" listens on IPv6 only in this OpenSSL,
  # and other containers on the lab network cannot connect.
  # Restart only if the listener exits. A one-shot accept leaves a gap between clients.
  # shellcheck disable=SC2086
  while true; do
    openssl s_server -accept 0.0.0.0:443 -cert /lab/cert.pem -key /lab/key.pem \
      -www -quiet ${PROTO} ${CIPHER} ${GROUPS} || true
    sleep 0.2
  done
}

start_ssh() {
  # The image already contains default host keys. ssh-keygen refuses to overwrite
  # them without a prompt, so roles that need a specific key remove the old files.
  cat > /etc/ssh/sshd_config <<EOF
Port 22
ListenAddress 0.0.0.0
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PidFile /run/sshd.pid
${SSH_EXTRA}
EOF
  exec /usr/sbin/sshd -D -e
}

case "${ROLE}" in
  tls-rsa1024)
    BITS=1024
    make_rsa_cert
    PROTO="-tls1_2"
    CIPHER="-cipher DEFAULT:@SECLEVEL=0"
    start_tls
    ;;
  tls-rsa2048)
    make_rsa_cert
    PROTO="-tls1_2"
    GROUPS="-groups X25519:P-256"
    start_tls
    ;;
  tls-sha1)
    SIG="-sha1"
    make_rsa_cert
    PROTO="-tls1_2"
    start_tls
    ;;
  tls-legacy)
    make_rsa_cert
    PROTO="-min_protocol TLSv1 -max_protocol TLSv1.1"
    CIPHER="-cipher DEFAULT:@SECLEVEL=0"
    start_tls
    ;;
  tls-weak-cipher)
    # The compose file runs this role from the weak-cipher image.
    echo "tls-weak-cipher must use the lab-weak image" >&2
    exit 1
    ;;
  tls-expiring)
    DAYS=10
    make_rsa_cert
    PROTO="-tls1_2"
    start_tls
    ;;
  tls-p256)
    CURVE=prime256v1
    make_ec_cert
    PROTO="-tls1_2"
    GROUPS="-groups P-256"
    start_tls
    ;;
  tls-hybrid)
    make_rsa_cert
    PROTO="-tls1_3"
    GROUPS="-groups X25519MLKEM768:X25519"
    start_tls
    ;;
  tls-clean)
    DAYS=90
    make_rsa_cert
    PROTO="-min_protocol TLSv1.2"
    CIPHER="-cipher DEFAULT"
    GROUPS="-groups X25519:P-256"
    start_tls
    ;;
  ssh-weak-kex)
    ssh-keygen -A >/dev/null 2>&1 || true
    SSH_EXTRA="KexAlgorithms +diffie-hellman-group1-sha1
HostKeyAlgorithms +ssh-rsa"
    start_ssh
    ;;
  ssh-rsa-hostkey)
    # ssh-rsa host keys are SHA-1 signatures. Keep a modern KEX so the planted
    # weakness is the host key, not the key exchange.
    rm -f /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub \
      /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ecdsa_key.pub \
      /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub
    ssh-keygen -t rsa -b 2048 -f /etc/ssh/ssh_host_rsa_key -N "" -q
    SSH_EXTRA="HostKey /etc/ssh/ssh_host_rsa_key
HostKeyAlgorithms ssh-rsa
KexAlgorithms curve25519-sha256"
    start_ssh
    ;;
  ssh-pq)
    ssh-keygen -A >/dev/null 2>&1 || true
    rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub \
      /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ecdsa_key.pub
    SSH_EXTRA="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
HostKeyAlgorithms ssh-ed25519"
    start_ssh
    ;;
  *)
    echo "unknown lab role: ${ROLE}" >&2
    exit 1
    ;;
esac
