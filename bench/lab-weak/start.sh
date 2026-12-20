#!/bin/sh
# Serve only RC4 and 3DES. A scanner that still accepts those suites should flag them.
set -eu

OPENSSL=/opt/openssl/bin/openssl
export LD_LIBRARY_PATH=/opt/openssl/lib

# Do not hide certificate errors. A silent failure leaves the endpoint down.
"$OPENSSL" req -x509 -newkey rsa:2048 -keyout /lab/key.pem -out /lab/cert.pem \
  -days 60 -nodes -subj "/CN=tls-weak-cipher" -sha256 \
  -addext "subjectAltName=DNS:tls-weak-cipher"

# Bind IPv4. OpenSSL otherwise listens on IPv6 only, and the lab network is IPv4.
# Restart the listener after each client so one stuck handshake cannot block the next.
while true; do
  "$OPENSSL" s_server -accept 0.0.0.0:443 -cert /lab/cert.pem -key /lab/key.pem \
    -www -quiet -tls1_2 -cipher "RC4-SHA:DES-CBC3-SHA" || true
  sleep 0.2
done
