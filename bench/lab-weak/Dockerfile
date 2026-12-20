FROM debian:bookworm-slim

# Distro OpenSSL builds omit RC4 and 3DES. This lab image builds OpenSSL 1.1.1
# with those ciphers enabled so the planted weak-cipher endpoint can offer them.
# The binary stays inside the lab container. Scanners do not use it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
RUN wget -q https://www.openssl.org/source/openssl-1.1.1w.tar.gz \
    && tar xf openssl-1.1.1w.tar.gz \
    && cd openssl-1.1.1w \
    && ./config --prefix=/opt/openssl enable-weak-ssl-ciphers enable-rc4 \
    && make -j"$(nproc)" \
    && make install_sw \
    && rm -rf /src

# install_sw does not ship openssl.cnf. Point the lab binary at this minimal file.
COPY openssl.cnf /opt/openssl/ssl/openssl.cnf
ENV OPENSSL_CONF=/opt/openssl/ssl/openssl.cnf
ENV LD_LIBRARY_PATH=/opt/openssl/lib

COPY start.sh /usr/local/bin/start-lab
RUN chmod +x /usr/local/bin/start-lab && mkdir -p /lab

EXPOSE 443
ENTRYPOINT ["/usr/local/bin/start-lab"]
