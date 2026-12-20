FROM python:3.12-slim

# openssl is used only to read the certificate chain the server already presents.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 kalqscan

WORKDIR /opt/kalqscan
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY kalqscan ./kalqscan
RUN pip install --no-cache-dir .

USER kalqscan
WORKDIR /work
ENTRYPOINT ["kalqscan"]
CMD ["--help"]
