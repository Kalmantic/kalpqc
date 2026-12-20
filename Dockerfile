FROM python:3.12-slim

# openssl is used only to read the certificate chain the server already presents.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 kalpqc

WORKDIR /opt/kalpqc
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY kalpqc ./kalpqc
RUN pip install --no-cache-dir .

USER kalpqc
WORKDIR /work
ENTRYPOINT ["kalpqc"]
CMD ["--help"]
