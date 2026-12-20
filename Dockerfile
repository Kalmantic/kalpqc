# Distroless runtime. Build the static binary first:
# cargo build --release -p kalpqc --target x86_64-unknown-linux-musl
FROM gcr.io/distroless/static-debian12:nonroot

COPY target/x86_64-unknown-linux-musl/release/kalpqc /kalpqc
USER nonroot
ENTRYPOINT ["/kalpqc"]
CMD ["--help"]
