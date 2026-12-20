# Distroless runtime. Build the static binary first:
# cargo build --release -p kalpqc --target x86_64-unknown-linux-musl
# cp target/x86_64-unknown-linux-musl/release/kalpqc dist/kalpqc
FROM gcr.io/distroless/static-debian12:nonroot

COPY dist/kalpqc /kalpqc
USER nonroot
ENTRYPOINT ["/kalpqc"]
CMD ["--help"]
