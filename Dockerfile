# syntax=docker/dockerfile:1.7
FROM rust:1.96.0-slim-bookworm@sha256:4732ca96fd086cb9be682050c3f0176288eebaac2b80aa2bcefccfaf198e1950 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src src
RUN cargo build --release --locked \
	&& install -d -m 0700 /out/state

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /src/target/release/matrix-mail-bridge /usr/local/bin/
COPY --from=build --chown=65532:65532 /out/state /state
USER 65532:65532
EXPOSE 29330
ENTRYPOINT ["matrix-mail-bridge"]
