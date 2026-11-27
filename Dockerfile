# syntax=docker/dockerfile:1.7
FROM rust:1.93.1-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea AS build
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
