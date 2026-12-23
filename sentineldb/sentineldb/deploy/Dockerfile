FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=build /src/target/release/sentineldb /usr/local/bin/
RUN useradd -r sentinel && mkdir /data && chown sentinel /data
USER sentinel
VOLUME /data
EXPOSE 6380
ENTRYPOINT ["sentineldb", "--data", "/data"]
CMD ["serve", "0.0.0.0:6380"]
