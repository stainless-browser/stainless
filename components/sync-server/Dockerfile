# Build it from the root of the repository. compose.yaml does that.
FROM rust:1.99.1-slim-trixie AS build
WORKDIR /source
COPY . .
RUN cargo build --locked --release --package stainless-sync-server \
    && strip target/release/stainless-sync-server \
    && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /source/target/release/stainless-sync-server /usr/local/bin/
COPY --from=build /source/LICENSE /
COPY --from=build --chown=nonroot:nonroot /data /data
ENV STAINLESS_SYNC_DATABASE=/data/sync.db STAINLESS_SYNC_LISTEN=0.0.0.0:8480 \
    STAINLESS_SYNC_DASHBOARD_LISTEN=0.0.0.0:8481
VOLUME /data
EXPOSE 8480 8481
ENTRYPOINT ["stainless-sync-server"]
CMD ["serve"]
