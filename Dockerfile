FROM docker.io/library/rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/ci-status-relay /usr/local/bin/
EXPOSE 9774
ENTRYPOINT ["ci-status-relay"]
CMD ["--keys", "/run/secrets/keys.txt", "serve", "--listen", "0.0.0.0:9774"]
