# The images of rsim:
#   rsim          rsim-api, rsim-inventory and rsim
#   rsim-collect  the collector, with the replies of the demo estate in
#                 /usr/share/rsim/demo and of the global demo estate in
#                 /usr/share/rsim/demo-global for
#                 `rsim-collect --data /data seed --demo /usr/share/rsim/demo --if-empty`
# Build one with `podman build --target rsim -t rsim .` or through compose.yaml.
# Behind a proxy that signs TLS with its own CA, add `--secret id=ca,src=<CA PEM file>`:
# cargo then trusts that CA and the public roots of the image.

# The browser UI, which rsim-api embeds at build time.
FROM docker.io/library/node:24.24.0-trixie-slim@sha256:fc3d17e5f2086c620cceb5410af6a7b1e44e6e3079865fbd991101784c896fe6 AS ui
WORKDIR /src/ui
COPY ui/.npmrc ui/package.json ui/package-lock.json ./
RUN npm ci
COPY Cargo.toml /src/
COPY ui/ ./
RUN npm run build

FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS rust
WORKDIR /src

# Cargo resolves the declared benches and examples even for a binary build.
# Keep their paths and prepare an empty workspace with the same targets.
FROM rust AS sources
COPY crates/ crates/
RUN set -eu; \
    mkdir /recipe; \
    cp --parents crates/*/Cargo.toml /recipe; \
    find crates -type f \( -path 'crates/*/benches/*' -o -path 'crates/*/examples/*' \) \
        -exec truncate -s 0 {} +; \
    for file in crates/*/build.rs crates/*/src/lib.rs crates/*/src/main.rs \
            crates/*/src/bin/*.rs crates/*/src/bin/*/main.rs \
            crates/*/benches/*.rs crates/*/benches/*/main.rs \
            crates/*/examples/*.rs crates/*/examples/*/main.rs; do \
        [ -f "$file" ] || continue; \
        mkdir -p "/recipe/${file%/*}"; \
        case "$file" in \
            */src/lib.rs) touch "/recipe/$file" ;; \
            *) echo 'fn main() {}' > "/recipe/$file" ;; \
        esac; \
    done

# Cache the registry and compiled external crates in an exportable layer.
# Clean all workspace artifacts so no empty target can reach the images.
FROM rust AS dependencies
COPY Cargo.toml Cargo.lock ./
COPY --from=sources /recipe/ ./
ENV PRODUCTS="-p rsim-api -p rsim-cli -p rsim-inventory -p rsim-collect --bin rsim-api --bin rsim --bin rsim-inventory --bin rsim-collect"
RUN --mount=type=secret,id=ca,target=/run/secrets/ca,required=false \
    --mount=type=tmpfs,target=/run/build-ca \
    set -eu; \
    if [ -s /run/secrets/ca ]; then \
        export CARGO_HTTP_CAINFO=/run/build-ca/ca.pem; \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/ca > "$CARGO_HTTP_CAINFO"; \
    fi; \
    cargo build --release --locked $PRODUCTS; \
    cargo clean --release --workspace --frozen

FROM dependencies AS build
COPY --from=sources /src/crates/ crates/
COPY --from=ui /src/ui/dist ui/dist
ENV RSIM_UI_REQUIRED=1
RUN cargo build --release --frozen $PRODUCTS \
    && mkdir -p /out/bin /out/data \
    && cp target/release/rsim-api target/release/rsim target/release/rsim-inventory \
          target/release/rsim-collect /out/bin/ \
    && cargo clean --release --workspace --frozen

# The runtime: the C runtime library only, as the user nonroot (65532).
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
VOLUME /data

FROM runtime AS rsim-collect
COPY --from=build /out/bin/rsim-collect /usr/local/bin/
COPY demos/enterprise/ /usr/share/rsim/demo/
COPY demos/global/ /usr/share/rsim/demo-global/
ENTRYPOINT ["/usr/local/bin/rsim-collect"]
CMD ["--env", "/run/rsim/collect.env", "--data", "/data", "run", "--repeat"]

FROM runtime AS rsim
COPY --from=build /out/bin/rsim-api /out/bin/rsim-inventory /out/bin/rsim /usr/local/bin/
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/rsim-api"]
CMD ["--listen", "0.0.0.0:8787", "--store", "/data"]
