# Build a single role by target. Enumerate release outputs in deploy/release/targets.json.
# A site supplies the public verification anchor and role-specific files at launch.
# The browser UI, which rsim-api embeds at build time.
FROM docker.io/library/node:24.23.0-trixie-slim@sha256:83079001d4ca6bf276035aa1c7b819b9542fc87a858a4fdc52ccc014bbf92143 AS ui
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
COPY crates/rsim-api/installed.openapi.json /src/crates/rsim-api/
COPY crates/rsim-contract/src/registry/policy/bindings.rs /src/crates/rsim-contract/src/registry/policy/
RUN npm run build

# The release binaries.
FROM docker.io/library/rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY ui/ ui/
COPY --from=ui /src/ui/dist ui/dist
ENV RSIM_UI_REQUIRED=1
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    --mount=type=secret,id=ca,target=/run/secrets/ca,required=false \
    if [ -s /run/secrets/ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/ca > /tmp/ca.pem \
        && export CARGO_HTTP_CAINFO=/tmp/ca.pem; \
    fi \
    && cargo build --release --locked \
        -p rsim-api -p rsim-inventory -p rsim-store -p rsim-collect -p rsim-client -p rsim-tui -p rsim-convert \
        --bin rsim-convert \
        --bin rsim-pilot \
        --bin rsim-installed-collector \
        --bin rsim-demo-seed \
        --bin rsim-sync \
        --bin rsim-webhook \
        --bin rsim-grant-admin \
        --bin rsim-install-schema \
        --bin rsim-backup \
        --bin rsim-audit \
        --bin rsim-rotation \
        --bin rsim-prune \
        --bin rsim-key-release \
        --bin rsim-restore \
        --bin rsim-verify-api \
        --bin rsim-verifier \
        --bin rsim-stage \
        --bin rsim-pilot-api \
        --bin rsim-remote \
        --bin rsim-mcp-remote \
        --bin rsim-tui \
        --bin rsim-supervisor \
        --bin rsim-pilot-relay \
        --bin rsim-authority \
        --bin rsim-recovery-witness \
        --bin rsim-recovery-monitor \
        --bin rsim-recovery-operator \
        --bin rsim-provision \
        --bin rsim-receive \
        --bin rsim-recovery-audit \
        --bin rsim-recovery-plan \
        --bin rsim-table-decoder \
        --bin rsim-approve-access \
        --bin rsim-approve-conversion \
        --bin rsim-recovery-station \
    && mkdir -p /out/bin \
    && cd target/release \
    && cp rsim-convert \
          rsim-pilot \
          rsim-installed-collector \
          rsim-demo-seed \
          rsim-sync \
          rsim-webhook \
          rsim-grant-admin \
          rsim-install-schema \
          rsim-backup \
          rsim-audit \
          rsim-rotation \
          rsim-prune \
          rsim-key-release \
          rsim-restore \
          rsim-verify-api \
          rsim-verifier \
          rsim-stage \
          rsim-pilot-api \
          rsim-remote \
          rsim-mcp-remote \
          rsim-tui \
          rsim-supervisor \
          rsim-pilot-relay \
          rsim-authority \
          rsim-recovery-witness \
          rsim-recovery-monitor \
          rsim-recovery-operator \
          rsim-provision \
          rsim-receive \
          rsim-recovery-audit \
          rsim-recovery-plan \
          rsim-table-decoder \
          rsim-approve-access \
          rsim-approve-conversion \
          rsim-recovery-station \
          /out/bin/

FROM scratch AS rsim-clients
COPY --from=build --chmod=0555 /out/bin/rsim-remote /rsim
COPY --from=build --chmod=0555 /out/bin/rsim-mcp-remote /rsim-mcp
COPY --from=build --chmod=0555 /out/bin/rsim-tui /rsim-tui

FROM scratch AS rsim-host-tools
COPY --from=build --chmod=0555 /out/bin/rsim-supervisor /rsim-supervisor
COPY --from=build --chmod=0555 /out/bin/rsim-pilot-relay /rsim-pilot-relay
COPY --from=build --chmod=0555 /out/bin/rsim-authority /rsim-authority
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-witness /rsim-recovery-witness
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-monitor /rsim-recovery-monitor
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-operator /rsim-recovery-operator
COPY --from=build --chmod=0555 /out/bin/rsim-provision /rsim-provision
COPY --from=build --chmod=0555 /out/bin/rsim-receive /rsim-receive
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-audit /rsim-recovery-audit
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-plan /rsim-recovery-plan
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /rsim-table-decoder

FROM scratch AS rsim-owner-tools
COPY --from=build --chmod=0555 /out/bin/rsim-approve-conversion /rsim-approve-conversion
COPY --from=build --chmod=0555 /out/bin/rsim-approve-access /rsim-approve-access
COPY --from=build --chmod=0555 /out/bin/rsim-recovery-station /rsim-recovery-station

# Copy the database filesystem without inheriting the entrypoint, environment
# or implicit writable data volume. No initialization script runs at startup.
FROM docker.io/library/postgres:17.12-trixie@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9 AS pg-root
FROM pg-root AS pg-libs
RUN set -eu; mkdir -p /out/lib; \
    ldd /usr/lib/postgresql/17/bin/pg_dump /usr/lib/postgresql/17/bin/pg_restore > /tmp/linked; \
    ! grep -q "not found" /tmp/linked; \
    awk '$2 == "=>" && $3 ~ /^\// {print $3}' /tmp/linked | sort -u | \
        xargs -r cp -L -t /out/lib/; \
    test -f /out/lib/libpq.so.5

FROM scratch AS database
COPY --from=pg-root / /

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS runtime
COPY --from=build --chmod=0555 /out/bin/rsim-pilot /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/rsim-pilot"]

FROM runtime AS archive
COPY --from=pg-libs /out/lib/ /usr/lib/x86_64-linux-gnu/

FROM runtime AS rsim-collect
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-installed-collector /usr/local/libexec/rsim/collector
USER 65532:65532
CMD ["run","--role","collector","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-demo-seed
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-demo-seed /usr/local/libexec/rsim/demo-seed
USER 65528:65532
CMD ["run","--role","demo-seed","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-git
COPY --from=build --chmod=0555 /out/bin/rsim-sync /usr/local/libexec/rsim/git
USER 65521:65521
CMD ["run","--role","git","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-webhook
COPY --from=build --chmod=0555 /out/bin/rsim-webhook /usr/local/libexec/rsim/webhook
USER 65520:65520
CMD ["run","--role","webhook","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-grant-admin
COPY --from=build --chmod=0555 /out/bin/rsim-grant-admin /usr/local/libexec/rsim/grant-admin
USER 65523:65523
CMD ["run","--role","grant-admin","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-migrator
COPY --from=build --chmod=0555 /out/bin/rsim-install-schema /usr/local/bin/rsim-migrate
USER 65522:65522
CMD ["run","--role","migrator","--profile","/etc/rsim/profile.json"]

FROM archive AS rsim-backup
COPY --from=pg-root /usr/lib/postgresql/17/bin/pg_dump /usr/lib/postgresql/17/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-backup /usr/local/libexec/rsim/backup
USER 65519:65532
CMD ["run","--role","backup","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-audit
COPY --from=build --chmod=0555 /out/bin/rsim-audit /usr/local/libexec/rsim/audit
USER 65518:65518
CMD ["run","--role","audit","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-rotation
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-rotation /usr/local/libexec/rsim/rotation
USER 65530:65532
CMD ["run","--role","rotation","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-prune
COPY --from=build --chmod=0555 /out/bin/rsim-prune /usr/local/libexec/rsim/prune
USER 65529:65532
CMD ["run","--role","prune","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-key-release
COPY --from=build --chmod=0555 /out/bin/rsim-key-release /usr/local/libexec/rsim/key-release
USER 65517:65517
CMD ["run","--role","key-release","--profile","/etc/rsim/profile.json"]

FROM archive AS rsim-restore
COPY --from=pg-root /usr/lib/postgresql/17/bin/pg_restore /usr/lib/postgresql/17/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-restore /usr/local/libexec/rsim/restore
USER 65527:65532
CMD ["run","--role","restore","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-verify-api
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-verify-api /usr/local/libexec/rsim/verify-api
USER 65525:65532
CMD ["run","--role","verify-api","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-verifier
COPY --from=build --chmod=0555 /out/bin/rsim-verifier /usr/local/libexec/rsim/verifier
USER 65524:65524
CMD ["run","--role","verifier","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-stage
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-stage /usr/local/libexec/rsim/stage
USER 65532:65532
CMD ["run","--role","stage","--profile","/etc/rsim/profile.json"]

FROM database AS rsim-postgres
COPY --from=build --chmod=0555 /out/bin/rsim-pilot /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/rsim-pilot"]
USER 999:999
CMD ["run","--role","postgres","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim-converter
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-convert /usr/local/libexec/rsim/converter
USER 65526:65532
CMD ["run","--role","converter","--profile","/etc/rsim/profile.json"]

FROM runtime AS rsim
COPY --from=build --chmod=0555 /out/bin/rsim-table-decoder /usr/local/bin/
COPY --from=build --chmod=0555 /out/bin/rsim-pilot-api /usr/local/libexec/rsim/api
USER 65531:65532
CMD ["run","--role","api","--profile","/etc/rsim/profile.json"]
