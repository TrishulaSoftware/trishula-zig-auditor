FROM debian:bookworm-slim AS builder

RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends curl ca-certificates xz-utils && \
    curl -fsSL https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz -o /tmp/zig.tar.xz && \
    tar -xf /tmp/zig.tar.xz -C /opt && \
    rm -rf /tmp/zig.tar.xz /var/lib/apt/lists/*

WORKDIR /build
COPY src/trishula_ast_wal_auditor.zig ./src/trishula_ast_wal_auditor.zig
RUN /opt/zig-linux-x86_64-0.13.0/zig build-exe src/trishula_ast_wal_auditor.zig -O ReleaseFast

FROM python:3.15-slim-bookworm

LABEL org.opencontainers.image.title="Trishula Zig AST & WAL Auditor" \
      org.opencontainers.image.description="Zero-egress sub-50ms Zig pre-commit AST invariant scanner and CRC32 WAL torn-write healer." \
      org.opencontainers.image.url="https://trishulasoftware.github.io" \
      org.opencontainers.image.source="https://github.com/TrishulaSoftware/trishula-zig-auditor" \
      org.opencontainers.image.vendor="Trishula Software" \
      org.opencontainers.image.authors="Cliff Finneyfrock" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
RUN groupadd -r auditor && useradd -r -g auditor auditor

COPY --from=builder /build/trishula_ast_wal_auditor /usr/local/bin/trishula_ast_wal_auditor
COPY zig_auditor_cli.py pyproject.toml README.md LICENSE SECURITY.md ./

RUN pip install --no-cache-dir . && chown -R auditor:auditor /app

USER auditor

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["trishula-zig-auditor", "--version"]

ENTRYPOINT ["trishula_ast_wal_auditor"]
CMD ["scan", "/app/zig_auditor_cli.py"]
