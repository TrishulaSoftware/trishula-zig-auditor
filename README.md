# Trishula Zig AST & CRC32 WAL Auditor

**Single-binary, zero-egress pre-commit verification engine written in Zig 0.13.0. Audits IEEE-754 float determinism, leaked credentials, XSS/CORS/shim hazards, and CRC32 Write-Ahead Log (`TRW1`) frames in `<5ms`.**

[![CI Verify](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/ci-verify.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/ci-verify.yml)
[![Cross-OS Matrix](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/cross-os-matrix.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/cross-os-matrix.yml)
[![CodeQL](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/codeql.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/codeql.yml)
[![Bandit SAST](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/bandit-sast.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/bandit-sast.yml)
[![Docker GHCR](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/docker-ghcr.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-zig-auditor/actions/workflows/docker-ghcr.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)


---

## Core Capabilities

1. **Sub-5ms Pre-Commit Source & Invariant Scanner (`scan`)**:
   - `RULE_ZIG_FAST_MATH`: Rejects `@setFloatMode(.optimized)` to preserve bit-exact IEEE-754 SIMD determinism.
   - `RULE_CREDENTIAL_LEAK`: Detects PEM private keys, AWS `AKIA...`, GitHub `ghp_` / `github_pat_`, Slack `xoxb-` / `xoxp-`, and Anthropic `sk-ant-api03-` keys.
   - `RULE_CORS_WILDCARD`: Blocks `Access-Control-Allow-Origin: *` on localhost bridges.
   - `RULE_UNSAFE_DOM_XSS` & `RULE_TABNABBING_REL`: Enforces `replaceChildren()` + `textContent` and `rel="noopener noreferrer"`.
   - `RULE_BARE_PYTHON_SHIM` & `RULE_NON_ATOMIC_WRITE`: Rejects bare `"python"` in `mcp_config.json` and non-atomic state writes.
2. **Framed CRC32 WAL Verifier & Torn-Write Healer (`wal [--heal]`)**:
   - Validates 20-byte `TRW1` headers, payload bounds, trailing `0x0A` frame delimiters, and IEEE CRC32 checksums.
   - With `--heal`, atomically truncates uncommitted crash tails and flushes buffers while emitting rolling `CRC32` and `SHA-256` state replay digests.

See [docs/AST_WAL_AUDITOR_SPEC.md](docs/AST_WAL_AUDITOR_SPEC.md) for the complete binary specification.

---

## Quick Start

```bash
# Build native zero-dependency executable (Zig 0.13.0)
zig build-exe src/trishula_ast_wal_auditor.zig -O ReleaseFast

# 1. Audit source tree
./trishula_ast_wal_auditor scan ./src

# 2. Verify or heal a framed CRC32 Write-Ahead Log
./trishula_ast_wal_auditor wal --heal ./events.wal
```

---

## Architect

**Cliff Finneyfrock** — MIT License
