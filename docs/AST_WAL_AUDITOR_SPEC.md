# 🛡️ Deterministic Pre-Commit AST & CRC32 WAL Auditor Specification

**Architect & Principal Investigator:** Cliff Finneyfrock (`cliffy`)  
**Binary Artifact:** `trishula_ast_wal_auditor`  
**Source Implementation:** [src/trishula_ast_wal_auditor.zig](../src/trishula_ast_wal_auditor.zig)  
**Toolchain:** Zig 0.13.0 (`windows-x86_64`, `-O ReleaseFast`, zero external runtime DLLs, zero network egress)

---

## 1. Architectural Objectives

1. **Zero-Egress Pre-Commit Speed (`<50ms`)**: Single native Zig binary executing strictly offline over staged repositories and Write-Ahead Logs (WALs).
2. **Mathematical Replay Guarantees**: Rejects non-deterministic floating-point compiler directives and verifies bit-exact CRC32 + SHA-256 WAL frame boundaries.
3. **Cryptographic Audit Receipts**: Emits deterministic JSON output containing a canonical `sha256_receipt` suitable for PQC/HMAC attestation pipelines and Command Web stage gates.

---

## 2. Static & AST Invariant Ruleset (`scan` Mode)

| Rule ID | Severity | Target Extensions | Invariant Enforced |
| :--- | :--- | :--- | :--- |
| `RULE_ZIG_FAST_MATH` | `HIGH` | `.zig` | Forbids `@setFloatMode(.optimized)`; requires IEEE-754 `.strict` reproducibility across x86_64 SIMD lanes. |
| `RULE_CREDENTIAL_LEAK` | `CRITICAL` | All source/config | Detects PEM private keys, AWS `AKIA[A-Z0-9]{16}`, GitHub `ghp_` / `github_pat_`, Slack `xoxb-` / `xoxp-`, and Anthropic `sk-ant-api03-` tokens (including inside comments). |
| `RULE_CORS_WILDCARD` | `HIGH` | All server/bridge code | Rejects `Access-Control-Allow-Origin: *` on localhost file-writing HTTP/MCP bridges. |
| `RULE_TABNABBING_REL` | `MEDIUM` | `.html` | Requires `rel="noopener noreferrer"` on every `target="_blank"` anchor. |
| `RULE_UNSAFE_DOM_XSS` | `MEDIUM` | `.html`, `.js`, `.mjs`, `.ts`, `.tsx` | Flags direct `.innerHTML =` / `.innerHTML +=` mutations; enforces `replaceChildren()` + `textContent`. |
| `RULE_BARE_PYTHON_SHIM` | `HIGH` | `mcp_config.json` | Rejects bare `"command": "python"` which collides with Windows `C:\WINDOWS\system32\python` 0-byte App Execution Alias. |
| `RULE_NON_ATOMIC_WRITE` | `HIGH` | All code | Flags direct writes to live `*_todos.json` state stores that bypass `.tmp` + atomic `rename`/`os.replace`. |

---

## 3. Framed CRC32 WAL Verification & Torn-Write Healer (`wal` Mode)

### Binary Frame Layout (`TRW1`)

```text
+---------------+-------------------+-------------------+-------------------+--------------------+------------+
| Magic (4B)    | Payload Len (4B)  | CRC32 (4B)        | Sequence ID (8B)  | Payload (1..64KB)  | Frame End  |
| "TRW1" ASCII  | uint32 LE         | IEEE 802.3 LE     | uint64 LE         | Raw Event Bytes    | '\n' (0x0A)|
+---------------+-------------------+-------------------+-------------------+--------------------+------------+
|<----------------------------------- 20-Byte Fixed Header ------------------------------------->|
```

### Verification & Healing State Machine
1. **Header & Magic Validation**: Verifies `20`-byte header availability and exact `"TRW1"` magic bytes (`bad_magic_TRW1` / `torn_header`).
2. **Bounds & Frame Delimiter Check**: Verifies `1 <= len <= 65536`, full payload read (`torn_payload`), and trailing `0x0A` newline (`missing_frame_newline`).
3. **IEEE CRC32 Verification**: Computes CRC32 over raw payload bytes and compares against header offset `[8..12]` (`crc32_mismatch`).
4. **Monotonic Sequence Verification**: Asserts strictly increasing `seq > prev_seq` across committed frames.
5. **Atomic Tail Truncation (`--heal`)**: When `--heal` is supplied and a torn tail or bit-flipped trailing frame is detected, truncates file length cleanly to `last_valid_pos` and invokes `FlushFileBuffers` (`file.sync()`), preserving all prior committed records.
6. **State Replay Digest**: Streams all committed payloads through rolling `CRC32` (`replay_crc32`) and `SHA-256` (`sha256_receipt`) accumulators.

---

## 4. CLI Usage

```powershell
# 1. Pre-commit source & AST invariant audit
./trishula_ast_wal_auditor scan ./src

# 2. Read-only WAL integrity & replay digest check
./trishula_ast_wal_auditor wal ./events.wal

# 3. Torn-write WAL healing + FlushFileBuffers recovery
./trishula_ast_wal_auditor wal --heal ./events.wal
```
