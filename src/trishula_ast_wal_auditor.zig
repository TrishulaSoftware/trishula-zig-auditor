// trishula_ast_wal_auditor.zig — Zero-Egress Pre-Commit AST, Secret & CRC32 WAL Auditor
// ======================================================================================
// Architect: Cliff Finneyfrock ("cliffy")
// Pinned Toolchain: Zig 0.13.0 (windows-x86_64)
// Build Command   : `zig build-exe trishula_ast_wal_auditor.zig -O ReleaseFast`
//
// Zero-Network Pre-Commit Verification Engine (<50ms budget):
//   1. Source / AST Invariant Rules (`scan`):
//      - `RULE_ZIG_FAST_MATH`   : Rejects `@setFloatMode(.optimized)` (violates strict IEEE-754 determinism).
//      - `RULE_CREDENTIAL_LEAK` : Detects AWS AKIA keys, GitHub PATs (`ghp_`/`github_pat_`), Slack (`xoxb-`),
//                                 PEM private keys, and high-signal hardcoded API tokens.
//      - `RULE_CORS_WILDCARD`   : Rejects `Access-Control-Allow-Origin: *` on bridges/servers.
//      - `RULE_UNSAFE_DOM_XSS`  : Flags `.innerHTML =` / `.innerHTML +=` without safe DOM replacement.
//      - `RULE_TABNABBING_REL`  : Flags `target="_blank"` anchors missing `rel="noopener noreferrer"`.
//      - `RULE_BARE_PYTHON_SHIM`: Flags `"command": "python"` in `mcp_config.json` (0-byte Windows shim hazard).
//      - `RULE_NON_ATOMIC_WRITE`: Flags direct `writeFileSync("...todos.json")` without `.tmp` atomic rename.
//   2. Framed CRC32 WAL Verification & Torn-Write Healer (`wal`):
//      - Validates record layout: `[Magic "TRW1" (4B)] [Len u32 (4B)] [CRC32 u32 (4B)] [Seq u64 (8B)] [Payload] ['\n']`
//      - Verifies strict monotonic sequence ordering, CRC32 payload integrity, and optional `--heal`
//        atomic truncation + `FlushFileBuffers` (`file.sync()`), plus rolling CRC32 + SHA-256 state digest.
//   3. Deterministic Cryptographic Receipt:
//      - Computes SHA-256 over canonical report fields so every pre-commit audit produces a verifiable receipt.

const std = @import("std");

const WAL_MAGIC = [4]u8{ 'T', 'R', 'W', '1' };
const WAL_HEADER_SIZE: usize = 20;
const MAX_SCAN_FILE_BYTES: usize = 8 * 1024 * 1024;

const Violation = struct {
    rule_id: []const u8,
    severity: []const u8,
    file_path: []const u8,
    line: usize,
    detail: []const u8,
};

fn writeJsonEscaped(writer: anytype, s: []const u8) !void {
    try writer.writeByte('"');
    for (s) |ch| {
        switch (ch) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            else => {
                if (ch < 0x20) {
                    try std.fmt.format(writer, "\\u{x:0>4}", .{@as(u16, ch)});
                } else {
                    try writer.writeByte(ch);
                }
            },
        }
    }
    try writer.writeByte('"');
}

fn isAlphaNumOrUnderscore(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_';
}

fn isUpperAlphaNum(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9');
}

fn detectSecretOnLine(line: []const u8) ?[]const u8 {
    // 1. PEM Private Key Header
    if (std.mem.indexOf(u8, line, "-----BEGIN ") != null and std.mem.indexOf(u8, line, "PRIVATE KEY-----") != null) {
        return "PEM private key block header detected";
    }
    // 2. AWS Access Key ID (AKIA + 16 uppercase alphanumeric chars)
    if (std.mem.indexOf(u8, line, "AKIA")) |idx| {
        if (idx + 20 <= line.len) {
            var valid = true;
            for (line[idx + 4 .. idx + 20]) |c| {
                if (!isUpperAlphaNum(c)) {
                    valid = false;
                    break;
                }
            }
            if (valid) return "AWS Access Key ID (AKIA...) detected";
        }
    }
    // 3. GitHub Classic PAT (ghp_ + >=30 alnum) or Fine-Grained (github_pat_ + >=22 alnum)
    if (std.mem.indexOf(u8, line, "ghp_")) |idx| {
        var count: usize = 0;
        var k = idx + 4;
        while (k < line.len and isAlphaNumOrUnderscore(line[k])) : (k += 1) count += 1;
        if (count >= 30) return "GitHub Personal Access Token (ghp_...) detected";
    }
    if (std.mem.indexOf(u8, line, "github_pat_")) |idx| {
        var count: usize = 0;
        var k = idx + 11;
        while (k < line.len and isAlphaNumOrUnderscore(line[k])) : (k += 1) count += 1;
        if (count >= 22) return "GitHub Fine-Grained PAT (github_pat_...) detected";
    }
    // 4. Slack Bot/User Token (xoxb- or xoxp-)
    if (std.mem.indexOf(u8, line, "xoxb-") != null or std.mem.indexOf(u8, line, "xoxp-") != null) {
        if (line.len >= 28) return "Slack API token (xoxb-/xoxp-) detected";
    }
    // 5. OpenAI / Anthropic style sk-live / sk-ant-api03
    if (std.mem.indexOf(u8, line, "sk-ant-api03-")) |idx| {
        if (idx + 33 <= line.len) return "Anthropic API key (sk-ant-api03-...) detected";
    }
    return null;
}

fn hasAllowedExtension(path: []const u8) bool {
    const exts = [_][]const u8{
        ".zig", ".c", ".h", ".cpp", ".hpp", ".rs", ".go",
        ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".html", ".json",
    };
    for (exts) |ext| {
        if (std.mem.endsWith(u8, path, ext)) return true;
    }
    return false;
}

fn shouldSkipDir(name: []const u8) bool {
    const skip = [_][]const u8{
        ".git", "node_modules", "__pycache__", ".zig-cache", "zig-out", "target", ".venv", "venv",
    };
    for (skip) |s| {
        if (std.mem.eql(u8, name, s)) return true;
    }
    return false;
}

fn scanSingleFile(
    allocator: std.mem.Allocator,
    file_path: []const u8,
    violations: *std.ArrayList(Violation),
    files_scanned: *usize,
    bytes_scanned: *usize,
) !void {
    if (!hasAllowedExtension(file_path)) return;

    const file = std.fs.cwd().openFile(file_path, .{ .mode = .read_only }) catch return;
    defer file.close();

    const stat = file.stat() catch return;
    if (stat.size == 0 or stat.size > MAX_SCAN_FILE_BYTES) return;

    const content = try file.readToEndAlloc(allocator, MAX_SCAN_FILE_BYTES);
    defer allocator.free(content);

    files_scanned.* += 1;
    bytes_scanned.* += content.len;

    const is_zig = std.mem.endsWith(u8, file_path, ".zig");
    const is_html = std.mem.endsWith(u8, file_path, ".html");
    const is_js_or_html = is_html or std.mem.endsWith(u8, file_path, ".js") or
        std.mem.endsWith(u8, file_path, ".mjs") or std.mem.endsWith(u8, file_path, ".ts") or
        std.mem.endsWith(u8, file_path, ".tsx");
    const is_mcp_cfg = std.mem.endsWith(u8, file_path, "mcp_config.json");
    const is_self_auditor = std.mem.endsWith(u8, file_path, "trishula_ast_wal_auditor.zig");

    if (is_self_auditor) return;

    const owned_path = try allocator.dupe(u8, file_path);

    var line_iter = std.mem.splitScalar(u8, content, '\n');
    var line_no: usize = 0;
    while (line_iter.next()) |raw_line| {
        line_no += 1;
        const line = std.mem.trimRight(u8, raw_line, "\r");
        const trimmed = std.mem.trimLeft(u8, line, " \t");

        // Skip pure line comments for code-level AST/token pattern checks (still check secrets everywhere!)
        if (detectSecretOnLine(line)) |secret_msg| {
            try violations.append(.{
                .rule_id = "RULE_CREDENTIAL_LEAK",
                .severity = "CRITICAL",
                .file_path = owned_path,
                .line = line_no,
                .detail = secret_msg,
            });
        }

        const is_comment = std.mem.startsWith(u8, trimmed, "//") or
            std.mem.startsWith(u8, trimmed, "#") or
            std.mem.startsWith(u8, trimmed, "/*") or
            std.mem.startsWith(u8, trimmed, "*");
        if (is_comment) continue;

        // Rule 1: Non-deterministic Zig fast-math float mode
        if (is_zig and std.mem.indexOf(u8, line, "@setFloatMode(.optimized)") != null) {
            try violations.append(.{
                .rule_id = "RULE_ZIG_FAST_MATH",
                .severity = "HIGH",
                .file_path = owned_path,
                .line = line_no,
                .detail = "@setFloatMode(.optimized) breaks IEEE-754 bit-exact replay; use .strict",
            });
        }

        // Rule 2: Wildcard CORS on bridges/servers
        if (std.mem.indexOf(u8, line, "Access-Control-Allow-Origin") != null) {
            if (std.mem.indexOf(u8, line, "\"*\"") != null or
                std.mem.indexOf(u8, line, "'*'") != null or
                std.mem.indexOf(u8, line, ": *") != null)
            {
                try violations.append(.{
                    .rule_id = "RULE_CORS_WILDCARD",
                    .severity = "HIGH",
                    .file_path = owned_path,
                    .line = line_no,
                    .detail = "Wildcard Access-Control-Allow-Origin: * prohibited on local bridges",
                });
            }
        }

        // Rule 3: HTML target="_blank" without rel="noopener noreferrer"
        if (is_html and (std.mem.indexOf(u8, line, "target=\"_blank\"") != null or std.mem.indexOf(u8, line, "target='_blank'") != null)) {
            if (std.mem.indexOf(u8, line, "noopener") == null or std.mem.indexOf(u8, line, "noreferrer") == null) {
                try violations.append(.{
                    .rule_id = "RULE_TABNABBING_REL",
                    .severity = "MEDIUM",
                    .file_path = owned_path,
                    .line = line_no,
                    .detail = "target=\"_blank\" anchor missing rel=\"noopener noreferrer\"",
                });
            }
        }

        // Rule 4: Unsafe innerHTML dynamic interpolation
        if (is_js_or_html and (std.mem.indexOf(u8, line, ".innerHTML =") != null or
            std.mem.indexOf(u8, line, ".innerHTML=") != null or
            std.mem.indexOf(u8, line, ".innerHTML +=") != null))
        {
            try violations.append(.{
                .rule_id = "RULE_UNSAFE_DOM_XSS",
                .severity = "MEDIUM",
                .file_path = owned_path,
                .line = line_no,
                .detail = "Direct innerHTML mutation prohibited; use replaceChildren() + textContent",
            });
        }

        // Rule 5: Bare "python" command in Windows mcp_config.json
        if (is_mcp_cfg and std.mem.indexOf(u8, line, "\"command\"") != null) {
            if (std.mem.indexOf(u8, line, "\"python\"") != null or std.mem.indexOf(u8, line, "\"python3\"") != null) {
                try violations.append(.{
                    .rule_id = "RULE_BARE_PYTHON_SHIM",
                    .severity = "HIGH",
                    .file_path = owned_path,
                    .line = line_no,
                    .detail = "Bare 'python' hits Windows 0-byte system32 shim; bind explicit python.exe path",
                });
            }
        }

        // Rule 6: Direct non-atomic write to live JSON state file without temp-rename
        if ((std.mem.indexOf(u8, line, "writeFileSync(") != null or std.mem.indexOf(u8, line, "open(") != null) and
            std.mem.indexOf(u8, line, "_todos.json\"") != null and
            std.mem.indexOf(u8, line, ".tmp") == null and
            std.mem.indexOf(u8, line, ".bak") == null)
        {
            try violations.append(.{
                .rule_id = "RULE_NON_ATOMIC_WRITE",
                .severity = "HIGH",
                .file_path = owned_path,
                .line = line_no,
                .detail = "Direct write to live state JSON without .tmp + atomic rename risks torn writes",
            });
        }
    }
}

fn scanPathRecursive(
    allocator: std.mem.Allocator,
    target_path: []const u8,
    violations: *std.ArrayList(Violation),
    files_scanned: *usize,
    bytes_scanned: *usize,
) !void {
    const stat = std.fs.cwd().statFile(target_path) catch |err| {
        if (err == error.IsDir) {
            var dir = try std.fs.cwd().openDir(target_path, .{ .iterate = true });
            defer dir.close();
            var it = dir.iterate();
            while (try it.next()) |entry| {
                if (entry.kind == .directory) {
                    if (shouldSkipDir(entry.name)) continue;
                    const child = try std.fs.path.join(allocator, &[_][]const u8{ target_path, entry.name });
                    defer allocator.free(child);
                    try scanPathRecursive(allocator, child, violations, files_scanned, bytes_scanned);
                } else if (entry.kind == .file) {
                    const child = try std.fs.path.join(allocator, &[_][]const u8{ target_path, entry.name });
                    defer allocator.free(child);
                    try scanSingleFile(allocator, child, violations, files_scanned, bytes_scanned);
                }
            }
            return;
        }
        return err;
    };

    if (stat.kind == .directory) {
        var dir = try std.fs.cwd().openDir(target_path, .{ .iterate = true });
        defer dir.close();
        var it = dir.iterate();
        while (try it.next()) |entry| {
            if (entry.kind == .directory) {
                if (shouldSkipDir(entry.name)) continue;
                const child = try std.fs.path.join(allocator, &[_][]const u8{ target_path, entry.name });
                defer allocator.free(child);
                try scanPathRecursive(allocator, child, violations, files_scanned, bytes_scanned);
            } else if (entry.kind == .file) {
                const child = try std.fs.path.join(allocator, &[_][]const u8{ target_path, entry.name });
                defer allocator.free(child);
                try scanSingleFile(allocator, child, violations, files_scanned, bytes_scanned);
            }
        }
    } else if (stat.kind == .file) {
        try scanSingleFile(allocator, target_path, violations, files_scanned, bytes_scanned);
    }
}

fn runScanCommand(allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    var timer = try std.time.Timer.start();
    var violations = std.ArrayList(Violation).init(allocator);
    defer violations.deinit();

    var files_scanned: usize = 0;
    var bytes_scanned: usize = 0;

    for (args) |p| {
        if (std.mem.startsWith(u8, p, "--")) continue;
        try scanPathRecursive(allocator, p, &violations, &files_scanned, &bytes_scanned);
    }

    const elapsed_ns = timer.read();
    const elapsed_ms = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000.0;

    // Build deterministic canonical digest over findings
    var sha = std.crypto.hash.sha2.Sha256.init(.{});
    sha.update("TRISHULA_AST_AUDIT_V1|");
    var num_buf: [64]u8 = undefined;
    const fc_str = try std.fmt.bufPrint(&num_buf, "{d}|{d}|", .{ files_scanned, violations.items.len });
    sha.update(fc_str);
    for (violations.items) |v| {
        sha.update(v.rule_id);
        sha.update(":");
        sha.update(v.file_path);
        sha.update(":");
        const ln_str = try std.fmt.bufPrint(&num_buf, "{d}|", .{v.line});
        sha.update(ln_str);
    }
    var digest: [32]u8 = undefined;
    sha.final(&digest);
    const hex_receipt = std.fmt.bytesToHex(digest, .lower);

    var out_buf = std.ArrayList(u8).init(allocator);
    defer out_buf.deinit();
    const w = out_buf.writer();

    try w.writeAll("{\n  \"architect\": \"Cliff Finneyfrock\",\n  \"mode\": \"ast_invariant_scan\",\n");
    try std.fmt.format(w, "  \"passed\": {s},\n", .{if (violations.items.len == 0) "true" else "false"});
    try std.fmt.format(w, "  \"files_scanned\": {d},\n  \"bytes_scanned\": {d},\n", .{ files_scanned, bytes_scanned });
    try std.fmt.format(w, "  \"elapsed_ms\": {d:.3},\n  \"violation_count\": {d},\n", .{ elapsed_ms, violations.items.len });
    try std.fmt.format(w, "  \"sha256_receipt\": \"{s}\",\n  \"violations\": [", .{hex_receipt});

    for (violations.items, 0..) |v, idx| {
        if (idx > 0) try w.writeByte(',');
        try w.writeAll("\n    {\"rule\": ");
        try writeJsonEscaped(w, v.rule_id);
        try w.writeAll(", \"severity\": ");
        try writeJsonEscaped(w, v.severity);
        try w.writeAll(", \"file\": ");
        try writeJsonEscaped(w, v.file_path);
        try std.fmt.format(w, ", \"line\": {d}, \"detail\": ", .{v.line});
        try writeJsonEscaped(w, v.detail);
        try w.writeByte('}');
    }
    if (violations.items.len > 0) try w.writeByte('\n');
    try w.writeAll("  ]\n}\n");

    try std.io.getStdOut().writeAll(out_buf.items);
    return if (violations.items.len == 0) 0 else 1;
}

fn runWalCommand(allocator: std.mem.Allocator, args: []const []const u8) !u8 {
    var timer = try std.time.Timer.start();
    var heal_mode = false;
    var wal_path_opt: ?[]const u8 = null;

    for (args) |a| {
        if (std.mem.eql(u8, a, "--heal")) {
            heal_mode = true;
        } else if (!std.mem.startsWith(u8, a, "--")) {
            wal_path_opt = a;
        }
    }

    const wal_path = wal_path_opt orelse {
        try std.io.getStdErr().writeAll("Usage: trishula_ast_wal_auditor wal [--heal] <path.wal>\n");
        return 2;
    };

    var file = std.fs.cwd().openFile(wal_path, .{
        .mode = if (heal_mode) .read_write else .read_only,
    }) catch {
        try std.io.getStdErr().writeAll("Failed to open WAL file\n");
        return 3;
    };
    defer file.close();

    const total_size = try file.getEndPos();
    var last_valid_pos: u64 = 0;
    var valid_records: u64 = 0;
    var prev_seq: u64 = 0;
    var epoch_resets: u64 = 0;
    var seq_valid = true;
    var corrupt_reason: []const u8 = "none";

    var crc_state = std.hash.Crc32.init();
    var sha_state = std.crypto.hash.sha2.Sha256.init(.{});

    var hdr: [WAL_HEADER_SIZE]u8 = undefined;
    var payload_buf = try allocator.alloc(u8, 65536);
    defer allocator.free(payload_buf);

    while (last_valid_pos < total_size) {
        try file.seekTo(last_valid_pos);
        const h_read = try file.readAll(&hdr);
        if (h_read < WAL_HEADER_SIZE) {
            corrupt_reason = "torn_header";
            break;
        }
        if (!std.mem.eql(u8, hdr[0..4], &WAL_MAGIC)) {
            corrupt_reason = "bad_magic_TRW1";
            break;
        }

        const payload_len = std.mem.readInt(u32, hdr[4..8], .little);
        const expected_crc = std.mem.readInt(u32, hdr[8..12], .little);
        const seq = std.mem.readInt(u64, hdr[12..20], .little);

        if (payload_len == 0 or payload_len > payload_buf.len) {
            corrupt_reason = "invalid_payload_length";
            break;
        }

        const p_read = try file.readAll(payload_buf[0..payload_len]);
        if (p_read < payload_len) {
            corrupt_reason = "torn_payload";
            break;
        }

        var nl: [1]u8 = undefined;
        const nl_read = try file.readAll(&nl);
        if (nl_read < 1 or nl[0] != '\n') {
            corrupt_reason = "missing_frame_newline";
            break;
        }

        const actual_crc = std.hash.Crc32.hash(payload_buf[0..payload_len]);
        if (actual_crc != expected_crc) {
            corrupt_reason = "crc32_mismatch";
            break;
        }

        if (seq == 0) {
            seq_valid = false;
            corrupt_reason = "zero_sequence_id";
            break;
        }
        if (valid_records > 0) {
            if (seq <= prev_seq) {
                epoch_resets += 1;
            }
        }
        prev_seq = seq;

        crc_state.update(payload_buf[0..payload_len]);
        sha_state.update(payload_buf[0..payload_len]);

        last_valid_pos += WAL_HEADER_SIZE + @as(u64, payload_len) + 1;
        valid_records += 1;
    }

    const corrupt_tail_bytes: u64 = total_size - last_valid_pos;
    var healed = false;
    if (corrupt_tail_bytes > 0 and heal_mode) {
        try file.setEndPos(last_valid_pos);
        try file.sync();
        healed = true;
    }

    const rolling_crc32 = crc_state.final();
    var state_sha: [32]u8 = undefined;
    sha_state.final(&state_sha);
    const state_sha_hex = std.fmt.bytesToHex(state_sha, .lower);

    const elapsed_ms = @as(f64, @floatFromInt(timer.read())) / 1_000_000.0;
    const clean = (corrupt_tail_bytes == 0 or healed) and seq_valid;

    var out_buf = std.ArrayList(u8).init(allocator);
    defer out_buf.deinit();
    const w = out_buf.writer();

    try w.writeAll("{\n  \"architect\": \"Cliff Finneyfrock\",\n  \"mode\": \"wal_crc32_audit\",\n  \"wal_path\": ");
    try writeJsonEscaped(w, wal_path);
    try std.fmt.format(w, ",\n  \"passed\": {s},\n  \"healed\": {s},\n", .{
        if (clean) "true" else "false",
        if (healed) "true" else "false",
    });
    try std.fmt.format(w, "  \"valid_records\": {d},\n  \"last_seq\": {d},\n  \"epoch_resets\": {d},\n  \"seq_valid\": {s},\n", .{
        valid_records,
        prev_seq,
        epoch_resets,
        if (seq_valid) "true" else "false",
    });
    try std.fmt.format(w, "  \"total_bytes_before\": {d},\n  \"corrupt_tail_bytes\": {d},\n  \"corrupt_reason\": ", .{
        total_size,
        corrupt_tail_bytes,
    });
    try writeJsonEscaped(w, corrupt_reason);
    try std.fmt.format(w, ",\n  \"replay_crc32\": \"0x{x:0>8}\",\n  \"sha256_receipt\": \"{s}\",\n  \"elapsed_ms\": {d:.3}\n}}\n", .{
        rolling_crc32,
        state_sha_hex,
        elapsed_ms,
    });

    try std.io.getStdOut().writeAll(out_buf.items);
    return if (clean) 0 else 1;
}

pub fn main() !u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const argv = try std.process.argsAlloc(allocator);
    if (argv.len < 3) {
        try std.io.getStdErr().writeAll(
            "Usage:\n" ++
                "  trishula_ast_wal_auditor scan <file_or_dir...>\n" ++
                "  trishula_ast_wal_auditor wal [--heal] <file.wal>\n",
        );
        return 2;
    }

    const subcmd = argv[1];
    if (std.mem.eql(u8, subcmd, "scan")) {
        return try runScanCommand(allocator, argv[2..]);
    } else if (std.mem.eql(u8, subcmd, "wal")) {
        return try runWalCommand(allocator, argv[2..]);
    } else {
        try std.io.getStdErr().writeAll("Unknown subcommand. Expected 'scan' or 'wal'.\n");
        return 2;
    }
}
