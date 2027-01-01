//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Brighton Sikarskie
//!
//! Repository policy gate: enforces max 400 lines/file, max 80 lines/function,
//! MIT SPDX headers, zero C-import / C sources / `*_test.zig` files, banned
//! marketing and non-inclusive hardware terms, and `.zig-test-contract.json`.

const std = @import("std");

const max_file_lines: usize = 400;
const max_fn_lines: usize = 80;
const max_read_bytes: usize = 2 * 1024 * 1024;

const banned_ci_substrings = [_][]const u8{
    "pure" ++ "-zig",
    "pure" ++ " zig",
    "100%" ++ " zig",
    "blazing" ++ " fast",
    "production" ++ "-grade",
    "production" ++ " grade",
    "audio" ++ "phile",
    "revolu" ++ "tionary",
    "mod" ++ "ern",
    "mas" ++ "ter",
    "sla" ++ "ve",
};

const banned_exact_words = [_][]const u8{
    "MO" ++ "SI",
    "MI" ++ "SO",
};

const c_import_needle = "@" ++ "cImport";

const TestContract = struct {
    test_roots: []const []const u8,
    covered_sources: []const []const u8,
    minimum_tests: usize,
};

const GateState = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    failures: usize = 0,
    src_zig_files: std.ArrayList([]u8) = .empty,

    fn deinit(self: *GateState) void {
        for (self.src_zig_files.items) |p| self.gpa.free(p);
        self.src_zig_files.deinit(self.gpa);
    }

    fn fail(self: *GateState, out: *std.Io.Writer, comptime fmt: []const u8, args: anytype) void {
        self.failures += 1;
        out.print("GATE FAIL: " ++ fmt ++ "\n", args) catch {};
    }
};

pub fn main(init: std.process.Init) !void {
    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buf);
    const out = &stdout_writer.interface;

    var state = GateState{ .gpa = init.gpa, .io = init.io };
    defer state.deinit();

    try scanTree(&state, out, "src", true);
    try scanTree(&state, out, "tools", false);
    try scanOptionalTree(&state, out, "docs");
    try scanOptionalTree(&state, out, ".github");

    for ([_][]const u8{ "build.zig", "build.zig.zon", "README.md", "AGENTS.md" }) |path| {
        if (readFileOrNull(&state, path)) |data| {
            defer state.gpa.free(data);
            checkBannedTerms(&state, out, path, data);
            if (std.mem.endsWith(u8, path, ".zig")) {
                checkZigFile(&state, out, path, data);
            }
        }
    }

    try verifyTestContract(&state, out);

    if (state.failures > 0) {
        try out.print("gate failed with {d} violation(s)\n", .{state.failures});
        try out.flush();
        std.process.exit(1);
    }
    try out.print("gate OK ({d} src/*.zig files verified)\n", .{state.src_zig_files.items.len});
    try out.flush();
}

fn scanOptionalTree(state: *GateState, out: *std.Io.Writer, root_name: []const u8) !void {
    var dir = std.Io.Dir.cwd().openDir(state.io, root_name, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(state.io);
    try walkOpenedDir(state, out, dir, root_name, false);
}

fn scanTree(state: *GateState, out: *std.Io.Writer, root_name: []const u8, record_src: bool) !void {
    var dir = try std.Io.Dir.cwd().openDir(state.io, root_name, .{ .iterate = true });
    defer dir.close(state.io);
    try walkOpenedDir(state, out, dir, root_name, record_src);
}

fn walkOpenedDir(
    state: *GateState,
    out: *std.Io.Writer,
    dir: std.Io.Dir,
    prefix: []const u8,
    record_src: bool,
) !void {
    var walker = try dir.walk(state.gpa);
    defer walker.deinit();

    while (try walker.next(state.io)) |entry| {
        if (entry.kind != .file) continue;
        const norm = try joinNormalized(state.gpa, prefix, entry.path);
        defer state.gpa.free(norm);

        if (std.mem.endsWith(u8, norm, "_test.zig")) {
            state.fail(out, "{s}: forbidden *_test.zig filename", .{norm});
        }
        if (isCSource(norm)) {
            state.fail(out, "{s}: forbidden C/C++ source file", .{norm});
        }
        if (record_src and std.mem.endsWith(u8, norm, ".zig")) {
            try state.src_zig_files.append(state.gpa, try state.gpa.dupe(u8, norm));
        }
        if (!isTextChecked(norm)) continue;

        const data = readFileAlloc(state, norm) catch |err| {
            state.fail(out, "{s}: read failed ({s})", .{ norm, @errorName(err) });
            continue;
        };
        defer state.gpa.free(data);

        checkBannedTerms(state, out, norm, data);
        if (std.mem.endsWith(u8, norm, ".zig")) {
            checkZigFile(state, out, norm, data);
        }
    }
}

fn checkZigFile(state: *GateState, out: *std.Io.Writer, path: []const u8, text: []const u8) void {
    const line_count = countLines(text);
    if (line_count > max_file_lines) {
        state.fail(out, "{s}: {d} lines exceeds max {d}", .{ path, line_count, max_file_lines });
    }
    if (std.mem.indexOf(u8, text, "//! SPDX-License-Identifier: MIT") == null or
        std.mem.indexOf(u8, text, "//! Copyright (c) 2026 Brighton Sikarskie") == null)
    {
        state.fail(out, "{s}: missing MIT SPDX or copyright header", .{path});
    }
    if (std.mem.indexOf(u8, text, c_import_needle) != null) {
        state.fail(out, "{s}: forbidden " ++ c_import_needle ++ " usage", .{path});
    }
    checkFunctionLengths(state, out, path, text);
}

fn checkFunctionLengths(state: *GateState, out: *std.Io.Writer, path: []const u8, text: []const u8) void {
    var i: usize = 0;
    var line: usize = 1;
    var in_fn = false;
    var waiting_body = false;
    var fn_start: usize = 0;
    var depth: usize = 0;
    while (i < text.len) {
        const c = text[i];
        if (c == '\n') {
            line += 1;
            i += 1;
        } else if ((c == '/' or c == '\\') and i + 1 < text.len and text[i + 1] == c) {
            while (i < text.len and text[i] != '\n') i += 1;
        } else if (c == '"' or c == '\'') {
            i = skipQuoted(text, i, c);
        } else if (!in_fn and !waiting_body and isFnKeyword(text, i)) {
            waiting_body = true;
            fn_start = line;
            i += 2;
        } else if (waiting_body) {
            if (c == '{') {
                waiting_body = false;
                in_fn = true;
                depth = 1;
            } else if (c == ';') waiting_body = false;
            i += 1;
        } else {
            if (in_fn and c == '{') depth += 1;
            if (in_fn and c == '}') {
                depth -= 1;
                if (depth == 0) {
                    const span = line - fn_start + 1;
                    if (span > max_fn_lines) state.fail(out, "{s}:{d}: function is {d} lines (max {d})", .{ path, fn_start, span, max_fn_lines });
                    in_fn = false;
                }
            }
            i += 1;
        }
    }
}

fn checkBannedTerms(state: *GateState, out: *std.Io.Writer, path: []const u8, text: []const u8) void {
    var line_no: usize = 1;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| : (line_no += 1) {
        for (banned_ci_substrings) |needle| {
            if (containsIgnoreCase(line, needle)) {
                state.fail(out, "{s}:{d}: banned term '{s}'", .{ path, line_no, needle });
            }
        }
        for (banned_exact_words) |word| {
            if (containsWholeWord(line, word)) {
                state.fail(out, "{s}:{d}: banned term '{s}'", .{ path, line_no, word });
            }
        }
    }
}

fn verifyTestContract(state: *GateState, out: *std.Io.Writer) !void {
    const raw = readFileAlloc(state, ".zig-test-contract.json") catch {
        state.fail(out, ".zig-test-contract.json: missing or unreadable", .{});
        return;
    };
    defer state.gpa.free(raw);

    const parsed = std.json.parseFromSlice(TestContract, state.gpa, raw, .{}) catch {
        state.fail(out, ".zig-test-contract.json: invalid JSON schema", .{});
        return;
    };
    defer parsed.deinit();
    const contract = parsed.value;

    for (state.src_zig_files.items) |actual| {
        if (!sliceContains([]const u8, contract.covered_sources, actual)) {
            state.fail(out, ".zig-test-contract.json: missing covered_source '{s}'", .{actual});
        }
    }
    for (contract.covered_sources) |listed| {
        if (!sliceContains([]u8, state.src_zig_files.items, listed)) {
            state.fail(out, ".zig-test-contract.json: stale covered_source '{s}'", .{listed});
        }
    }

    for (contract.test_roots) |root_path| {
        const text = readFileAlloc(state, root_path) catch {
            state.fail(out, ".zig-test-contract.json: missing test root '{s}'", .{root_path});
            continue;
        };
        defer state.gpa.free(text);
        if (std.mem.indexOf(u8, text, "refAllDeclsRecursive") == null) {
            state.fail(out, "{s}: test root must invoke refAllDeclsRecursive", .{root_path});
        }
    }

    var named_tests: usize = 0;
    for (contract.covered_sources) |src_path| {
        const text = readFileOrNull(state, src_path) orelse continue;
        defer state.gpa.free(text);
        named_tests += countNamedTests(text);
    }
    if (named_tests < contract.minimum_tests) {
        state.fail(out, ".zig-test-contract.json: {d} named tests < minimum_tests {d}", .{
            named_tests, contract.minimum_tests,
        });
    }
}

fn countNamedTests(text: []const u8) usize {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const trimmed = std.mem.trimStart(u8, raw, " \t");
        if (std.mem.startsWith(u8, trimmed, "test \"")) count += 1;
    }
    return count;
}

fn countLines(text: []const u8) usize {
    if (text.len == 0) return 0;
    var lines: usize = 1;
    for (text, 0..) |c, idx| {
        if (c == '\n' and idx + 1 < text.len) lines += 1;
    }
    return lines;
}

fn skipQuoted(text: []const u8, start: usize, quote: u8) usize {
    var i = start + 1;
    while (i < text.len) : (i += 1) {
        if (text[i] == '\\' and i + 1 < text.len) {
            i += 1;
            continue;
        }
        if (text[i] == quote or text[i] == '\n') return i + 1;
    }
    return text.len;
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn isFnKeyword(text: []const u8, pos: usize) bool {
    if (pos + 2 >= text.len) return false;
    if (text[pos] != 'f' or text[pos + 1] != 'n') return false;
    if (pos > 0 and isIdentChar(text[pos - 1])) return false;
    return !isIdentChar(text[pos + 2]) and text[pos + 2] != '(';
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

fn containsWholeWord(haystack: []const u8, word: []const u8) bool {
    if (word.len == 0 or word.len > haystack.len) return false;
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, pos, word)) |idx| {
        const left_ok = idx == 0 or !isIdentChar(haystack[idx - 1]);
        const right = idx + word.len;
        const right_ok = right >= haystack.len or !isIdentChar(haystack[right]);
        if (left_ok and right_ok) return true;
        pos = idx + 1;
    }
    return false;
}

fn isCSource(path: []const u8) bool {
    return std.mem.endsWith(u8, path, ".c") or std.mem.endsWith(u8, path, ".h") or
        std.mem.endsWith(u8, path, ".cc") or std.mem.endsWith(u8, path, ".cpp");
}

fn isTextChecked(path: []const u8) bool {
    const exts = [_][]const u8{ ".zig", ".zon", ".md", ".yml", ".yaml", ".sh", ".py", ".ld", ".txt" };
    for (exts) |ext| {
        if (std.mem.endsWith(u8, path, ext)) return true;
    }
    return false;
}

fn joinNormalized(gpa: std.mem.Allocator, prefix: []const u8, rel: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, prefix.len + 1 + rel.len);
    @memcpy(out[0..prefix.len], prefix);
    out[prefix.len] = '/';
    for (rel, 0..) |c, idx| out[prefix.len + 1 + idx] = if (c == '\\') '/' else c;
    return out;
}

fn readFileAlloc(state: *GateState, path: []const u8) ![]u8 {
    var file = try std.Io.Dir.cwd().openFile(state.io, path, .{});
    defer file.close(state.io);
    const st = try file.stat(state.io);
    if (st.size > max_read_bytes) return error.FileTooBig;
    const buf = try state.gpa.alloc(u8, @intCast(st.size));
    errdefer state.gpa.free(buf);
    var reader = file.reader(state.io, &.{});
    const n = reader.interface.readSliceShort(buf) catch return error.ReadFailed;
    return state.gpa.realloc(buf, n);
}

fn readFileOrNull(state: *GateState, path: []const u8) ?[]u8 {
    return readFileAlloc(state, path) catch null;
}

fn sliceContains(comptime T: type, haystack: []const T, needle: []const u8) bool {
    for (haystack) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}
