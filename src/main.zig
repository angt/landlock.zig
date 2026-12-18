const std = @import("std");
const linux = std.os.linux;
const landlock = @import("landlock");

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

const usage =
    \\Usage
    \\  landlock run RULE... -- CMD [ARG...]  Run a sandboxed command
    \\  landlock check RULE...                Apply the policy, print it and exit
    \\  landlock probe                        Show kernel support and valid names
    \\  landlock version                      Print the version
    \\  landlock help                         Show all rules
    \\
;

const advanced =
    \\
    \\Filesystem
    \\  (ro | rw | rx | rwx) PATH   Grant read (r), write (w), execute (x)
    \\  path FS PATH                Grant specific rights on a path
    \\  fs (FS | supported)         Select the rights to restrict
    \\
    \\Network
    \\  (tcp | udp) none            Deny both port operations
    \\  (tcp | udp) bind PORTS      Allow local binds (0 for autobind)
    \\  tcp connect PORTS           Allow TCP connections
    \\  udp send PORTS              Allow UDP connect and send
    \\  port NET PORTS              Grant specific rights on ports
    \\  net NET                     Select the rights to restrict
    \\
    \\Isolation
    \\  scope SCOPES                Restrict signals or abstract Unix sockets
    \\  caps CAPS                   Allow only these capabilities
    \\  namespaces TYPES            Allow only these namespace types
    \\  min-abi N                   Require Landlock ABI N or newer
    \\  tsync                       Apply to all threads
    \\  keep-fds                    Preserve inherited fds above 2
    \\
    \\Audit
    \\  log-new-exec                Log denials after exec
    \\  no-log-same-exec            Skip logs before exec
    \\  no-log-subdomains           Suppress logs from nested sandboxes
    \\  quiet-fs FS                 Pair with quiet-path PATH
    \\  quiet-net NET               Pair with quiet-port PORTS
    \\  quiet-scope SCOPES          Suppress scope logs
    \\  quiet-caps CAPS             Suppress capability logs
    \\  quiet-namespaces TYPES      Suppress namespace logs
    \\
    \\Values
    \\  FS       all | v1 | v2 | v3 | v5 | LIST
    \\  NET      all | tcp | udp | LIST
    \\  SCOPES   all | LIST
    \\  CAPS     none | LIST
    \\  TYPES    none | LIST
    \\  LIST     NAME[,NAME...]     See landlock probe
    \\  PORTS    PORT[,PORT...]     Decimal ports from 0 to 65535
    \\
    \\Repeat path and port rules to add grants. Other rules apply once.
    \\Use ./ for paths named like rules or starting with --.
    \\With path presets, include the executable, loader and libraries.
    \\
;

fn parseSet(comptime T: type, list: []const u8) !T {
    if (T == landlock.Fs) {
        if (eql(list, "all")) return .all;
        if (eql(list, "v1")) return .supported(1);
        if (eql(list, "v2")) return .supported(2);
        if (eql(list, "v3")) return .supported(3);
        if (eql(list, "v5")) return .supported(5);
    }
    if (T == landlock.Net) {
        if (eql(list, "all")) return .all;
        if (eql(list, "tcp")) return .tcp;
        if (eql(list, "udp")) return .udp;
    }
    if (T == landlock.Scope and eql(list, "all")) return .all;
    if ((T == landlock.Capabilities or T == landlock.Namespaces) and eql(list, "none")) return .{};

    var result: T = .{};
    var it = std.mem.splitScalar(u8, list, ',');
    next: while (it.next()) |word| {
        inline for (@typeInfo(T).@"struct".field_names) |name| {
            if (@FieldType(T, name) == bool and eql(word, name)) {
                @field(result, name) = true;
                continue :next;
            }
        }
        return error.InvalidRight;
    }
    return result;
}

fn number(comptime T: type, str: []const u8) !T {
    for (str) |c| if (!std.ascii.isDigit(c)) return error.InvalidNumber;
    return std.fmt.parseInt(T, str, 10) catch error.InvalidNumber;
}

const Rule = enum {
    ro,
    rx,
    rw,
    rwx,
    path,
    port,
    tcp,
    udp,
    fs,
    net,
    scope,
    caps,
    namespaces,
    @"quiet-fs",
    @"quiet-net",
    @"quiet-scope",
    @"quiet-caps",
    @"quiet-namespaces",
    @"quiet-path",
    @"quiet-port",
    @"log-new-exec",
    @"no-log-same-exec",
    @"no-log-subdomains",
    @"min-abi",
    tsync,
    @"keep-fds",

    fn from(word: []const u8) ?Rule {
        return std.meta.stringToEnum(Rule, word);
    }
};

const Args = struct {
    rest: []const []const u8,
    last: []const u8 = "",

    fn take(a: *Args) ![]const u8 {
        if (a.rest.len == 0 or eql(a.rest[0], "--")) return error.MissingArgument;
        a.last = a.rest[0];
        a.rest = a.rest[1..];
        return a.last;
    }

    fn set(a: *Args, comptime T: type) !T {
        return parseSet(T, try a.take());
    }

    fn path(a: *Args) ![]const u8 {
        const name = try a.take();
        if (name.len == 0 or std.mem.startsWith(u8, name, "--") or Rule.from(name) != null)
            return error.ExpectedPath;
        return name;
    }
};

const Config = struct {
    policy: landlock.Policy = .{},
    paths: std.ArrayList(landlock.Rule.Path) = .empty,
    ports: std.ArrayList(landlock.Rule.Port) = .empty,
    keep_fds: bool = false,
    supported_fs: bool = false,
    denied: u4 = 0,
    command: []const []const u8 = &.{},

    fn addPorts(c: *Config, arena: std.mem.Allocator, list: []const u8, allow: landlock.Net, quiet: bool) !void {
        var it = std.mem.splitScalar(u8, list, ',');
        while (it.next()) |port| {
            try c.ports.append(arena, .{ .port = try number(u16, port), .allow = allow, .quiet = quiet });
        }
    }

    fn resolve(c: *Config, abi: u32) !void {
        const p = &c.policy;
        var path_grant = false;
        var quiet_path = false;
        for (c.paths.items) |path| {
            if (path.quiet) quiet_path = true else path_grant = true;
        }
        if (quiet_path != (@backingInt(p.quiet.fs) != 0)) return error.UnpairedQuietPath;
        if (c.supported_fs) p.fs = .supported(abi);
        if (path_grant and @backingInt(p.fs) == 0) {
            if (abi < 3) return error.PathDefaultsNeedAbi3;
            p.fs = .supported(abi);
        }

        var grants: u4 = 0;
        var quiet_port = false;
        for (c.ports.items) |port| {
            grants |= @backingInt(port.allow);
            quiet_port = quiet_port or port.quiet;
        }
        if (quiet_port != (@backingInt(p.quiet.net) != 0)) return error.UnpairedQuietPort;
        if (@backingInt(p.net) == 0) {
            const used = grants | c.denied;
            const tcp = used & @backingInt(landlock.Net.tcp) != 0;
            const udp = used & @backingInt(landlock.Net.udp) != 0;
            p.net = .{ .bind_tcp = tcp, .connect_tcp = tcp, .bind_udp = udp, .connect_send_udp = udp };
        }
        if (c.denied & grants != 0 or c.denied & ~@backingInt(p.net) != 0) return error.ConflictingProtocol;
        if (grants & ~@backingInt(p.net) != 0) return error.UnhandledPortRight;
        if (abi < p.requiredAbi()) return error.UnsupportedAbi;
    }
};

fn parse(arena: std.mem.Allocator, args: *Args) !Config {
    const action = try args.take();
    const launch = eql(action, "run");
    if (!launch and !eql(action, "check")) return error.UnknownCommand;

    var c: Config = .{};
    const p = &c.policy;
    var seen: std.enums.EnumSet(Rule) = .empty;
    while (args.rest.len > 0) {
        if (eql(args.rest[0], "--")) {
            c.command = args.rest[1..];
            if (!launch or c.command.len == 0 or c.command[0].len == 0) return error.InvalidCommand;
            return c;
        }
        const rule = Rule.from(try args.take()) orelse return error.UnknownRule;
        if (seen.contains(rule)) return error.DuplicateRule;
        switch (rule) {
            .ro, .rx, .rw, .rwx, .path, .@"quiet-path" => {
                const allow: landlock.Fs = switch (rule) {
                    inline .ro, .rx, .rw, .rwx => |r| @field(landlock.Fs, @tagName(r)),
                    .path => try args.set(landlock.Fs),
                    .@"quiet-path" => .{},
                    else => unreachable,
                };
                try c.paths.append(arena, .{ .path = try args.path(), .allow = allow, .quiet = rule == .@"quiet-path" });
                continue;
            },
            .tcp, .udp => {
                const tcp = rule == .tcp;
                const op = try args.take();
                if (eql(op, "none")) {
                    const mask = @backingInt(if (tcp) landlock.Net.tcp else landlock.Net.udp);
                    if (c.denied & mask != 0) return error.DuplicateRule;
                    c.denied |= mask;
                    continue;
                }
                const allow: landlock.Net = if (eql(op, "bind"))
                    .{ .bind_tcp = tcp, .bind_udp = !tcp }
                else if (eql(op, if (tcp) "connect" else "send"))
                    .{ .connect_tcp = tcp, .connect_send_udp = !tcp }
                else
                    return error.InvalidPortOperation;
                try c.addPorts(arena, try args.take(), allow, false);
                continue;
            },
            .port, .@"quiet-port" => {
                const quiet = rule == .@"quiet-port";
                const allow: landlock.Net = if (quiet) .{} else try args.set(landlock.Net);
                try c.addPorts(arena, try args.take(), allow, quiet);
                continue;
            },
            .fs => {
                const list = try args.take();
                c.supported_fs = eql(list, "supported");
                if (!c.supported_fs) p.fs = try parseSet(landlock.Fs, list);
            },
            .net => p.net = try args.set(landlock.Net),
            .scope => p.scope = try args.set(landlock.Scope),
            .caps => p.capabilities = try args.set(landlock.Capabilities),
            .namespaces => p.namespaces = try args.set(landlock.Namespaces),
            .@"quiet-fs" => p.quiet.fs = try args.set(landlock.Fs),
            .@"quiet-net" => p.quiet.net = try args.set(landlock.Net),
            .@"quiet-scope" => p.quiet.scope = try args.set(landlock.Scope),
            .@"quiet-caps" => p.quiet.capabilities = try args.set(landlock.Capabilities),
            .@"quiet-namespaces" => p.quiet.namespaces = try args.set(landlock.Namespaces),
            .@"min-abi" => {
                p.options.min_abi = try number(u32, try args.take());
                if (p.options.min_abi == 0) return error.InvalidNumber;
            },
            .@"keep-fds" => c.keep_fds = true,
            .tsync => p.options.tsync = true,
            .@"log-new-exec" => p.options.log_new_exec_on = true,
            .@"no-log-same-exec" => p.options.log_same_exec_off = true,
            .@"no-log-subdomains" => p.options.log_subdomains_off = true,
        }
        // Repeatable path and port rules continue above.
        seen.insert(rule);
    }
    if (launch) return error.MissingCommand;
    return c;
}

fn printSet(w: *std.Io.Writer, title: []const u8, set: anytype) !void {
    try w.print("{s} ", .{title});
    var sep: []const u8 = "";
    inline for (@typeInfo(@TypeOf(set)).@"struct".field_names) |name| {
        if (@FieldType(@TypeOf(set), name) == bool and @field(set, name)) {
            try w.print("{s}{s}", .{ sep, name });
            sep = ",";
        }
    }
    try w.writeAll(if (sep.len == 0) "-\n" else "\n");
}

fn probe(w: *std.Io.Writer, abi: u32) !void {
    try w.print("Landlock ABI {d} (CLI supports through ABI {d})\n", .{ abi, landlock.latest_abi });
    const fixes: ?u32 = landlock.errata() catch |err| switch (err) {
        error.InvalidArgument => null,
        else => return err,
    };
    if (fixes) |mask| try w.print("errata 0x{x}\n", .{mask}) else try w.writeAll("errata unavailable\n");
    try printSet(w, "fs", landlock.Fs.supported(abi));
    try printSet(w, "net", landlock.Net.supported(abi));
    if (abi >= 6) try printSet(w, "scope", landlock.Scope.all);
    if (abi >= 7) try w.writeAll("audit flags\n");
    if (abi >= 8) try w.writeAll("tsync\n");
    if (abi >= 10) try w.writeAll("quiet rules\n");
    if (abi >= 11) try w.writeAll("atomic no_new_privs\n");
    if (abi >= 12) {
        try printSet(w, "caps", landlock.Capabilities.all);
        try printSet(w, "namespaces", landlock.Namespaces.all);
    }
    try w.flush();
}

fn printPolicy(w: *std.Io.Writer, c: *const Config, abi: u32) !void {
    const p = c.policy;
    try w.print("policy enforced in launcher on Landlock ABI {d}\n", .{abi});
    try printSet(w, "handled fs", p.fs);
    try printSet(w, "handled net", p.net);
    try printSet(w, "scoped", p.scope);
    if (p.capabilities) |caps| try printSet(w, "allowed caps", caps);
    if (p.namespaces) |ns| try printSet(w, "allowed namespaces", ns);

    var granted: landlock.Fs = .{};
    for (c.paths.items) |r| {
        try w.print("path \"{f}\" ", .{std.zig.fmtString(r.path)});
        try printSet(w, if (r.quiet) "quiet" else "requested", r.allow);
        granted = granted.with(r.allow);
    }
    var udp_bind = false;
    var udp_send = false;
    for (c.ports.items) |r| {
        try w.print("port {d} ", .{r.port});
        try printSet(w, if (r.quiet) "quiet" else "allow", r.allow);
        udp_bind = udp_bind or r.allow.bind_udp;
        udp_send = udp_send or r.allow.connect_send_udp;
    }
    inline for (@typeInfo(@TypeOf(p.quiet)).@"struct".field_names) |key| {
        const mask = @field(p.quiet, key);
        if (@backingInt(mask) != 0) try printSet(w, "quiet_" ++ key, mask);
    }
    if (p.options.log_same_exec_off) try w.writeAll("same-exec logging off\n");
    if (p.options.log_new_exec_on) try w.writeAll("new-exec logging on\n");
    if (p.options.log_subdomains_off) try w.writeAll("subdomain logging off\n");
    if (p.options.tsync) try w.writeAll("tsync on\n");
    try w.print("resolved policy ABI {d}, extra descriptors {s}\n", .{ p.requiredAbi(), if (c.keep_fds) "inherit" else "close on exec" });
    if (@backingInt(p.fs) != 0 and !p.fs.refer)
        try w.writeAll("note: cross-directory rename and link also require refer\n");
    if (p.fs.execute and !granted.execute)
        try w.writeAll("warning: execute is handled without an execute grant\n");
    if (p.fs.read_file and !granted.read_file)
        try w.writeAll("warning: read_file is handled without a read grant for the executable\n");
    if (udp_send and p.net.bind_udp and !udp_bind)
        try w.writeAll("warning: new UDP sockets need a bind grant, e.g. udp bind 0 for autobind\n");
    try w.flush();
}

fn run(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const argv = (try init.minimal.args.toSlice(arena))[1..];
    const out = std.Io.File.stdout();
    var buf: [2048]u8 = undefined;
    var stdout = out.writerStreaming(init.io, &buf);
    if (argv.len == 0) {
        try out.writeStreamingAll(init.io, usage);
        return 2;
    }
    if (argv.len == 1) {
        const cmd = argv[0];
        if (eql(cmd, "probe")) {
            try probe(&stdout.interface, try landlock.abiVersion());
            return 0;
        }
        if (eql(cmd, "help") or eql(cmd, "--help") or eql(cmd, "-h")) {
            try out.writeStreamingAll(init.io, usage ++ advanced);
            return 0;
        }
        if (eql(cmd, "version") or eql(cmd, "--version") or eql(cmd, "-v")) {
            try out.writeStreamingAll(init.io, "landlock " ++ @import("manifest").version ++ "\n");
            return 0;
        }
    }
    var args: Args = .{ .rest = argv };
    var c = parse(arena, &args) catch |err| {
        const reason = switch (err) {
            error.OutOfMemory => return err,
            error.UnknownRule => "unknown rule",
            error.DuplicateRule => "duplicate rule",
            error.InvalidRight => "unknown right",
            error.InvalidNumber => "invalid number",
            error.MissingArgument => "missing argument",
            error.ExpectedPath => "expected a path (use ./ for literal names)",
            error.UnknownCommand => "expected run, check, probe, version or help",
            error.InvalidPortOperation => "expected tcp bind/connect/none or udp bind/send/none",
            error.MissingCommand => "expected -- CMD after rules",
            error.InvalidCommand => "run takes -- CMD, check takes rules only",
        };
        std.debug.print("landlock: {s} near \"{f}\" (see help)\n", .{ reason, std.zig.fmtString(args.last) });
        return 2;
    };
    const abi = try landlock.abiVersion();
    c.resolve(abi) catch |err| switch (err) {
        error.UnsupportedAbi => {
            std.debug.print("landlock: need Landlock ABI {d}, kernel provides {d}\n", .{ c.policy.requiredAbi(), abi });
            return 125;
        },
        else => return err,
    };
    const rs = try landlock.Ruleset.init(c.policy);
    defer rs.deinit();
    for (c.paths.items) |path| rs.add(.{ .path_beneath = path }) catch |err| {
        const reason = if (err == error.InvalidArgument and @backingInt(path.allow) & ~@backingInt(c.policy.fs) != 0)
            "grant exceeds fs mask (use 'path' for exact rights)"
        else
            @errorName(err);
        std.debug.print("landlock: \"{f}\": {s}\n", .{ std.zig.fmtString(path.path), reason });
        return 125;
    };
    for (c.ports.items) |port| rs.add(.{ .net_port = port }) catch |err| {
        std.debug.print("landlock: port {d}: {s}\n", .{ port.port, @errorName(err) });
        return 125;
    };
    if (!c.keep_fds and linux.errno(linux.close_range(3, -1, .{ .CLOEXEC = true, .UNSHARE = false })) != .SUCCESS)
        return error.CannotSealDescriptors;
    try rs.restrict();
    if (c.command.len == 0) {
        try printPolicy(&stdout.interface, &c, abi);
        return 0;
    }
    const err = std.process.replace(init.io, .{ .argv = c.command });
    std.debug.print("landlock: \"{f}\": {s}\n", .{ std.zig.fmtString(c.command[0]), @errorName(err) });
    if (err == error.AccessDenied and (c.policy.fs.execute or c.policy.fs.read_file))
        std.debug.print("check read and execute access for the executable, interpreter and loader\n", .{});
    return if (err == error.FileNotFound) 127 else 126;
}

pub fn main(init: std.process.Init) u8 {
    return run(init) catch |err| {
        const reason = switch (err) {
            error.LandlockUnavailable => "Landlock unavailable (missing or filtered syscall)",
            error.LandlockDisabled => "Landlock disabled at boot",
            error.PathDefaultsNeedAbi3 => "path defaults require ABI 3 for truncation control (use 'fs supported' to opt in on older kernels)",
            error.ConflictingProtocol => "protocol set to none conflicts with a port grant or net mask",
            error.UnpairedQuietPath => "use quiet-fs with quiet-path",
            error.UnpairedQuietPort => "use quiet-net with quiet-port",
            error.InvalidQuietMask => "quiet rights must be handled by the policy",
            error.UnhandledPortRight => "port grants an operation outside the net mask",
            error.EmptyPolicy => "empty policy (see --help)",
            else => @errorName(err),
        };
        std.debug.print("landlock: {s}\n", .{reason});
        return 125;
    };
}

fn parseTest(a: std.mem.Allocator, argv: []const []const u8) !Config {
    var args: Args = .{ .rest = argv };
    return parse(a, &args);
}

const expect = std.testing.expect;
const expectError = std.testing.expectError;

test "exact names, bounded ports and command boundary" {
    try expectError(error.InvalidRight, parseSet(landlock.Fs, "read_file,"));
    try expectError(error.InvalidRight, parseSet(landlock.Net, "tcp,udp"));
    try expectError(error.InvalidRight, parseSet(landlock.Namespaces, "_0"));
    try expectError(error.InvalidRight, parseSet(landlock.Capabilities, "none,kill"));
    try expectError(error.InvalidNumber, number(u16, "65536"));
    try expectError(error.InvalidNumber, number(u16, "-1"));
    try expectError(error.InvalidNumber, number(u16, "1_000"));
    try expectError(error.InvalidNumber, number(u16, ""));
    try expect(try number(u16, "65535") == 65535);
    try expect(try number(u16, "0") == 0);
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectError(error.DuplicateRule, parseTest(a, &.{ "check", "net", "all", "net", "tcp" }));
    try expectError(error.MissingArgument, parseTest(a, &.{ "run", "ro", "--", "foo" }));
    try expectError(error.InvalidCommand, parseTest(a, &.{ "run", "ro", ".", "--" }));
    try expectError(error.InvalidCommand, parseTest(a, &.{ "run", "ro", ".", "--", "" }));
}

test "defaults, explicit policies, and ABI floors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var c = try parseTest(a, &.{ "check", "ro", ".", "tcp", "connect", "443", "udp", "bind", "0" });
    try expectError(error.PathDefaultsNeedAbi3, c.resolve(2));
    try expectError(error.UnsupportedAbi, c.resolve(6));
    var all = try parseTest(a, &.{ "check", "ro", ".", "tcp", "connect", "443", "udp", "bind", "0" });
    try all.resolve(10);
    try expect(@backingInt(all.policy.fs) == @backingInt(landlock.Fs.all));
    try expect(@backingInt(all.policy.net) == @backingInt(landlock.Net.all));
    try expect(all.ports.items.len == 2 and all.ports.items[0].allow.connect_tcp);
    var tcp = try parseTest(a, &.{ "check", "tcp", "connect", "80" });
    try tcp.resolve(4);
    try expect(@backingInt(tcp.policy.net) == @backingInt(landlock.Net.tcp) and @backingInt(tcp.policy.fs) == 0);
    var bad = try parseTest(a, &.{ "check", "tcp", "bind", "0", "net", "connect_tcp" });
    try expectError(error.UnhandledPortRight, bad.resolve(12));
    var limited = try parseTest(a, &.{ "check", "fs", "supported", "ro", "." });
    try limited.resolve(1);
    try expect(@backingInt(limited.policy.fs) == 0x1fff);
    var privs = try parseTest(a, &.{ "check", "caps", "none", "namespaces", "user,net" });
    try expectError(error.UnsupportedAbi, privs.resolve(11));
    try privs.resolve(12);
    try expect(@backingInt(privs.policy.capabilities.?) == 0);
    try expect(@backingInt(privs.policy.namespaces.?) == linux.CLONE.NEWUSER | linux.CLONE.NEWNET);
}

test "run and check share policy and stop at the first command separator" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rules = &.{ "rx", "/bin", "ro", "input a,1", "rw", "./tcp", "tcp", "connect", "443,8443", "udp", "none" };
    var run_config = try parseTest(a, &(.{"run"} ++ rules.* ++ .{ "--", "check", "--net", "--", "a b" }));
    var check_config = try parseTest(a, &(.{"check"} ++ rules.*));
    try run_config.resolve(12);
    try check_config.resolve(12);
    try std.testing.expectEqualDeep(check_config.policy, run_config.policy);
    try std.testing.expectEqualDeep(check_config.paths.items, run_config.paths.items);
    try std.testing.expectEqualDeep(check_config.ports.items, run_config.ports.items);
    try expect(check_config.command.len == 0);
    try expect(run_config.command.len == 4);
    try std.testing.expectEqualStrings("--", run_config.command[2]);
    try std.testing.expectEqualStrings("a b", run_config.command[3]);
    try std.testing.expectEqual(8443, run_config.ports.items[1].port);
    try std.testing.expectEqual(@backingInt(landlock.Net.all), @backingInt(run_config.policy.net));
}

test "reject ambiguous paths, conflicting modes, malformed ports and missing actions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectError(error.ExpectedPath, parseTest(a, &.{ "check", "ro", "rw", "." }));
    try expectError(error.ExpectedPath, parseTest(a, &.{ "check", "ro", "tsync" }));
    try expectError(error.InvalidPortOperation, parseTest(a, &.{ "check", "tcp", "send", "80" }));
    try expectError(error.InvalidPortOperation, parseTest(a, &.{ "check", "udp", "connect", "53" }));
    try expectError(error.InvalidNumber, parseTest(a, &.{ "check", "tcp", "bind", "80,,443" }));
    try expectError(error.InvalidNumber, parseTest(a, &.{ "check", "udp", "send", "53,65536" }));
    try expectError(error.UnknownRule, parseTest(a, &.{ "run", "--check", "ro", "." }));
    try expectError(error.InvalidCommand, parseTest(a, &.{ "check", "ro", ".", "--", "true" }));
    try expectError(error.MissingCommand, parseTest(a, &.{ "run", "tcp", "none" }));
    try expectError(error.UnknownCommand, parseTest(a, &.{ "ro", ".", "--", "true" }));
    try expectError(error.DuplicateRule, parseTest(a, &.{ "check", "tcp", "none", "tcp", "none" }));
    var bad = try parseTest(a, &.{ "check", "tcp", "none", "tcp", "bind", "80" });
    try expectError(error.ConflictingProtocol, bad.resolve(12));
    var other = try parseTest(a, &.{ "check", "udp", "send", "53", "udp", "none" });
    try expectError(error.ConflictingProtocol, other.resolve(12));
    var mix = try parseTest(a, &.{ "check", "net", "tcp", "udp", "none" });
    try expectError(error.ConflictingProtocol, mix.resolve(12));
}

test "quiet masks and object markers must be paired in either order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fs = try parseTest(a, &.{ "check", "ro", ".", "quiet-fs", "read_file" });
    try expectError(error.UnpairedQuietPath, fs.resolve(12));
    var path = try parseTest(a, &.{ "check", "fs", "all", "quiet-path", "." });
    try expectError(error.UnpairedQuietPath, path.resolve(12));
    var net = try parseTest(a, &.{ "check", "tcp", "none", "quiet-net", "tcp" });
    try expectError(error.UnpairedQuietPort, net.resolve(12));
    var port = try parseTest(a, &.{ "check", "tcp", "none", "quiet-port", "80" });
    try expectError(error.UnpairedQuietPort, port.resolve(12));
    var both = try parseTest(a, &.{ "check", "quiet-path", ".", "quiet-fs", "read_file", "fs", "all", "tcp", "none", "quiet-net", "tcp", "quiet-port", "80" });
    try both.resolve(10);
}

test "one command grammar, no flag forms" {
    const a = std.testing.failing_allocator;
    for ([_][]const u8{ "--check", "--probe", "--fs", "--ro", "--net", "--connect" }) |flag| {
        try expectError(error.UnknownCommand, parseTest(a, &.{ flag, "tcp" }));
        try expectError(error.UnknownRule, parseTest(a, &.{ "check", flag, "tcp" }));
        try expectError(error.UnknownRule, parseTest(a, &.{ "run", flag, "tcp", "--", "true" }));
    }
}

test "exact masks and protocol rules share grants regardless of order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var exact = try parseTest(a, &.{ "check", "port", "connect_tcp", "443,53", "port", "bind_udp", "0", "port", "connect_send_udp", "53", "net", "all" });
    var dns = try parseTest(a, &.{ "check", "tcp", "connect", "443,53", "udp", "bind", "0", "udp", "send", "53" });
    try exact.resolve(10);
    try dns.resolve(10);
    try std.testing.expectEqualDeep(exact.ports.items, dns.ports.items);
    try std.testing.expectEqualDeep(exact.policy, dns.policy);
    var unsupported = try parseTest(a, &.{ "check", "tcp", "none", "udp", "none" });
    try expectError(error.UnsupportedAbi, unsupported.resolve(9));
    var narrow = try parseTest(a, &.{ "check", "net", "connect_tcp", "tcp", "connect", "80" });
    try narrow.resolve(4);
    try std.testing.expectEqualDeep(landlock.Net{ .connect_tcp = true }, narrow.policy.net);
    var conflict = try parseTest(a, &.{ "check", "port", "bind_udp", "0", "udp", "none" });
    try expectError(error.ConflictingProtocol, conflict.resolve(10));
}
