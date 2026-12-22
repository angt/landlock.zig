//! A Landlock ruleset owns one descriptor. Rules borrow paths and file
//! descriptors only while they are being added. No allocator or libc needed.
const std = @import("std");
const linux = std.os.linux;
const fd_t = linux.fd_t;
pub const raw = @import("raw.zig");

comptime {
    if (@import("builtin").os.tag != .linux) @compileError("landlock requires a Linux target");
}

/// Highest Landlock ABI understood by this build.
pub const latest_abi = 12;

/// Ask the running kernel. A newer kernel may report more than latest_abi.
pub fn abiVersion() raw.Error!u32 {
    return raw.createRuleset(null, .{ .version = true });
}

/// Kernel bitmask, with erratum 1 in bit 0. Old kernels return InvalidArgument.
pub fn errata() raw.Error!u32 {
    return raw.createRuleset(null, .{ .errata = true });
}

pub const Fs = packed struct(u17) {
    execute: bool = false,
    write_file: bool = false,
    read_file: bool = false,
    read_dir: bool = false,
    remove_dir: bool = false,
    remove_file: bool = false,
    make_char: bool = false,
    make_dir: bool = false,
    make_reg: bool = false,
    make_sock: bool = false,
    make_fifo: bool = false,
    make_block: bool = false,
    make_sym: bool = false,
    refer: bool = false,
    truncate: bool = false,
    ioctl_dev: bool = false,
    resolve_unix: bool = false,

    pub const all: Fs = @fromBackingInt(std.math.maxInt(u17));
    pub const ro: Fs = .{ .read_file = true, .read_dir = true };
    pub const rx: Fs = ro.with(.{ .execute = true });
    /// Ordinary files, directories and symlinks. No special file creation,
    /// executable access, device ioctls or pathname socket resolution.
    pub const rw: Fs = ro.with(.{
        .write_file = true,
        .truncate = true,
        .remove_dir = true,
        .remove_file = true,
        .make_dir = true,
        .make_reg = true,
        .make_sym = true,
        .refer = true,
    });
    pub const rwx: Fs = rw.with(.{ .execute = true });

    pub fn with(self: Fs, extra: Fs) Fs {
        return @fromBackingInt(@backingInt(self) | @backingInt(extra));
    }

    /// Explicit opt-in to a variable policy. Unknown future bits stay clear.
    pub fn supported(abi: u32) Fs {
        if (abi == 0) return .{};
        var fs: Fs = .all;
        fs.refer = abi >= 2;
        fs.truncate = abi >= 3;
        fs.ioctl_dev = abi >= 5;
        fs.resolve_unix = abi >= 9;
        return fs;
    }

    const file: Fs = .{
        .read_file = true,
        .write_file = true,
        .execute = true,
        .truncate = true,
        .ioctl_dev = true,
        .resolve_unix = true,
    };
};

pub const Net = packed struct(u4) {
    bind_tcp: bool = false,
    connect_tcp: bool = false,
    bind_udp: bool = false,
    connect_send_udp: bool = false,

    pub const tcp: Net = .{ .bind_tcp = true, .connect_tcp = true };
    pub const udp: Net = .{ .bind_udp = true, .connect_send_udp = true };
    pub const all: Net = @fromBackingInt(std.math.maxInt(u4));

    pub fn supported(abi: u32) Net {
        return if (abi >= 10) .all else if (abi >= 4) .tcp else .{};
    }
};

pub const Scope = packed struct(u2) {
    abstract_unix_socket: bool = false,
    signal: bool = false,

    pub const all: Scope = .{ .abstract_unix_socket = true, .signal = true };
};

/// CLONE_NEW* values are sparse. Use Linux's bit positions, including NEWTIME.
/// Keep the padding bits clear. Use raw.Namespace for newer kernel flags.
pub const Namespaces = packed struct(u31) {
    _0: u7 = 0,
    time: bool = false,
    _8: u9 = 0,
    mount: bool = false,
    _18: u7 = 0,
    cgroup: bool = false,
    uts: bool = false,
    ipc: bool = false,
    user: bool = false,
    pid: bool = false,
    net: bool = false,

    pub const all: Namespaces = .{
        .time = true,
        .mount = true,
        .cgroup = true,
        .uts = true,
        .ipc = true,
        .user = true,
        .pid = true,
        .net = true,
    };
};

/// Capability numbers 0 through CAP_CHECKPOINT_RESTORE.
pub const Capabilities = packed struct(u41) {
    chown: bool = false,
    dac_override: bool = false,
    dac_read_search: bool = false,
    fowner: bool = false,
    fsetid: bool = false,
    kill: bool = false,
    setgid: bool = false,
    setuid: bool = false,
    setpcap: bool = false,
    linux_immutable: bool = false,
    net_bind_service: bool = false,
    net_broadcast: bool = false,
    net_admin: bool = false,
    net_raw: bool = false,
    ipc_lock: bool = false,
    ipc_owner: bool = false,
    sys_module: bool = false,
    sys_rawio: bool = false,
    sys_chroot: bool = false,
    sys_ptrace: bool = false,
    sys_pacct: bool = false,
    sys_admin: bool = false,
    sys_boot: bool = false,
    sys_nice: bool = false,
    sys_resource: bool = false,
    sys_time: bool = false,
    sys_tty_config: bool = false,
    mknod: bool = false,
    lease: bool = false,
    audit_write: bool = false,
    audit_control: bool = false,
    setfcap: bool = false,
    mac_override: bool = false,
    mac_admin: bool = false,
    syslog: bool = false,
    wake_alarm: bool = false,
    block_suspend: bool = false,
    audit_read: bool = false,
    perfmon: bool = false,
    bpf: bool = false,
    checkpoint_restore: bool = false,

    pub const all: Capabilities = @fromBackingInt(std.math.maxInt(u41));
};

/// A grant or an audit marker. Names and descriptors are borrowed until the
/// rule has been added. The same values work in Policy.rules and Ruleset.add.
pub const Rule = union(enum) {
    path_beneath: Path,
    descriptor: struct { fd: fd_t, allow: Fs, quiet: bool = false },
    net_port: Port,

    pub const Path = struct {
        path: []const u8,
        dir_fd: fd_t = linux.AT.FDCWD,
        allow: Fs,
        quiet: bool = false,
    };

    pub const Port = struct {
        port: u16,
        allow: Net,
        quiet: bool = false,
    };

    /// Resolve a name relative to the working directory when the rule is added.
    /// On files, all three path and descriptor helpers drop directory rights.
    /// A grant of only directory rights on a file fails with NotDir.
    pub fn path(name: []const u8, allow: Fs) Rule {
        return pathAt(linux.AT.FDCWD, name, allow);
    }

    /// Uses openat semantics. Absolute names ignore dir_fd and symlinks are followed.
    pub fn pathAt(dir_fd: fd_t, name: []const u8, allow: Fs) Rule {
        return .{ .path_beneath = .{ .dir_fd = dir_fd, .path = name, .allow = allow } };
    }

    /// Use a file or directory already opened by the caller.
    pub fn fd(handle: fd_t, allow: Fs) Rule {
        return .{ .descriptor = .{ .fd = handle, .allow = allow } };
    }

    /// The port number is in host byte order. Zero requests an ephemeral bind.
    pub fn port(number: u16, allow: Net) Rule {
        return .{ .net_port = .{ .port = number, .allow = allow } };
    }

    /// Mark this object for Policy.quiet, preserving any granted rights.
    pub fn quiet(rule: Rule) Rule {
        var result = rule;
        switch (result) {
            inline else => |*r| r.quiet = true,
        }
        return result;
    }
};

/// fs and net select operations to deny by default. Rules grant exceptions.
/// Handling any filesystem right also denies cross-directory links and
/// renames unless refer is handled and granted on both directories.
/// For capabilities and namespaces, null leaves the category unhandled
/// and an empty set denies every member.
pub const Policy = struct {
    fs: Fs = .{},
    net: Net = .{},
    scope: Scope = .{},
    capabilities: ?Capabilities = null,
    namespaces: ?Namespaces = null,
    rules: []const Rule = &.{},
    options: Options = .{},
    /// Filesystem and network suppression applies only to objects marked with
    /// Rule.quiet. The other categories need no per-object marker.
    quiet: struct {
        fs: Fs = .{},
        net: Net = .{},
        scope: Scope = .{},
        capabilities: Capabilities = .{},
        namespaces: Namespaces = .{},
    } = .{},

    /// Minimum ABI for the handled sets and enforcement options of a valid policy.
    pub fn requiredAbi(p: Policy) u32 {
        return @max(p.options.requiredAbi(), p.rulesetAbi());
    }

    fn rulesetAbi(p: Policy) u32 {
        if (p.capabilities != null or p.namespaces != null) return 12;
        if (p.net.bind_udp or p.net.connect_send_udp or
            @backingInt(p.quiet.fs) | @backingInt(p.quiet.net) | @backingInt(p.quiet.scope) != 0) return 10;
        if (p.fs.resolve_unix) return 9;
        if (@backingInt(p.scope) != 0) return 6;
        if (p.fs.ioctl_dev) return 5;
        if (@backingInt(p.net) != 0) return 4;
        if (p.fs.truncate) return 3;
        if (p.fs.refer) return 2;
        return 1;
    }

    fn attributes(p: Policy) !raw.RulesetAttr {
        const q = p.quiet;
        // Linux silently ignores unknown namespace bits, including unrelated
        // clone flags passed through @fromBackingInt.
        const ns = @backingInt(p.namespaces orelse Namespaces{}) | @backingInt(q.namespaces);
        if (ns & ~@backingInt(Namespaces.all) != 0) return error.InvalidNamespaceMask;
        if (@backingInt(q.fs) & ~@backingInt(p.fs) != 0 or
            @backingInt(q.net) & ~@backingInt(p.net) != 0 or
            @backingInt(q.scope) & ~@backingInt(p.scope) != 0 or
            (p.capabilities == null and @backingInt(q.capabilities) != 0) or
            (p.namespaces == null and @backingInt(q.namespaces) != 0)) return error.InvalidQuietMask;
        var attr: raw.RulesetAttr = .{
            .handled_access_fs = @backingInt(p.fs),
            .handled_access_net = @backingInt(p.net),
            .scoped = @backingInt(p.scope),
            .quiet_access_fs = @backingInt(q.fs),
            .quiet_access_net = @backingInt(q.net),
            .quiet_scoped = @backingInt(q.scope),
        };
        if (p.capabilities != null) attr.handled_permissions |= raw.capability_use;
        if (p.namespaces != null) attr.handled_permissions |= raw.namespace_use;
        if (attr.handled_access_fs | attr.handled_access_net | attr.scoped | attr.handled_permissions == 0)
            return error.EmptyPolicy;
        return attr;
    }
};

/// Enforcement settings. The default applies to the calling thread.
pub const Options = struct {
    /// Set to 11 or higher to require atomic no_new_privs.
    min_abi: u32 = 1,
    /// Replace the Landlock domain and logging configuration of all sibling
    /// threads with the caller's new configuration (ABI 8).
    tsync: bool = false,
    log_same_exec_off: bool = false,
    log_new_exec_on: bool = false,
    log_subdomains_off: bool = false,

    pub fn requiredAbi(o: Options) u32 {
        const logging = o.log_same_exec_off or o.log_new_exec_on or o.log_subdomains_off;
        return @max(o.min_abi, @as(u32, if (o.tsync) 8 else if (logging) 7 else 1));
    }
};

/// Owns one descriptor. The initial rules are consumed before init returns.
/// Do not copy an active ruleset or mutate it concurrently with enforcement.
pub const Ruleset = struct {
    fd: fd_t,
    abi: u32,
    /// Copied from the policy. May be changed between calls to restrict.
    options: Options = .{},

    pub fn init(policy: Policy) !Ruleset {
        const attr = try policy.attributes();
        const abi = try abiVersion();
        if (abi < policy.requiredAbi()) return error.UnsupportedAbi;
        const self: Ruleset = .{
            .fd = @intCast(try raw.createRuleset(&attr, .{})),
            .abi = abi,
            .options = policy.options,
        };
        errdefer self.deinit();
        if (policy.namespaces) |ns| {
            const quiet = @backingInt(policy.quiet.namespaces);
            if (@backingInt(ns) | quiet != 0) try raw.addRule(self.fd, .{ .namespace = .{
                .allowed_namespace_types = @backingInt(ns),
                .quiet_namespace_types = quiet,
            } }, .{});
        }
        if (policy.capabilities) |caps| {
            const quiet = @backingInt(policy.quiet.capabilities);
            if (@backingInt(caps) | quiet != 0) try raw.addRule(self.fd, .{ .capability = .{
                .allowed_capabilities = @backingInt(caps),
                .quiet_capabilities = quiet,
            } }, .{});
        }
        for (policy.rules) |rule| try self.add(rule);
        return self;
    }

    pub fn deinit(self: Ruleset) void {
        _ = linux.close(self.fd);
    }

    /// Add one rule. If this fails, previously added rules are still present.
    pub fn add(self: Ruleset, rule: Rule) !void {
        switch (rule) {
            .path_beneath => |r| {
                const fd = try openPath(r.dir_fd, r.path);
                defer _ = linux.close(fd);
                try self.addFd(fd, r.allow, r.quiet);
            },
            .descriptor => |r| try self.addFd(r.fd, r.allow, r.quiet),
            .net_port => |r| try raw.addRule(self.fd, .{ .net_port = .{
                .port = r.port,
                .allowed_access = @backingInt(r.allow),
            } }, .{ .quiet = r.quiet }),
        }
    }

    // Use the same pinned object for the type check and the grant. Directory
    // rights in presets such as .ro do not apply to leaf files.
    fn addFd(self: Ruleset, fd: fd_t, allow: Fs, quiet: bool) !void {
        var mask = @backingInt(allow);
        if (mask & ~@backingInt(Fs.file) != 0) {
            var st: linux.Statx = undefined;
            _ = try pathResult(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st));
            if (!st.mask.TYPE) return error.MissingFileType;
            if (!linux.S.ISDIR(st.mode)) {
                mask &= @backingInt(Fs.file);
                if (mask == 0) return error.NotDir;
            }
        }
        try raw.addRule(self.fd, .{ .path_beneath = .{ .parent_fd = fd, .allowed_access = mask } }, .{ .quiet = quiet });
    }

    /// Apply a snapshot of the ruleset to the calling thread and its future
    /// children. See Options.tsync for existing threads. Later additions to
    /// the ruleset do not change this layer. Already-open files retain access.
    /// Irreversible. Before ABI 11, no_new_privs may remain set on error.
    pub fn restrict(self: Ruleset) !void {
        const o = self.options;
        if (self.abi < o.requiredAbi()) return error.UnsupportedAbi;
        if (self.abi < 11) try raw.setNoNewPrivs();
        try raw.restrictSelf(self.fd, .{
            .log_same_exec_off = o.log_same_exec_off,
            .log_new_exec_on = o.log_new_exec_on,
            .log_subdomains_off = o.log_subdomains_off,
            .tsync = o.tsync,
            .no_new_privs = self.abi >= 11,
        });
    }
};

/// Apply a complete layer and close the ruleset descriptor on every path.
/// The same thread, descriptor and no_new_privs caveats as Ruleset.restrict apply.
pub fn restrict(policy: Policy) !void {
    const ruleset = try Ruleset.init(policy);
    defer ruleset.deinit();
    try ruleset.restrict();
}

// Keep the pathname buffer off the descriptor and port paths.
noinline fn openPath(dir_fd: fd_t, path: []const u8) !fd_t {
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    const name = try std.posix.toPosixPath(path);
    return pathResult(linux.openat(dir_fd, &name, .{ .PATH = true, .CLOEXEC = true }, 0));
}

fn pathResult(rc: usize) !fd_t {
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .NOENT => error.FileNotFound,
        .ACCES, .PERM => error.PermissionDenied,
        .NOTDIR => error.NotDir,
        .LOOP => error.SymLinkLoop,
        .NAMETOOLONG => error.NameTooLong,
        .BADF => error.BadFileDescriptor,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM => error.SystemResources,
        .NOSYS => error.SystemCallUnavailable,
        .INTR => error.Interrupted,
        else => error.Unexpected,
    };
}

test "all supported sets require exactly the advertised ABI" {
    const expect = std.testing.expect;
    const masks = [_]u64{ 0, 0x1fff, 0x3fff, 0x7fff, 0x7fff, 0xffff, 0xffff, 0xffff, 0xffff, 0x1ffff, 0x1ffff, 0x1ffff, 0x1ffff };
    for (masks, 0..) |mask, i| {
        const abi: u32 = @intCast(i);
        try expect(@backingInt(Fs.supported(abi)) == mask);
        try expect(@backingInt(Net.supported(abi)) == @as(u64, if (abi < 4) 0 else if (abi < 10) 3 else 15));
        const p: Policy = .{ .fs = .supported(abi), .net = .supported(abi) };
        if (abi != 0) try expect(p.requiredAbi() <= abi);
    }
    try expect(@backingInt(Fs.supported(100)) == @backingInt(Fs.all));
    try expect(@backingInt(Fs.rw) & @backingInt(Fs.rx) == @backingInt(Fs.ro));
    try expect(@backingInt(Fs.rwx) == @backingInt(Fs.rw) | 1);
    try expect(@bitSizeOf(Capabilities) == linux.CAP.LAST_CAP + 1);
}

test "invalid policies are rejected before creating a descriptor" {
    try std.testing.expectError(error.EmptyPolicy, Ruleset.init(.{}));
    try std.testing.expectError(error.InvalidQuietMask, Ruleset.init(.{ .fs = .ro, .quiet = .{ .fs = .rw } }));
    try std.testing.expectError(error.InvalidQuietMask, Ruleset.init(.{ .quiet = .{ .capabilities = .{ .kill = true } } }));
    const p: Policy = .{ .capabilities = .{}, .namespaces = .{} };
    try std.testing.expectEqual(3, (try p.attributes()).handled_permissions);
    try std.testing.expectEqual(12, p.requiredAbi());
    const fake: Ruleset = .{ .fd = -1, .abi = 7, .options = .{ .tsync = true } };
    try std.testing.expectError(error.UnsupportedAbi, fake.restrict());
    try std.testing.expectError(error.InvalidPath, fake.add(.path("/tmp\x00/a", .ro)));
    try std.testing.expectError(error.NameTooLong, fake.add(.path(&@as([std.posix.PATH_MAX]u8, @splat('x')), .ro)));
}

test "namespace masks reject unrelated clone flags" {
    const invalid: Namespaces = @fromBackingInt(linux.CLONE.VM | linux.CLONE.NEWNET);
    try std.testing.expectError(error.InvalidNamespaceMask, Ruleset.init(.{ .namespaces = invalid }));
    try std.testing.expectError(error.InvalidNamespaceMask, Ruleset.init(.{ .namespaces = .{}, .quiet = .{ .namespaces = invalid } }));
}

test "every capability and namespace uses its Linux bit number" {
    @setEvalBranchQuota(10000);
    inline for (@typeInfo(Capabilities).@"struct".field_names) |name| {
        const upper = comptime blk: {
            var buf: [name.len]u8 = undefined;
            _ = std.ascii.upperString(&buf, name);
            break :blk buf;
        };
        try std.testing.expectEqual(@field(linux.CAP, &upper), @bitOffsetOf(Capabilities, name));
    }
    const ns = linux.CLONE;
    const names = .{ "time", "mount", "cgroup", "uts", "ipc", "user", "pid", "net" };
    const bits = .{ ns.NEWTIME, ns.NEWNS, ns.NEWCGROUP, ns.NEWUTS, ns.NEWIPC, ns.NEWUSER, ns.NEWPID, ns.NEWNET };
    inline for (names, bits) |name, bit| {
        try std.testing.expectEqual(bit, 1 << @bitOffsetOf(Namespaces, name));
        try std.testing.expect(@field(Namespaces.all, name));
    }
}

test "ABI requirements are independent of the host" {
    const expect = std.testing.expectEqual;
    try expect(1, (Policy{ .fs = .ro }).requiredAbi());
    try expect(2, (Policy{ .fs = .{ .refer = true } }).requiredAbi());
    try expect(3, (Policy{ .fs = .rw }).requiredAbi());
    try expect(4, (Policy{ .net = .tcp }).requiredAbi());
    try expect(5, (Policy{ .fs = .{ .ioctl_dev = true } }).requiredAbi());
    try expect(6, (Policy{ .scope = .all }).requiredAbi());
    try expect(7, (Policy{ .options = .{ .log_subdomains_off = true } }).requiredAbi());
    try expect(8, (Policy{ .net = .tcp, .options = .{ .tsync = true } }).requiredAbi());
    try expect(9, (Policy{ .fs = .all }).requiredAbi());
    try expect(10, (Policy{ .net = .udp }).requiredAbi());
    try expect(10, (Policy{ .fs = .ro, .quiet = .{ .fs = .ro } }).requiredAbi());
    try expect(11, (Policy{ .fs = .all, .options = .{ .min_abi = 11, .tsync = true } }).requiredAbi());
    try expect(12, (Policy{ .namespaces = .{} }).requiredAbi());
    try expect(12, (Policy{ .capabilities = .{} }).requiredAbi());
}

test "quiet markers preserve grants and descriptor identity" {
    const rules: []const Rule = &.{
        .quiet(.path("cache", .{})),
        .quiet(.pathAt(7, "data", .rx)),
        .quiet(.fd(8, .rw)),
        .quiet(.port(53, .udp)),
    };
    for (rules) |rule| switch (rule) {
        inline else => |r| try std.testing.expect(r.quiet),
    };
    try std.testing.expectEqual(linux.AT.FDCWD, rules[0].path_beneath.dir_fd);
    try std.testing.expectEqual(7, rules[1].path_beneath.dir_fd);
    try std.testing.expectEqualDeep(Fs.rx, rules[1].path_beneath.allow);
    try std.testing.expectEqual(8, rules[2].descriptor.fd);
    try std.testing.expectEqualDeep(Fs.rw, rules[2].descriptor.allow);
    try std.testing.expectEqual(53, rules[3].net_port.port);
    try std.testing.expectEqualDeep(Net.udp, rules[3].net_port.allow);
}

test "all quiet masks are checked against handled categories" {
    const invalid = std.testing.expectError;
    try invalid(error.InvalidQuietMask, Ruleset.init(.{ .net = .tcp, .quiet = .{ .net = .udp } }));
    try invalid(error.InvalidQuietMask, Ruleset.init(.{ .quiet = .{ .scope = .all } }));
    try invalid(error.InvalidQuietMask, Ruleset.init(.{ .quiet = .{ .namespaces = .all } }));
    const p: Policy = .{
        .fs = .all,
        .net = .tcp,
        .scope = .all,
        .quiet = .{ .fs = .ro, .net = .tcp, .scope = .{ .signal = true } },
    };
    const attr = try p.attributes();
    try std.testing.expectEqual(@backingInt(Fs.ro), attr.quiet_access_fs);
    try std.testing.expectEqual(@backingInt(Net.tcp), attr.quiet_access_net);
    try std.testing.expectEqual(2, attr.quiet_scoped);
}
