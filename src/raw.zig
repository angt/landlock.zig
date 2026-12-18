//! Linux Landlock UAPI. All masks and ports use host byte order.
//! These functions never set no_new_privs implicitly.
const std = @import("std");
const linux = std.os.linux;
const fd_t = linux.fd_t;

pub const CreateFlags = packed struct(u32) {
    version: bool = false,
    errata: bool = false,
    _: u30 = 0,
};

pub const AddFlags = packed struct(u32) {
    quiet: bool = false,
    _: u31 = 0,
};

pub const RestrictFlags = packed struct(u32) {
    log_same_exec_off: bool = false,
    log_new_exec_on: bool = false,
    log_subdomains_off: bool = false,
    tsync: bool = false,
    no_new_privs: bool = false,
    _: u27 = 0,
};

pub const RulesetAttr = extern struct {
    handled_access_fs: u64 = 0,
    handled_access_net: u64 = 0,
    scoped: u64 = 0,
    quiet_access_fs: u64 = 0,
    quiet_access_net: u64 = 0,
    quiet_scoped: u64 = 0,
    handled_permissions: u64 = 0,
};

// Linux deliberately packs this structure to 12 bytes. Explicit field
// alignment also preserves the C layout on big-endian architectures.
pub const PathBeneath = extern struct {
    allowed_access: u64 align(1),
    parent_fd: i32 align(1),
};

pub const NetPort = extern struct {
    allowed_access: u64,
    port: u64,
};

pub const Namespace = extern struct {
    permissions: u64 = namespace_use,
    allowed_namespace_types: u64 = 0,
    quiet_namespace_types: u64 = 0,
};

pub const Capability = extern struct {
    permissions: u64 = capability_use,
    allowed_capabilities: u64 = 0,
    quiet_capabilities: u64 = 0,
};

pub const namespace_use = 1 << 0;
pub const capability_use = 1 << 1;

pub const Rule = union(enum(u32)) {
    path_beneath: PathBeneath = 1,
    net_port: NetPort = 2,
    namespace: Namespace = 3,
    capability: Capability = 4,
};

pub const Error = error{
    LandlockUnavailable,
    LandlockDisabled,
    PermissionDenied,
    InvalidArgument,
    InvalidAddress,
    AttributeTooLarge,
    BadFileDescriptor,
    InvalidFileType,
    EmptyPolicy,
    EmptyRule,
    TooManyLayers,
    TooManyRules,
    NetworkUnsupported,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    Interrupted,
    Unexpected,
};

fn check(comptime op: enum { create, add, restrict, prctl }, rc: usize) Error!u32 {
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .NOSYS => error.LandlockUnavailable,
        .OPNOTSUPP => error.LandlockDisabled,
        .ACCES, .PERM => error.PermissionDenied,
        .INVAL => error.InvalidArgument,
        .FAULT => error.InvalidAddress,
        .BADF => error.BadFileDescriptor,
        .BADFD => error.InvalidFileType,
        .NOMSG => if (op == .create) error.EmptyPolicy else error.EmptyRule,
        .@"2BIG" => if (op == .create) error.AttributeTooLarge else error.TooManyLayers,
        .OVERFLOW => error.TooManyRules,
        .AFNOSUPPORT => error.NetworkUnsupported,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM, .AGAIN => error.SystemResources,
        .INTR => error.Interrupted,
        else => error.Unexpected,
    };
}

/// With null attributes, request .version or .errata. Otherwise returns an
/// owned close-on-exec ruleset descriptor. Older kernels accept zero tails.
pub fn createRuleset(attr: ?*const RulesetAttr, flags: CreateFlags) Error!u32 {
    const size: usize = if (attr != null) @sizeOf(RulesetAttr) else 0;
    return check(.create, linux.syscall3(.landlock_create_ruleset, @intFromPtr(attr), size, @backingInt(flags)));
}

pub fn addRule(fd: fd_t, rule: Rule, flags: AddFlags) Error!void {
    const ptr = switch (rule) {
        inline else => |*attr| @intFromPtr(attr),
    };
    _ = try check(.add, linux.syscall4(.landlock_add_rule, @as(u32, @bitCast(fd)), @backingInt(rule), ptr, @backingInt(flags)));
}

/// A descriptor of -1 supports log_subdomains_off without adding a layer.
pub fn restrictSelf(fd: fd_t, flags: RestrictFlags) Error!void {
    _ = try check(.restrict, linux.syscall2(.landlock_restrict_self, @as(u32, @bitCast(fd)), @backingInt(flags)));
}

pub fn setNoNewPrivs() Error!void {
    _ = try check(.prctl, linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0));
}

test "Linux wire layout" {
    const expect = std.testing.expect;
    try expect(@sizeOf(RulesetAttr) == 56 and @offsetOf(RulesetAttr, "handled_permissions") == 48);
    try expect(@sizeOf(PathBeneath) == 12 and @offsetOf(PathBeneath, "parent_fd") == 8);
    try expect(@sizeOf(NetPort) == 16 and @offsetOf(NetPort, "port") == 8);
    try expect(@sizeOf(Namespace) == 24 and @sizeOf(Capability) == 24);
    try expect(@backingInt(RestrictFlags{ .tsync = true, .no_new_privs = true }) == 24);
}
