# landlock.zig

A Zig library and CLI for
[Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html).

Sandbox processes and restrict filesystem access, network operations,
IPC, capabilities and namespaces without root privileges.

Supports Landlock ABI 1 through 12. Pure Zig, no libc, no dependencies.

## CLI

Build with Zig 0.17.1.

```sh
zig build -Doptimize=small -p ~/.local
```

```sh
# Check kernel support
landlock probe

# Run tests without TCP access
landlock run tcp none -- make test

# Allow TCP connections to ports 80 and 443
landlock run tcp connect 80,443 -- ./client

# Allow a server to bind to port 8080
landlock run tcp bind 8080 udp none -- ./server

# Restrict a static executable to its input and output directories
landlock run rx ./app ro input rw output -- ./app

# Deny capability and namespace use
landlock run caps none namespaces none -- ./worker

# Check a policy before running it
landlock check rx ./app ro input rw output tcp none
```

| Rule               | Effect                       |
| ------------------ | ---------------------------- |
| `ro PATH`          | Read                         |
| `rw PATH`          | Read and write               |
| `rx PATH`          | Read and execute             |
| `rwx PATH`         | Read, write and execute      |
| `tcp none`         | Deny TCP bind and connect    |
| `udp none`         | Deny UDP bind and send       |
| `tcp bind PORTS`   | Allow TCP binds              |
| `tcp connect PORTS`| Allow TCP connections        |
| `udp bind PORTS`   | Allow UDP binds              |
| `udp send PORTS`   | Allow UDP connect and send   |
| `scope LIST`       | Restrict IPC                 |
| `caps LIST`        | Allow selected capabilities  |
| `namespaces LIST`  | Allow selected namespaces    |

Rules are additive. Paths must exist. Dynamically linked executables
also need access to their loader and libraries.

Run `landlock help` for all available rules and options.

## Library

```sh
zig fetch --save git+https://github.com/angt/landlock.zig
```

In `build.zig`:

```zig
const dep = b.dependency("landlock", .{
    .target = target,
    .optimize = optimize,
});

exe.root_module.addImport("landlock", dep.module("landlock"));
```

### Restrict the current process

```zig
const landlock = @import("landlock");

pub fn main() !void {
    try landlock.restrict(.{
        .fs = .all,
        .net = .tcp,
        .rules = &.{
            .path("input", .ro),
            .path("output", .rw),
            .port(443, .{ .connect_tcp = true }),
        },
    });

    // Your application runs sandboxed from here.
}
```

### Build a ruleset dynamically

```zig
const rs = try landlock.Ruleset.init(.{
    .fs = .all,
    .net = .tcp,
});
defer rs.deinit();

try rs.add(.path("input", .ro));
try rs.add(.path("output", .rw));
try rs.add(.port(443, .{ .connect_tcp = true }));

try rs.restrict();
```

The library requires no allocator. Use `landlock.abiVersion()` to query
kernel support and `landlock.raw` to access the underlying system calls.

Restrictions are irreversible and apply to the calling thread and its
future children. Use `.options = .{ .tsync = true }` to include existing
threads.
