const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib = b.addModule("landlock", .{
        .root_source_file = b.path("src/landlock.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "landlock",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "landlock", .module = lib }},
        }),
    });
    exe.root_module.addAnonymousImport("manifest", .{
        .root_source_file = b.path("build.zig.zon"),
    });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.addPassthruArgs();
    b.step("run", "Run landlock").dependOn(&run.step);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&exe.step);
    for ([_]*std.Build.Module{ lib, exe.root_module }) |mod| {
        const tests = b.addTest(.{ .root_module = mod });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
