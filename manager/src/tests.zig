//! Native unit test entry point.
//!
//! Every module carries its own `test` blocks; importing the modules here makes
//! `zig build test` collect all of them in one binary.

const app = @import("app.zig");
const ct = @import("ct.zig");
const sys = @import("sys.zig");
const entropy = @import("entropy.zig");
const kdf = @import("kdf.zig");
const bundle = @import("bundle.zig");
const state = @import("state.zig");
const txn = @import("txn.zig");
const settings = @import("settings.zig");
const config = @import("config.zig");
const recovery = @import("recovery.zig");
const sessions = @import("sessions.zig");
const hostcheck = @import("hostcheck.zig");
const http = @import("http.zig");
const redact = @import("redact.zig");
const identity = @import("identity.zig");
const status = @import("status.zig");
const runtime = @import("runtime.zig");
const api = @import("api.zig");
const helper = @import("helper.zig");
const server = @import("server.zig");
const web = @import("web_assets");

test {
    _ = app;
    _ = ct;
    _ = sys;
    _ = entropy;
    _ = kdf;
    _ = bundle;
    _ = state;
    _ = txn;
    _ = settings;
    _ = config;
    _ = recovery;
    _ = sessions;
    _ = hostcheck;
    _ = http;
    _ = redact;
    _ = identity;
    _ = status;
    _ = runtime;
    _ = api;
    _ = helper;
    _ = server;
    _ = web;
}

test "build version option is present" {
    try @import("std").testing.expect(app.manager_version.len > 0);
}
