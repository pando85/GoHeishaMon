//! HTTPS server: Mbed TLS over Zig-managed TCP sockets.
//!
//! One connection at a time, one request per connection, everything bounded:
//! fixed buffers, monotonic deadlines, no keep-alive, no allocation on the
//! request path. This loop is where the manager's own CPU/memory/connection
//! limits live (docs/device-management.md), so it cannot starve the serial loop.

const std = @import("std");
const c = @import("mbedtls.zig").c;
const app = @import("app.zig");
const sys = @import("sys.zig");
const api = @import("api.zig");
const http = @import("http.zig");
const entropy = @import("entropy.zig");
const identity = @import("identity.zig");
const runtime = @import("runtime.zig");

pub const Error = error{ ConfigFailed, BindFailed, NoIdentity, Io };

const Bio = struct {
    fd: sys.Fd,
    deadline_ms: u64,
};

fn bio_recv(ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    const n = sys.recvSome(b.fd, buf[0..len], b.deadline_ms) catch |e| {
        return if (e == error.Closed) 0 else c.MBEDTLS_ERR_SSL_TIMEOUT;
    };
    return @intCast(n);
}

fn bio_send(ctx: ?*anyopaque, buf: [*c]const u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    sys.sendAll(b.fd, buf[0..len], b.deadline_ms) catch return c.MBEDTLS_ERR_SSL_TIMEOUT;
    return @intCast(len);
}

pub const Server = struct {
    conf: c.mbedtls_ssl_config,
    material: identity.Material,
    listen_fd: sys.Fd,
    port: u16,
    rt: *runtime.Runtime,
    running: bool = true,
    /// Absolute CLOCK_MONOTONIC deadline for the connection being served. Every
    /// per-phase timeout is clamped to it, so no client can keep a connection
    /// open by trickling bytes slower than any single read timeout.
    deadline_ms: u64 = 0,

    /// Static buffers: one connection at a time, sizes are the documented limits.
    head: [app.max_head_bytes]u8 = undefined,
    body: [app.max_body_bytes]u8 = undefined,
    scratch: api.Scratch = .{},

    pub fn start(rt: *runtime.Runtime, address: []const u8, port: u16) !*Server {
        const self = &instance;
        self.* = .{
            .conf = undefined,
            .material = undefined,
            .listen_fd = -1,
            .port = 0,
            .rt = rt,
        };

        c.mbedtls_ssl_config_init(&self.conf);
        if (c.mbedtls_ssl_config_defaults(
            &self.conf,
            c.MBEDTLS_SSL_IS_SERVER,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        ) != 0) return error.ConfigFailed;
        c.mbedtls_ssl_conf_min_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);
        c.mbedtls_ssl_conf_max_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);
        c.mbedtls_ssl_conf_rng(&self.conf, entropy.drbgRandom, entropy.drbgCtx());

        self.material = identity.load(rt.cfg.identity_dir) catch return error.NoIdentity;
        if (c.mbedtls_ssl_conf_own_cert(&self.conf, &self.material.cert, &self.material.key) != 0) {
            return error.ConfigFailed;
        }
        // Browsers present no certificate in M2; session tickets and renegotiation
        // are not compiled into this configuration at all.
        c.mbedtls_ssl_conf_authmode(&self.conf, c.MBEDTLS_SSL_VERIFY_NONE);

        const bound = sys.listenTcp(address, port, app.listen_backlog);
        if (bound.fd < 0) return error.BindFailed;
        self.listen_fd = bound.fd;
        self.port = bound.port;
        self.running = true;
        return self;
    }

    pub fn stop(self: *Server) void {
        self.running = false;
    }

    pub fn run(self: *Server) void {
        while (self.running) {
            self.serveOne(self.nextWait()) catch |e| switch (e) {
                error.WouldBlock => {},
                else => sys.logMsg("server", "connection error"),
            };
        }
    }

    /// How long to wait for the next connection. An idle device waits the full
    /// connect_wait_ms; a device in a confirmation window wakes up every tick,
    /// because the window's deadline is a fact about time and not about traffic:
    /// nobody is going to knock, the whole point is that the operator's new path
    /// does not answer.
    fn nextWait(self: *Server) u64 {
        var e = self.rt.engine();
        if (e.hasOpen()) return app.txn_tick_ms;
        // An update in flight is a second reason to wake on a schedule: the download advances
        // one bounded chunk per tick and probation samples have their own deadlines, and both
        // are time facts rather than traffic. A device nobody is talking to still has to
        // finish deciding about its own firmware.
        if (self.rt.updateBusy()) return app.txn_tick_ms;
        return app.connect_wait_ms;
    }

    /// Time-driven work, done between connections: restore anything whose window
    /// elapsed, and pick up TLS material a committed change made stale.
    fn tick(self: *Server) void {
        if (self.rt.tls_dirty) self.reloadTls();
        const now = sys.monotonicMs();
        var e = self.rt.engine();
        if (e.hasOpen() and now >= self.rt.last_tick_ms + app.txn_tick_ms) {
            // Do not reconcile while a local enrollment owns the state tree.
            if (sys.enrollTryLock(self.rt.cfg.state_dir)) |fd| {
                defer sys.enrollUnlock(fd);
                _ = self.rt.reconcile(now);
            }
        }
        self.rt.tickUpdate(now);
    }

    /// Re-issue and adopt the certificate for the current hostname. The key is
    /// reused, so an operator who pinned the old one still has a way to verify the
    /// new one through the same chain of trust (docs/m3-config-recovery.md §4.3).
    fn reloadTls(self: *Server) void {
        self.rt.tls_dirty = false;
        if (!self.rt.enrolled()) return;
        // Retire first: identity.ensure() is verify-or-create, and a certificate
        // that merely has the old hostname in it is perfectly valid, so without
        // this step it would be reported as "present" and never change.
        identity.retire(self.rt.cfg.identity_dir) catch {
            sys.logMsg("tls", "certificate retire failed");
            return;
        };
        const opts = identity.Options{
            .identity_dir = self.rt.cfg.identity_dir,
            .device_id = self.rt.device_id,
            .hostname = self.rt.cfg.hostname,
        };
        const st = identity.ensure(opts) catch |e| {
            sys.logMsg("tls", @errorName(e));
            return;
        };
        if (st != .created) {
            // The file came back without being written (a concurrent enrol, or the
            // retire did not take). Leave the running material alone.
            sys.logMsg("tls", "certificate unchanged");
            return;
        }
        // In place: the SSL config holds pointers into these two structs, so a
        // reload has to change their contents rather than swap objects out.
        identity.reload(&self.material, self.rt.cfg.identity_dir) catch |e| {
            sys.logMsg("tls", @errorName(e));
            return;
        };
        // A re-issue changes the certificate, so it changes the fingerprint an
        // operator may have pinned. That is unavoidable and it is in the docs: the
        // new value is on the status page and in every recovery export, and the
        // private key - the part that would break trust completely - does not move.
        sys.logMsg("tls", "certificate re-issued for the current hostname");
    }

    /// Accept and fully handle one connection. Exposed separately so tests can
    /// drive an exact number of connections.
    pub fn serveOne(self: *Server, wait_ms: u64) !void {
        // First the time-driven work, whether or not anyone knocked. A confirmation window
        // that elapses, a download that is due for its next chunk and a probation sample that
        // is due are all facts about time: on a device nobody is talking to, an update that
        // only advances while the console is open is not an update path, and a change that is
        // only reverted when someone reconnects is not a safety net.
        self.tick();
        const fd = sys.accept(self.listen_fd, wait_ms) catch return error.WouldBlock;
        defer sys.closeFd(fd);
        // And again after the connection was set up: the wait itself can have been long
        // enough for a deadline to pass, and the answer to "is a restore due?" must not depend
        // on when a client shows up.
        self.tick();
        // Where this connection arrived at, from the kernel. This is the only way
        // the confirmation gate can learn anything about the operator's path: the
        // request's own Host header is attacker-chosen.
        const local_ip = sys.localIpv4(fd);
        self.serveConn(fd, local_ip);
    }

    pub fn serveConn(self: *Server, fd: sys.Fd, local_ip: ?[4]u8) void {
        const t0 = sys.monotonicMs();
        self.deadline_ms = t0 +% app.request_deadline_ms;
        var ssl = c.mbedtls_ssl_context{};
        c.mbedtls_ssl_init(&ssl);
        defer c.mbedtls_ssl_free(&ssl);

        if (c.mbedtls_ssl_setup(&ssl, &self.conf) != 0) {
            sys.logMsg("server", "ssl_setup failed");
            return;
        }
        var bio = Bio{ .fd = fd, .deadline_ms = t0 +% app.handshake_timeout_ms };
        c.mbedtls_ssl_set_bio(&ssl, &bio, bio_send, bio_recv, null);

        var guard: usize = 0;
        while (guard < 64) : (guard += 1) {
            const r = c.mbedtls_ssl_handshake(&ssl);
            if (r == 0) break;
            if (r == c.MBEDTLS_ERR_SSL_WANT_READ or r == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            sys.logCode("server", "handshake failed", r);
            return;
        } else return;

        bio.deadline_ms = @min(sys.monotonicMs() +% app.read_timeout_ms, self.deadline_ms);

        var head_len: usize = 0;
        var rounds: usize = 0;
        var content_length: usize = 0;
        var head_done = false;
        while (!head_done) {
            if (rounds >= app.max_read_rounds) return;
            if (sys.monotonicMs() > self.deadline_ms) return;
            rounds += 1;
            if (head_len >= self.head.len) {
                self.send(&ssl, oversizedResponse());
                return;
            }
            const r = c.mbedtls_ssl_read(&ssl, self.head[head_len..].ptr, self.head.len - head_len);
            if (r == c.MBEDTLS_ERR_SSL_WANT_READ) continue;
            if (r == 0 or r == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY or r == c.MBEDTLS_ERR_SSL_CONN_EOF) return;
            if (r < 0) {
                sys.logCode("server", "read failed", r);
                return;
            }
            head_len += @intCast(r);
            if (head_len > app.max_head_bytes) {
                self.send(&ssl, oversizedResponse());
                return;
            }
            if (content_length == 0) {
                switch (api.findContentLength(self.head[0..head_len])) {
                    .ok => |cl| content_length = cl,
                    .too_large => {
                        self.send(&ssl, entityTooLargeResponse());
                        return;
                    },
                    .invalid => {
                        self.send(&ssl, badRequestResponse());
                        return;
                    },
                    .absent => {},
                }
            }
            if (!http.headComplete(self.head[0..head_len])) continue;
            head_done = true;
        }

        // A client that writes the head and the body together delivers both in one
        // TLS record, so the bytes after the terminator are already the beginning of
        // the body. Ignoring them would make every small POST wait for data that is
        // never coming and then hang up: browsers do exactly this.
        var body_len: usize = 0;
        const sep = std.mem.indexOf(u8, self.head[0..head_len], "\r\n\r\n") orelse return;
        const already = head_len - (sep + 4);
        if (already > 0 and content_length > 0) {
            const keep = @min(already, content_length);
            @memcpy(self.body[0..keep], self.head[sep + 4 ..][0..keep]);
            body_len = keep;
        }
        while (body_len < content_length) {
            if (rounds >= app.max_read_rounds * 4) return;
            if (sys.monotonicMs() > self.deadline_ms) return;
            rounds += 1;
            if (body_len >= self.body.len) return;
            const r = c.mbedtls_ssl_read(&ssl, self.body[body_len..].ptr, self.body.len - body_len);
            if (r == c.MBEDTLS_ERR_SSL_WANT_READ) continue;
            if (r <= 0) return;
            body_len += @intCast(r);
        }

        // Serialize with local enrollment: a CLI import/recovery holds the same lock,
        // so the API never reads a half-written credential or races a ownership change.
        const lock_fd = sys.enrollTryLock(self.rt.cfg.state_dir);
        if (lock_fd == null) {
            self.send(&ssl, api.busy(&self.scratch));
            _ = c.mbedtls_ssl_close_notify(&ssl);
            return;
        }
        defer sys.enrollUnlock(lock_fd.?);
        const response = if (self.rt.refresh())
            api.handle(&self.scratch, self.rt, self.head[0..head_len], self.body[0..body_len], sys.monotonicMs(), local_ip)
        else
            api.busy(&self.scratch);
        self.send(&ssl, response);
        _ = c.mbedtls_ssl_close_notify(&ssl);
    }

    fn send(self: *Server, ssl: *c.mbedtls_ssl_context, response: []const u8) void {
        const deadline = @min(sys.monotonicMs() +% app.write_timeout_ms, self.deadline_ms);
        var sent: usize = 0;
        var spins: usize = 0;
        while (sent < response.len) {
            const r = c.mbedtls_ssl_write(ssl, response[sent..].ptr, response.len - sent);
            if (r == c.MBEDTLS_ERR_SSL_WANT_WRITE) {
                spins += 1;
                if (spins > 1024) return;
                continue;
            }
            if (r <= 0) {
                sys.logCode("server", "write failed", r);
                return;
            }
            sent += @intCast(r);
            if (sys.monotonicMs() > deadline) return;
        }
    }
};

var instance: Server = undefined;

fn oversizedResponse() []const u8 {
    return "HTTP/1.1 431 Request Header Fields Too Large\r\n" ++
        "Content-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n";
}

fn badRequestResponse() []const u8 {
    return "HTTP/1.1 400 Bad Request\r\n" ++
        "Content-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n";
}

fn entityTooLargeResponse() []const u8 {
    return "HTTP/1.1 413 Content Too Large\r\n" ++
        "Content-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n";
}
