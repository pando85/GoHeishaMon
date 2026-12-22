//! HTTPS server: Mbed TLS over Zig-managed TCP sockets.
//!
//! One thread, several connections. Connections are multiplexed with poll(): the
//! TLS handshake and the wait for a request head are nonblocking, so a browser's
//! idle keep-alive socket, a speculative preconnect or a silent client occupies a
//! slot, not the server. Once a request head is complete, the rest of that request
//! (body, handler, response) runs to completion before anything else is served,
//! which keeps the handlers single-threaded exactly as before.
//!
//! HTTP/1.1 keep-alive is supported, so a page load costs one TLS handshake rather
//! than one per asset and API call, and the TLS session-ID cache makes a reconnect
//! an abbreviated handshake. Everything stays bounded: a fixed number of slots,
//! fixed buffers, monotonic deadlines for every phase, no allocation on the request
//! path beyond the TLS contexts Mbed TLS allocates per connection.

const std = @import("std");
const c = @import("mbedtls.zig").c;
const app = @import("app.zig");
const sys = @import("sys.zig");
const api = @import("api.zig");
const http = @import("http.zig");
const entropy = @import("entropy.zig");
const identity = @import("identity.zig");
const runtime = @import("runtime.zig");
const pwreset_api = @import("pwreset_api.zig");
const ct = @import("ct.zig");

pub const Error = error{ ConfigFailed, BindFailed, NoIdentity, Io };

const Bio = struct {
    fd: sys.Fd,
    deadline_ms: u64,
    /// While a connection waits for its peer (handshake, request head), reads never
    /// block: an empty socket is MBEDTLS_ERR_SSL_WANT_READ and the slot goes back
    /// to poll(). While a request body is read, reads wait up to `deadline_ms`.
    blocking: bool = false,
};

fn bio_recv(ctx: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
    const b: *Bio = @ptrCast(@alignCast(ctx orelse return c.MBEDTLS_ERR_SSL_INTERNAL_ERROR));
    if (!b.blocking) {
        const n = sys.recvNow(b.fd, buf[0..len]) catch |e| return switch (e) {
            error.WouldBlock => c.MBEDTLS_ERR_SSL_WANT_READ,
            // A reset is an end of stream like any other for a server: no log line
            // for every browser that drops a parked keep-alive socket.
            error.Closed, error.Io => 0,
        };
        return @intCast(n);
    }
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

const Phase = enum {
    free,
    /// TCP accepted, TLS handshake not finished.
    handshake,
    /// TLS up, no byte of the next request yet (fresh, or between keep-alive requests).
    waiting,
    /// Part of a request head has arrived.
    reading,
};

const Conn = struct {
    fd: sys.Fd = sys.invalid_fd,
    phase: Phase = .free,
    /// mbedtls_ssl_handshake has been called: from then on the handshake may have
    /// read the ClientHello and picked the certificate and key it is bound to.
    handshake_started: bool = false,
    ssl: c.mbedtls_ssl_context = undefined,
    bio: Bio = .{ .fd = sys.invalid_fd, .deadline_ms = 0 },
    /// Where this connection arrived, from the kernel (the confirmation gate's input).
    local_ip: ?[4]u8 = null,
    /// When the current phase gives up.
    deadline_ms: u64 = 0,
    /// Absolute cap for the request in progress, from its first byte.
    request_deadline_ms: u64 = 0,
    /// Last activity, for choosing which connection to give up when every slot is taken.
    last_ms: u64 = 0,
    served: usize = 0,
    rounds: usize = 0,
    head_len: usize = 0,
    head: [app.max_head_bytes]u8 = undefined,
};

pub const Server = struct {
    conf: c.mbedtls_ssl_config,
    cache: c.mbedtls_ssl_cache_context,
    material: identity.Material,
    listen_fd: sys.Fd,
    port: u16,
    rt: *runtime.Runtime,
    running: bool = true,

    conns: [app.max_connections]Conn,
    /// One request body at a time: bodies are read to completion synchronously.
    body: [app.max_body_bytes]u8 = undefined,
    scratch: api.Scratch = .{},

    pub fn start(rt: *runtime.Runtime, address: []const u8, port: u16) !*Server {
        const self = &instance;
        // Field by field: the struct is large and lives in static storage, and a
        // whole-struct literal is not something to build on the stack first.
        self.listen_fd = sys.invalid_fd;
        self.port = 0;
        self.rt = rt;
        self.running = true;
        self.scratch = .{};
        for (&self.conns) |*cn| {
            cn.fd = sys.invalid_fd;
            cn.phase = .free;
            cn.head_len = 0;
        }

        c.mbedtls_ssl_config_init(&self.conf);
        if (c.mbedtls_ssl_config_defaults(
            &self.conf,
            c.MBEDTLS_SSL_IS_SERVER,
            c.MBEDTLS_SSL_TRANSPORT_STREAM,
            c.MBEDTLS_SSL_PRESET_DEFAULT,
        ) != 0) return error.ConfigFailed;
        c.mbedtls_ssl_conf_min_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);
        c.mbedtls_ssl_conf_max_tls_version(&self.conf, c.MBEDTLS_SSL_VERSION_TLS1_2);
        // The DRBG was seeded once at startup (entropy.init); a handshake draws from it
        // and never touches /dev/random.
        c.mbedtls_ssl_conf_rng(&self.conf, entropy.drbgRandom, entropy.drbgCtx());

        self.material = identity.load(rt.cfg.identity_dir) catch return error.NoIdentity;
        if (c.mbedtls_ssl_conf_own_cert(&self.conf, &self.material.cert, &self.material.key) != 0) {
            return error.ConfigFailed;
        }
        // Browsers present no certificate. Renegotiation and session tickets are not
        // compiled in; session-ID resumption is, through a small bounded cache.
        c.mbedtls_ssl_conf_authmode(&self.conf, c.MBEDTLS_SSL_VERIFY_NONE);
        self.initCache();

        const bound = sys.listenTcp(address, port, app.listen_backlog);
        if (bound.fd < 0) return error.BindFailed;
        if (!sys.setNonblocking(bound.fd)) {
            sys.closeFd(bound.fd);
            return error.BindFailed;
        }
        self.listen_fd = bound.fd;
        self.port = bound.port;
        self.running = true;
        return self;
    }

    fn initCache(self: *Server) void {
        c.mbedtls_ssl_cache_init(&self.cache);
        c.mbedtls_ssl_cache_set_max_entries(&self.cache, app.tls_session_cache_entries);
        c.mbedtls_ssl_cache_set_timeout(&self.cache, app.tls_session_cache_seconds);
        c.mbedtls_ssl_conf_session_cache(&self.conf, &self.cache, c.mbedtls_ssl_cache_get, c.mbedtls_ssl_cache_set);
    }

    pub fn stop(self: *Server) void {
        self.running = false;
    }

    pub fn run(self: *Server) void {
        while (self.running) _ = self.step(self.nextWait());
    }

    /// How long to wait when nothing happens. An idle device waits the full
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
        // A sign-in that has yet to keep a factory install, and a password request that waits for
        // a press on the device, are no traffic either.
        if (self.rt.updateBusy() or self.rt.keepOpen() or pwreset_api.waiting()) return app.txn_tick_ms;
        return app.connect_wait_ms;
    }

    /// Time-driven work, done between connections: restore anything whose window
    /// elapsed, and pick up TLS material a committed change made stale.
    fn tick(self: *Server) void {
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
        self.rt.tickKeep(now);
        // Outside any request on purpose: it takes the enrollment lock a request runs under.
        pwreset_api.tick(self.rt, now);
        // Last, so a restore that moved the hostname back in this very tick is
        // adopted before the next handshake rather than one full wait later: until
        // then every new connection would be handshaken on the stale certificate,
        // and then dropped by the reload if it was still mid-handshake.
        if (self.rt.tls_dirty) self.reloadTls();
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
        // Nothing may be mid-handshake on the material about to change, and no cached
        // session may resume onto the old certificate: drop both. Only handshakes
        // that have begun are bound to the material. A connection accepted but not
        // yet driven has read nothing and picked no certificate, so it handshakes on
        // the new one; an established connection no longer uses either. Closing
        // those would only drop a client that did nothing wrong, and it is exactly
        // the client that arrived just after the change that would be dropped.
        self.closeStartedHandshakes();
        c.mbedtls_ssl_cache_free(&self.cache);
        self.initCache();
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

    /// One turn of the loop: time-driven work, then wait up to `wait_ms` for traffic
    /// and serve whatever is ready. Returns how many answered connections ended
    /// during the turn, so a caller (and the tests) can stop after an exact number.
    pub fn step(self: *Server, wait_ms: u64) usize {
        // First the time-driven work, whether or not anyone knocked. A confirmation window
        // that elapses, a download that is due for its next chunk and a probation sample that
        // is due are all facts about time: on a device nobody is talking to, an update that
        // only advances while the console is open is not an update path, and a change that is
        // only reverted when someone reconnects is not a safety net.
        self.tick();

        var ended: usize = 0;
        var now = sys.monotonicMs();
        var wait = wait_ms;
        var pfds: [app.max_connections + 1]sys.PollFd = undefined;
        var owner: [app.max_connections + 1]?*Conn = undefined;
        var n: usize = 0;

        pfds[0] = .{ .fd = self.listen_fd, .events = sys.poll_in, .revents = 0 };
        owner[0] = null;
        n = 1;
        for (&self.conns) |*cn| {
            if (cn.phase == .free) continue;
            if (now >= cn.deadline_ms) {
                ended += self.close(cn);
                continue;
            }
            wait = @min(wait, cn.deadline_ms - now);
            pfds[n] = .{ .fd = cn.fd, .events = sys.poll_in, .revents = 0 };
            owner[n] = cn;
            n += 1;
        }

        if (sys.pollMany(pfds[0..n], wait) == 0) return ended;

        // Connections already accepted first, then new ones.
        const ready_mask = sys.poll_in | sys.poll_err | sys.poll_hup | sys.poll_nval;
        for (pfds[1..n], owner[1..n]) |pfd, o| {
            if (pfd.revents & ready_mask == 0) continue;
            const cn = o orelse continue;
            if (cn.phase == .free) continue;
            ended += self.drive(cn);
        }
        if (pfds[0].revents & sys.poll_in != 0) {
            now = sys.monotonicMs();
            ended += self.acceptPending(now);
        }
        return ended;
    }

    /// Accept every connection waiting in the backlog that a slot can be found for.
    fn acceptPending(self: *Server, now: u64) usize {
        var ended: usize = 0;
        var accepted: usize = 0;
        while (accepted < app.max_connections) : (accepted += 1) {
            // Accept first so a spurious wakeup never costs an existing connection.
            const fd = sys.acceptNow(self.listen_fd) catch return ended;
            const slot = self.freeSlot() orelse blk: {
                // Every slot is taken. Give up the connection that has been quiet the
                // longest, preferring one with no request in progress: a parked
                // keep-alive socket is what HTTP/1.1 servers close first, and a
                // browser that finds it closed simply opens another.
                const evict = self.victim() orelse {
                    sys.closeFd(fd);
                    return ended;
                };
                ended += self.close(evict);
                break :blk evict;
            };
            _ = self.open(slot, fd, now);
        }
        return ended;
    }

    fn freeSlot(self: *Server) ?*Conn {
        for (&self.conns) |*cn| {
            if (cn.phase == .free) return cn;
        }
        return null;
    }

    fn victim(self: *Server) ?*Conn {
        for ([_]Phase{ .waiting, .handshake, .reading }) |ph| {
            var best: ?*Conn = null;
            for (&self.conns) |*cn| {
                if (cn.phase != ph) continue;
                if (best == null or cn.last_ms < best.?.last_ms) best = cn;
            }
            if (best) |b| return b;
        }
        return null;
    }

    /// Set up TLS on a freshly accepted socket. False when the connection could not
    /// be set up and was closed on the spot.
    fn open(self: *Server, cn: *Conn, fd: sys.Fd, now: u64) bool {
        // Nonblocking: sends wait in poll() under a deadline instead of in send().
        _ = sys.setNonblocking(fd);
        sys.setNoDelay(fd);
        cn.fd = fd;
        // Where this connection arrived at, from the kernel. This is the only way
        // the confirmation gate can learn anything about the operator's path: the
        // request's own Host header is attacker-chosen.
        cn.local_ip = sys.localIpv4(fd);
        cn.deadline_ms = now +% app.handshake_timeout_ms;
        cn.request_deadline_ms = cn.deadline_ms;
        cn.last_ms = now;
        cn.served = 0;
        cn.rounds = 0;
        cn.head_len = 0;
        cn.bio = .{ .fd = fd, .deadline_ms = cn.deadline_ms, .blocking = false };
        c.mbedtls_ssl_init(&cn.ssl);
        if (c.mbedtls_ssl_setup(&cn.ssl, &self.conf) != 0) {
            sys.logMsg("server", "ssl_setup failed");
            c.mbedtls_ssl_free(&cn.ssl);
            sys.closeFd(fd);
            cn.fd = sys.invalid_fd;
            return false;
        }
        c.mbedtls_ssl_set_bio(&cn.ssl, &cn.bio, bio_send, bio_recv, null);
        cn.handshake_started = false;
        cn.phase = .handshake;
        return true;
    }

    /// Close a connection. Returns 1 when it had been answered at least once: that is
    /// what `serve --max-connections N` counts, so a probe that gives up mid-handshake
    /// does not use up a test's budget.
    fn close(self: *Server, cn: *Conn) usize {
        _ = self;
        if (cn.phase == .free) return 0;
        const counted: usize = if (cn.served > 0) 1 else 0;
        if (cn.phase != .handshake) {
            // Best effort and short: a peer that stopped reading does not get to hold
            // the loop on its way out.
            cn.bio.blocking = false;
            cn.bio.deadline_ms = sys.monotonicMs() +% 200;
            _ = c.mbedtls_ssl_close_notify(&cn.ssl);
        }
        c.mbedtls_ssl_free(&cn.ssl);
        sys.closeFd(cn.fd);
        cn.fd = sys.invalid_fd;
        cn.phase = .free;
        cn.head_len = 0;
        cn.served = 0;
        return counted;
    }

    /// Close every connection whose handshake is under way on the current material
    /// (see reloadTls). Nothing it closes has been answered, so nothing is counted.
    fn closeStartedHandshakes(self: *Server) void {
        for (&self.conns) |*cn| {
            if (cn.phase == .handshake and cn.handshake_started) _ = self.close(cn);
        }
    }

    /// Advance one connection as far as its peer's bytes allow. Returns 1 when the
    /// connection ended after having been answered (see `close`).
    fn drive(self: *Server, cn: *Conn) usize {
        const now = sys.monotonicMs();
        cn.last_ms = now;
        if (cn.phase == .handshake) {
            cn.bio.deadline_ms = cn.deadline_ms;
            cn.handshake_started = true;
            var guard: usize = 0;
            while (true) : (guard += 1) {
                if (guard >= 64) {
                    return self.close(cn);
                }
                const r = c.mbedtls_ssl_handshake(&cn.ssl);
                if (r == 0) break;
                if (r == c.MBEDTLS_ERR_SSL_WANT_READ) return 0;
                if (r == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
                sys.logCode("server", "handshake failed", r);
                return self.close(cn);
            }
            const done = sys.monotonicMs();
            cn.phase = .waiting;
            cn.deadline_ms = done +% app.keepalive_idle_ms;
            cn.last_ms = done;
        }
        return self.readHead(cn);
    }

    /// Read whatever part of a request head has arrived; serve the request once the
    /// head is complete.
    fn readHead(self: *Server, cn: *Conn) usize {
        while (true) {
            if (cn.head_len >= cn.head.len) {
                return self.sendFinal(cn, oversizedResponse());
            }
            // Writes during a read are alerts; keep them short.
            cn.bio.deadline_ms = sys.monotonicMs() +% app.write_timeout_ms;
            const r = c.mbedtls_ssl_read(&cn.ssl, cn.head[cn.head_len..].ptr, cn.head.len - cn.head_len);
            if (r == c.MBEDTLS_ERR_SSL_WANT_READ) return 0;
            if (r == c.MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (r == 0 or r == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY or r == c.MBEDTLS_ERR_SSL_CONN_EOF) {
                return self.close(cn);
            }
            if (r < 0) {
                sys.logCode("server", "read failed", r);
                return self.close(cn);
            }
            const now = sys.monotonicMs();
            if (cn.phase == .waiting) {
                cn.phase = .reading;
                cn.rounds = 0;
                cn.request_deadline_ms = now +% app.request_deadline_ms;
            }
            cn.rounds += 1;
            cn.head_len += @intCast(r);
            cn.deadline_ms = @min(now +% app.read_timeout_ms, cn.request_deadline_ms);
            if (http.headComplete(cn.head[0..cn.head_len])) return self.serveRequest(cn);
            if (cn.rounds >= app.max_read_rounds) {
                return self.close(cn);
            }
        }
    }

    /// A complete head is in `cn.head`: read the body, run the handler, send the
    /// response, and either park the connection for its next request or close it.
    fn serveRequest(self: *Server, cn: *Conn) usize {
        const head_len = cn.head_len;
        const content_length: usize = switch (api.findContentLength(cn.head[0..head_len])) {
            .ok => |cl| cl,
            .absent => 0,
            .too_large => {
                return self.sendFinal(cn, entityTooLargeResponse());
            },
            .invalid => {
                return self.sendFinal(cn, badRequestResponse());
            },
        };
        const sep = std.mem.indexOf(u8, cn.head[0..head_len], "\r\n\r\n") orelse {
            return self.close(cn);
        };

        // A client that writes the head and the body together delivers both in one
        // TLS record, so the bytes after the terminator are already the beginning of
        // the body. Ignoring them would make every small POST wait for data that is
        // never coming and then hang up: browsers do exactly this.
        var keep = true;
        var body_len: usize = 0;
        const already = head_len - (sep + 4);
        if (already > 0) {
            const keepn = @min(already, content_length);
            @memcpy(self.body[0..keepn], cn.head[sep + 4 ..][0..keepn]);
            body_len = keepn;
            // Bytes past this request's body are a pipelined request. Not supported:
            // answer this one and close, which is always a correct HTTP/1.1 reply.
            if (already > content_length) keep = false;
        }
        if (body_len < content_length) {
            cn.bio.blocking = true;
            cn.bio.deadline_ms = @min(sys.monotonicMs() +% app.read_timeout_ms, cn.request_deadline_ms);
            var rounds: usize = 0;
            while (body_len < content_length) {
                if (rounds >= app.max_read_rounds * 4 or sys.monotonicMs() > cn.request_deadline_ms or
                    body_len >= self.body.len)
                {
                    return self.close(cn);
                }
                rounds += 1;
                const r = c.mbedtls_ssl_read(&cn.ssl, self.body[body_len..].ptr, self.body.len - body_len);
                if (r == c.MBEDTLS_ERR_SSL_WANT_READ) continue;
                if (r <= 0) {
                    return self.close(cn);
                }
                body_len += @intCast(r);
            }
            cn.bio.blocking = false;
            if (body_len > content_length) {
                body_len = content_length;
                keep = false;
            }
        }

        const head = cn.head[0..head_len];
        if (!clientKeepsAlive(head[0..sep])) keep = false;

        // Serialize with local enrollment: a CLI import/recovery holds the same lock,
        // so the API never reads a half-written credential or races a ownership change.
        var response: []const u8 = undefined;
        if (sys.enrollTryLock(self.rt.cfg.state_dir)) |lock_fd| {
            defer sys.enrollUnlock(lock_fd);
            response = if (self.rt.refresh())
                api.handle(&self.scratch, self.rt, head, self.body[0..body_len], sys.monotonicMs(), cn.local_ip)
            else
                api.busy(&self.scratch);
        } else {
            response = api.busy(&self.scratch);
        }
        // The body, and the head buffer that may hold its beginning, can be a password. Nothing
        // reads either again.
        ct.zeroBytes(self.body[0..body_len]);
        ct.zeroBytes(cn.head[0..head_len]);
        // A response that could not be built is sent as nothing, and the socket closed:
        // that is the existing contract for an overflowed response. A HEAD reply
        // declares a length it does not send, and a request the parser refused may not
        // have been framed the way the client thinks: close after both.
        if (response.len == 0 or self.scratch.head_only or statusOf(response) == 400) keep = false;

        cn.bio.deadline_ms = @min(sys.monotonicMs() +% app.write_timeout_ms, cn.request_deadline_ms +% app.write_timeout_ms);
        if (!sendResponse(&cn.ssl, response, cn.bio.deadline_ms)) keep = false;

        cn.served += 1;
        if (cn.served >= app.max_requests_per_connection) keep = false;
        // Decrypted bytes still buffered in Mbed TLS would never wake poll(): they are
        // a pipelined request, and pipelining is answered by closing.
        if (c.mbedtls_ssl_get_bytes_avail(&cn.ssl) > 0) keep = false;
        if (!keep) {
            return self.close(cn);
        }
        const now = sys.monotonicMs();
        cn.phase = .waiting;
        cn.head_len = 0;
        cn.rounds = 0;
        cn.last_ms = now;
        cn.deadline_ms = now +% app.keepalive_idle_ms;
        return 0;
    }

    /// Send a fixed refusal and close. Counts as an answered connection.
    fn sendFinal(self: *Server, cn: *Conn, response: []const u8) usize {
        cn.bio.blocking = false;
        cn.bio.deadline_ms = sys.monotonicMs() +% app.write_timeout_ms;
        _ = sendResponse(&cn.ssl, response, cn.bio.deadline_ms);
        cn.served += 1;
        return self.close(cn);
    }
};

fn sendResponse(ssl: *c.mbedtls_ssl_context, response: []const u8, deadline: u64) bool {
    var sent: usize = 0;
    var spins: usize = 0;
    while (sent < response.len) {
        const r = c.mbedtls_ssl_write(ssl, response[sent..].ptr, response.len - sent);
        if (r == c.MBEDTLS_ERR_SSL_WANT_WRITE) {
            spins += 1;
            if (spins > 1024) return false;
            continue;
        }
        if (r <= 0) {
            sys.logCode("server", "write failed", r);
            return false;
        }
        sent += @intCast(r);
        if (sent < response.len and sys.monotonicMs() > deadline) return false;
    }
    return true;
}

/// HTTP/1.1 is persistent unless the client says `Connection: close`. (HTTP/1.0 is
/// refused by the parser with a 400, which closes anyway.)
fn clientKeepsAlive(head: []const u8) bool {
    const v = http.headerValue(head, "connection") orelse return true;
    var it = std.mem.tokenizeAny(u8, v, ", \t");
    while (it.next()) |tok| {
        if (std.ascii.eqlIgnoreCase(tok, "close")) return false;
    }
    return true;
}

fn statusOf(response: []const u8) u16 {
    if (response.len < 12 or !std.mem.startsWith(u8, response, "HTTP/1.1 ")) return 0;
    return std.fmt.parseInt(u16, response[9..12], 10) catch 0;
}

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

test "keep-alive follows the client's Connection header" {
    try std.testing.expect(clientKeepsAlive("GET / HTTP/1.1\r\nHost: a"));
    try std.testing.expect(clientKeepsAlive("GET / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive"));
    try std.testing.expect(!clientKeepsAlive("GET / HTTP/1.1\r\nHost: a\r\nConnection: close"));
    try std.testing.expect(!clientKeepsAlive("GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, Close"));
    try std.testing.expectEqual(@as(u16, 200), statusOf("HTTP/1.1 200 OK\r\n"));
    try std.testing.expectEqual(@as(u16, 400), statusOf("HTTP/1.1 400 Bad Request\r\n"));
    try std.testing.expectEqual(@as(u16, 0), statusOf(""));
}
