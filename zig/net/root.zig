/// Network layer that needs no C library.
///
/// `transport` is the interface every byte source here (and the MQTT and TLS
/// modules) is written against, `socket` is the non-blocking TCP endpoint,
/// and `dns` resolves a host name without a blocking `getaddrinfo`. Kept apart
/// from the MQTT and TLS modules so the protocol core and these files can be
/// built and tested without the two C libraries in the tree.

pub const dns = @import("dns.zig");
pub const socket = @import("socket.zig");
pub const transport = @import("transport.zig");
pub const udp = @import("udp.zig");
