//! Compile-time view of the release trust material in this directory.
//!
//! The manager embeds its trust anchors, so a device with no network and no
//! readable filesystem outside its state directory can still verify a signature:
//! the anchor is part of the authenticated binary, which is exactly what
//! "pin release verification keys in immutable base firmware" means while the base
//! is still the shipped image. `manager/trust/release-signing.pub` is the same key
//! in the format the release tooling and the owner's password store use, and
//! src/trust.zig asserts that the two agree.

pub const release_signing_pub = @embedFile("release-signing.pub");
pub const generation = 1;
