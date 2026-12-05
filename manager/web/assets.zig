//! Embedded web assets. Everything the browser loads comes from this binary:
//! no CDN, no framework, no build step, no Node dependency (the manager is a
//! single static MIPS ELF, and the device has no internet access at enroll
//! time).
//!
//! This file is a separate build module on purpose: Zig 0.16 resolves
//! `@embedFile` relative to the importing file and refuses paths that escape
//! its directory, so the assets and their manifest live together in manager/web.
//! Import it as `web_assets` (see build.zig).
//!
//! One HTML shell serves every page; app.js renders the view named by
//! location.pathname.

pub const index_html = @embedFile("index.html");
pub const app_js = @embedFile("app.js");
pub const style_css = @embedFile("style.css");

/// Every asset the manager serves. tests.zig proves none references an external origin.
pub const all = [_][]const u8{
    index_html,
    app_js,
    style_css,
};
