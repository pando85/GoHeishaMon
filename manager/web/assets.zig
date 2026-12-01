//! Embedded web assets. Everything the browser loads comes from this binary:
//! no CDN, no framework, no build step, no Node dependency (the manager is a
//! single static MIPS ELF, and the device has no internet access at enroll
//! time).
//!
//! This file is a separate build module on purpose: Zig 0.16 resolves
//! `@embedFile` relative to the importing file and refuses paths that escape
//! its directory, so the assets and their manifest live together in manager/web.
//! Import it as `web_assets` (see build.zig).

pub const status_html = @embedFile("status.html");
pub const access_html = @embedFile("access.html");
pub const network_html = @embedFile("network.html");
pub const mqtt_html = @embedFile("mqtt.html");
pub const update_html = @embedFile("update.html");
pub const app_js = @embedFile("app.js");
pub const style_css = @embedFile("style.css");

/// Used by the integration test to prove no page references an external origin.
pub const all = [_][]const u8{
    status_html,
    access_html,
    network_html,
    mqtt_html,
    update_html,
    app_js,
    style_css,
};
