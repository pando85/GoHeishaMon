# Known limitations

Shown at the bottom of every release. Bullets only; keep it short and user-facing.

- Installing directly from the stock Panasonic firmware by USB is untested. The supported route is stock -> 1.2.0 by USB -> SSH migration.
- App updates are uploaded by hand in the console; the device does not download them from GitHub yet.
- A release that changes the base image (console, buttons, system scripts) is installed from the console on a device whose base came from a base release (signed upload, trial, commit); the device does not fetch it itself. Older devices need one reflash first (over SSH with `gh_base_slot.sh`, or through 1.2.0). A base update carries the app and base anti-rollback floors. The kernel never changes this way.
- Whether an app update survives a power cut at the worst moment has not been proven on hardware.
