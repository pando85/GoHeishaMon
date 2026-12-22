# Known limitations

Shown at the bottom of every release. Bullets only; keep it short and user-facing.

- The direct USB install from the stock Panasonic firmware (the factory images) has not yet been confirmed on hardware, and neither has the one-hour trial that takes the device back if nobody signs in. Keep your vendor firmware files. A device already on 1.2.0 migrates over SSH instead.
- The three-button switch and the WPS password only exist on a side that runs v2.3.0 or later. Before you switch to an older side, make sure you know its password or have its SSH key: otherwise only the UART brings the device back.
- App updates are uploaded by hand in the console; the device does not download them from GitHub yet.
- A release that changes the base image (console, buttons, system scripts) is installed from the console on a device whose base came from a base release (signed upload, trial, commit); the device does not fetch it itself. Older devices need one reflash first (over SSH with `gh_base_slot.sh`, or through 1.2.0). A base update carries the app and base anti-rollback floors. The kernel never changes this way.
- Whether an app update survives a power cut at the worst moment has not been proven on hardware.
