# Known limitations

Shown at the bottom of every release. Bullets only; keep it short and user-facing.

- Installing directly from the stock Panasonic firmware by USB is untested. The supported route is stock -> 1.2.0 by USB -> SSH migration.
- App updates are uploaded by hand in the console; the device does not download them from GitHub yet.
- A release that changes the base image (console, buttons, system scripts) needs a reflash over SSH; there is no over-the-air base update. Devices with `gh_base_slot.sh` write the inactive slot themselves and keep their certificate and enrolment; older devices need one reflash through 1.2.0 first. A base update resets the app anti-rollback counter to the factory floor.
- Whether an app update survives a power cut at the worst moment has not been proven on hardware.
