# Changelog

## 2.0.0-rc3

- Add repo-local release skill and offline 1.2.0 migration preparation (#43)
- Prepare v2 settings migration and close unqualified update activation
- Add independent root-side update verification primitives
- Rehearse signed collector transactions and protect dual-slot fallback
- Document forward-only migration to CZ-TAW1B v2
- Stabilize OTA simulation for release-candidate review
- Isolate fake collector lifecycle in OTA simulation
- Wire shipped root update path with authenticated progress probation

## 2.0.0-rc2

- Enable universe so qemu-user-static installs on the runner
- Pin auto-release to ubuntu-24.04 (26.04 dropped qemu-user-static)
- Install python3-cryptography via apt (PEP 668 blocks pip on 24.04)
- Lint at warning severity (info-level SC2015 is advisory)
- Create mbedtls-work dir before downloading the source tarball
- Accept archive whose first entry is a file under the top dir
- Build native+mips mbedtls; robust publish-map asset handling
- Regenerate SHA256SUMS after signing to cover published assets
- Auto-tag workflow + changelog automation
- Auto-tag needs actions:write to dispatch; correct secret docs
- Declare notes_file input and wire REL_NOTES_FILE
- Changelog skips auto-tag bookkeeping commits and their reverts

## 1.2.0

- Refactor logging system to use different log levels
- Rewrite serial connection handling to improve stability
- Fix Operating_Mode_State and SetOperationMode
- Set powerful and quiet modes independently

## 1.1.1

- Add init script to start GoHeishaMon on boot
- Fix stack overflow in read serial goroutines
- Add buttons functionality to recover connection and original firmware restore process
  documentation
- Add status topic to MQTT

## 1.1.0

- Add TLS support to MQTT
- Change config path to `/etc/config/goheishamon.toml`
- Add install target in Makefile for upgrade process
- Implement a buffer for serial communication to fix wrong header error

## 1.0.192

- Use LEDs to monitor GoHeishaMon process and reset button to restart it.

## 1.0.191

- Tested in CZ-TAW1B
- Kernel updated

## 1.0.166

- Add new topics

## 1.0.159

- Removed a2wmain watch
- Start ssh and www from script
- Home Assistant MQTT Discovery https://www.home-assistant.io/docs/mqtt/discovery/

## 1.0.150

- Moved buttons handling from GoHeishaMon to separate script ( in this way , if GoHeishaMon will
  crash it is still possible to go back to orginal via 3 buttons)
