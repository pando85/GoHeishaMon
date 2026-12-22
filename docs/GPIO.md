# GPIO

| Pin Number | Direction (Input/Output) | Function/Usage   |
| ---------- | ------------------------ | ---------------- |
| 0          | Input                    | Reset Button     |
| 1          | Input                    | WPS Button       |
| 2          | Output                   | Blue Mid LED     |
| 3          | Output                   | Green Bottom LED |
| 13         | Output                   | Green Mid LED    |
| 15         | Output                   | Red Mid LED      |
| 16         | Input                    | Check Button     |

The v2 development factory image uses a standalone Zig watcher (`/usr/bin/goheishamon-buttons`), supervised by `procd` independently of the collector and HTTPS manager. It reads the buttons and CN-CNT GPIO10 from one debugfs snapshot and drives the middle and bottom indicators. The top LED is untouched.

Holding Reset, WPS and Check together for 10 s switches to the other firmware side and restarts (releases after v2.2.7; not tested on hardware yet). The middle LED is amber while the other side is checked, blinks green twice before the restart, and gives one long red pulse if the switch is refused. See [the other firmware side](../README.md#the-other-firmware-side).

While a request from the web console waits for a WPS press, the middle LED blinks once every two seconds: blue for a root SSH key change, purple (blue and red) for a new web password. It is dark between purple blinks and shows its usual colour between blue ones.

The bottom LED (GPIO3, active-low) follows the `LedMode` key of `/etc/config/goheishamon.toml`, re-read about every 10 s and written again at the same cadence in case another writer changed the pin:

| `LedMode` | Bottom LED |
| --- | --- |
| `link` (default, alias `cn-cnt`) | On while GPIO10 reads high. GPIO10 is a static CN-CNT "link present" level, not serial activity. |
| `network` | On for one 1 s tick when `/sys/class/net/wlan0/statistics/{rx,tx}_packets` changed since the previous tick, then forced off for the next tick, so sustained traffic blinks at about 0.5 Hz. Packet flow only, not proof that MQTT delivery works. |
| `off` | Off. |

Unknown or missing values mean `link`. The web console (Collector settings → Bottom LED) shows the mode in effect and can set it: root rewrites only the top-level `LedMode` line, with the same parser the watcher uses (`buttons/src/led.zig`), so what the console shows is what the LED does, except for an empty file or one the console will not read (a link, another owner, a second link), where the watcher may keep its previous mode or obey the file anyway; see [Bottom LED mode](configuration.md#bottom-led-mode). An unreadable GPIO10 (or unreadable counters) keeps the LED off and logs once to the watcher's stderr, so it can be told apart from a low link. See the [README](../README.md#v2-buttons-and-leds) for the operator patterns; stock firmware and the published `preview1` do not use this watcher.

## LEDs

### white

```bash
echo high > /sys/class/gpio/gpio2/direction
echo high > /sys/class/gpio/gpio13/direction
echo high > /sys/class/gpio/gpio15/direction
```

### blue

```bash
echo high > /sys/class/gpio/gpio2/direction
echo low > /sys/class/gpio/gpio13/direction
echo low > /sys/class/gpio/gpio15/direction
```

### green

```bash
echo low > /sys/class/gpio/gpio2/direction
echo high > /sys/class/gpio/gpio13/direction
echo low > /sys/class/gpio/gpio15/direction
```

### red

```bash
echo low > /sys/class/gpio/gpio2/direction
echo low > /sys/class/gpio/gpio13/direction
echo high > /sys/class/gpio/gpio15/direction
```

### off

```bash
echo low > /sys/class/gpio/gpio2/direction
echo low > /sys/class/gpio/gpio13/direction
echo low > /sys/class/gpio/gpio15/direction
```

### yellow

```bash
echo low > /sys/class/gpio/gpio2/direction
echo high > /sys/class/gpio/gpio13/direction
echo high > /sys/class/gpio/gpio15/direction
```

### purple

```bash
echo high > /sys/class/gpio/gpio2/direction
echo low > /sys/class/gpio/gpio13/direction
echo high > /sys/class/gpio/gpio15/direction
```

### blue bright

```bash
echo high > /sys/class/gpio/gpio2/direction
echo high > /sys/class/gpio/gpio13/direction
echo low > /sys/class/gpio/gpio15/direction
```
