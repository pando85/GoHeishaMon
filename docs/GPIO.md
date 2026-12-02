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

The v2 factory image uses a separate `procd`-supervised watcher (`/usr/bin/check_buttons.sh`), not the Zig collector, to read the buttons and drive the middle and bottom indicators. See the [README](../README.md#v2-buttons-and-leds) for the operator-facing gestures and meanings. Stock Panasonic firmware has its own button behavior.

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
