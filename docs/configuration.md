# Configuration

## SSH Connection

SSH was not working and dropbear doesn't started automatically. The solution was to start it through
MQTT messages. Topic for sending messages: `panasonic_heat_pump/commands/OSCommand` Topic for
reading output: `panasonic_heat_pump/commands/OSCommand/out`

Just send a `/usr/sbin/dropbear`. Example:

```bash
mosquitto_pub -t "panasonic_heat_pump/commands/OSCommand" -m "/usr/sbin/dropbear" -h <MQTT BROKER IP>
```

For connecting to ssh weaker algorithms are needed:

```bash
ssh -oHostkeyAlgorithms=+ssh-rsa -oKexAlgorithms=+diffie-hellman-group1-sha1 root@${PANASONIC_IP}
```

## Changing hostname

`/etc/config/system`

```bash
uci set system.@system[0].hostname='cz-taw1b'
uci commit system
/etc/init.d/system reload
```

## Fix dropbear

```bash
root@cz-taw1b:~# cat /etc/config/dropbear
config dropbear
    option PasswordAuth 'on'
    option RootPasswordAuth 'on'
    option Port            '22'
#    option BannerFile    '/etc/banner'
```

Set `~/.ssh/config`:

```conf
Host cz-taw1b
    User root
    PubkeyAcceptedKeyTypes +ssh-rsa
    HostkeyAlgorithms +ssh-rsa
    KexAlgorithms +diffie-hellman-group1-sha1
```

Add RSA key to `/etc/dropbear/authorized_keys` or use LuCi web UI.

## Configure NTP

Change NTP servers to your preferred ones from LuCi web UI.

## Bottom LED mode

The bottom (green) LED follows `LedMode` in `/etc/config/goheishamon.toml`:
`"link"` (default), `"network"` or `"off"` (see [GPIO](GPIO.md)). Set it from the
web console under **Collector settings → Bottom LED**, or edit the file by hand.
Either way, `goheishamon-buttons` picks the change up within about 10 s and the
collector is not restarted.

The console's change rewrites only the top-level `LedMode` line: the line is
replaced (or, if absent, added before the first `[table]` or at the end), a
repeated `LedMode` key is collapsed into one, and every other line, the file
mode and the owner are kept. It refuses, and changes nothing, when the file is
missing, is a link, is not a regular single-link root-owned file, is 16 KiB or
more (or the new line would make it so), contains a NUL byte, or may hold a
string that spans lines: `"""` or `'''` anywhere, or a line (a comment
included) whose value after `=` opens a `"` or `'` string it does not close.
The rewrite is a line scanner and does not follow such strings, which the
collector joins, so such a file is left for a hand edit, and the console shows
it as "a string in the config spans lines", with the setting disabled. A
refusal, or a new file that could not be written (for example a full
filesystem), is shown as "Not changed"; if the console cannot tell what
happened (root did not answer in time), it says so and asks for a reload.

What the console shows is root's reading of the file, which can differ from
the watcher in two cases: for an empty file the console says `link (not set)`
while the watcher keeps the mode it had; and the watcher follows a symlink and
does not check the owner or link count, so it may obey a file the console
calls unreadable.

A hand edit made at the same moment as a console change can be lost; edit
the file by hand or from the console, not both at once.

## Extra power readings (K/L series)

Newer Aquarea generations (K and L series and later) report their power
figures in a second 203-byte block, the "extra data block", that the pump only
sends when asked with its own query (`0x71 0x6c 0x01 0x21`). On those pumps the
`Heat/Cool/DHW_Power_Production/Consumption` topics of the main frame are not
valid, and the extra block is where the readings are.

The collector follows HeishaMon: a main frame whose byte `0xC7` is 3 or more
says the pump has the block (the collector waits for two such frames in a row,
and only takes a `0x21` frame as the answer to a query it sent).
From then on one poll in five asks for the extra block instead of the main frame,
and the six values are published, in watts, next to the main topics. With
`ReadInterval = 1` the power readings refresh every 5 s and the main topics
every 1.25 s on average; with a long interval the gap grows with it
(`ReadInterval = 30`: extra values every 150 s, and one 60 s gap in the main
topics every fifth slot).

| Topic | HeishaMon |
| --- | --- |
| `panasonic_heat_pump/extra/Heat_Power_Consumption_Extra` | XTOP0 |
| `panasonic_heat_pump/extra/Cool_Power_Consumption_Extra` | XTOP1 |
| `panasonic_heat_pump/extra/DHW_Power_Consumption_Extra` | XTOP2 |
| `panasonic_heat_pump/extra/Heat_Power_Production_Extra` | XTOP3 |
| `panasonic_heat_pump/extra/Cool_Power_Production_Extra` | XTOP4 |
| `panasonic_heat_pump/extra/DHW_Power_Production_Extra` | XTOP5 |

The root is `Mqtt_topic_base` without its trailing `/main`; a base that does not
end in `/main` gets `/extra` appended (`home/hp` → `home/hp/extra/...`). Values
are HeishaMon's: the raw 16-bit number minus one, so a pump that leaves a field
at zero reports `-1`. With `HAAutoDiscover = true`, six power sensors are
announced beside the others (see [Home Assistant discovery](#home-assistant-discovery))
once the pump has answered its first extra query; a pump without the block gets
no extra sensors. A pump that advertises the block
but does not answer the query keeps its main topics; the collector logs
`heat pump has not answered the last 3 extra data block queries` once, and the
console's poll count (which includes extra queries) runs ahead of its frame count.

A pump that does not advertise the block is never sent the `0x21` query, so on
J series and older pumps nothing changes. To turn the feature off anyway, set:

```toml
ExtraDataBlock = false
```

The collector then never asks for the block, publishes nothing under `extra/`
and drops a `0x21` frame that arrives anyway, like the Go collector (CE-033).

## Home Assistant discovery

With `HAAutoDiscover=true` (the default in the sample file) the collector
publishes one discovery document per entity each time it connects to the broker:
every sensor and binary sensor, the eight switches, and, on pumps with the extra
data block, the six extra power sensors. The documents go to Home Assistant's
default discovery prefix:

```
homeassistant/<type>/<node_id>/<object_id>/config
```

- `<type>` is `sensor`, `binary_sensor` or `switch`.
- `<node_id>` is `Mqtt_topic_base` with every character outside `A-Z a-z 0-9 _ -`
  replaced by `_`, so the default `panasonic_heat_pump/main` gives
  `panasonic_heat_pump_main`. Two pumps with different topic bases do not collide.
- `<object_id>` is the entity's name, for example `Main_Inlet_Temp` or
  `SetPowerfulMode-30min`; it is also the `name` shown in Home Assistant.

For example, `homeassistant/sensor/panasonic_heat_pump_main/Main_Inlet_Temp/config`.
State and command topics are unchanged (`<Mqtt_topic_base>/<Name>`,
`<Mqtt_set_base>/<Command>`). Documents are published unretained, so a broker
restart is followed by a fresh run on the next connect.

The whole discovery topic has to fit the MQTT client's 160-byte topic limit, which
leaves room for a `Mqtt_topic_base` of about 100 characters; a longer base logs
`discovery document N does not fit the session` for the documents that do not fit
and skips them. Versions before this change published to
`<Mqtt_topic_base>/<type>/TEST-<Name>/config` as the Go collector does, which Home
Assistant never reads; see CE-034 in [compat-exceptions.md](compat-exceptions.md).
Switch `unique_id`s lose their `TEST-` too, so a switch Home Assistant had already
registered from an old document appears as a new entity.

## Important files

- `OS/RootFS/etc/gh/nextboot.sh.disabled`
- `OS/RootFS/etc/rc.local`
- `OS/RootFS/usr/bin/check_buttons.sh`

## Check logs

```bash
logread
```
