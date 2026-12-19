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
repeated key is collapsed into one, and every other byte, the file mode and
the owner are kept. It refuses, and changes nothing, when the file is missing,
is a link, is not a regular single-link root-owned file, or is 16 KiB or more.
A hand edit made at the same moment as a console change can be lost; edit
the file by hand or from the console, not both at once.

## Important files

- `OS/RootFS/etc/gh/nextboot.sh.disabled`
- `OS/RootFS/etc/rc.local`
- `OS/RootFS/usr/bin/check_buttons.sh`

## Check logs

```bash
logread
```
