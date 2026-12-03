#!/usr/bin/env python3
"""Prepare a private v2 collector TOML from a local 1.2.0 backup; never deploy it."""

import argparse
import json
import os
from pathlib import Path
import sys
import tomllib

MAX_CONFIG = 16 * 1024  # zig/src/main.zig
FIELDS = {
    str: ('Device', 'LogLevel', 'Aquarea2mqttPumpID', 'Mqtt_topic_base',
          'Mqtt_set_base', 'MqttServer', 'MqttPort', 'MqttLogin', 'MqttPass',
          'MqttClientID', 'MqttCaCertFile', 'MqttClientCertFile', 'MqttClientKeyFile'),
    int: ('ReadInterval', 'ForceRefreshTime', 'SleepAfterCommand', 'MqttKeepalive'),
    bool: ('Aquarea2mqttCompatible', 'MqttUseTLS', 'HAAutoDiscover',
           'Readonly', 'EnableCommand', 'MqttTLSInsecure'),
}
NAMES = {name.lower(): (name, kind) for kind, names in FIELDS.items() for name in names}
POLICY = {'Readonly': True, 'EnableCommand': False, 'MqttTLSInsecure': False}


def prepare(source: bytes) -> tuple[bytes, int]:
    if len(source) > MAX_CONFIG:
        raise ValueError('legacy TOML exceeds the collector size limit')
    try:
        data = tomllib.loads(source.decode('utf-8'))
    except (UnicodeError, tomllib.TOMLDecodeError):
        raise ValueError('legacy file is not valid UTF-8 TOML') from None
    out = {}
    ignored = 0
    for key, value in data.items():
        spec = NAMES.get(key.lower())
        if spec is None:
            ignored += 1
            continue
        name, kind = spec
        if name in out:
            raise ValueError(f'duplicate option: {name}')
        if type(value) is not kind:
            raise ValueError(f'wrong type for {name}')
        if kind is str and (len(value.encode('utf-8')) > 255 or any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError(f'unsupported string length or control character in {name}')
        if kind is int and not -(2**31) <= value < 2**31:
            raise ValueError(f'legacy MIPS integer out of range: {name}')
        out[name] = value

    if not all(out.get(k) for k in ('Device', 'MqttServer', 'MqttPort', 'Mqtt_topic_base')):
        raise ValueError('Device, MqttServer, MqttPort and Mqtt_topic_base must be set')
    if out.get('MqttTLSInsecure'):
        raise ValueError('legacy certificate verification is disabled; prepare a verified broker TLS configuration first')
    if out.get('MqttUseTLS') and not out.get('MqttCaCertFile'):
        raise ValueError('verified MQTT TLS needs MqttCaCertFile')
    cert = out.get('MqttClientCertFile')
    key = out.get('MqttClientKeyFile')
    if bool(cert) != bool(key) or ((cert or key) and not out.get('MqttUseTLS')):
        raise ValueError('MQTT client certificate and key require each other and MqttUseTLS')

    out.update(POLICY)
    rendered = ''.join(f'{name} = {json.dumps(value, ensure_ascii=False)}\n'
                       for name, value in sorted(out.items())).encode('utf-8')
    if len(rendered) > MAX_CONFIG:
        raise ValueError('prepared TOML exceeds the collector size limit')
    return rendered, ignored


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('legacy_toml', type=Path, help='local backup, not the live device file')
    parser.add_argument('candidate_toml', type=Path, help='new file in a private local directory')
    args = parser.parse_args()
    try:
        with args.legacy_toml.open('rb') as source:
            rendered, ignored = prepare(source.read(MAX_CONFIG + 1))
        with os.fdopen(os.open(args.candidate_toml, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(rendered)
    except ValueError as exc:
        print(f'Configuration refused: {exc}', file=sys.stderr)
        return 1
    except OSError as exc:
        print(f'Cannot read backup or create candidate: {exc.strerror}', file=sys.stderr)
        return 1
    print(f'Prepared private collector TOML; ignored {ignored} unrecognized top-level entries.')
    print('No network, certificate files, accounts or device state were copied.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
