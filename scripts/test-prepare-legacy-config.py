#!/usr/bin/env python3
"""Offline migration-preparation checks. Run with Python 3.11 or newer."""

import pathlib
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest

TOOL = pathlib.Path(__file__).with_name('prepare-legacy-config.py')
LEGACY = br'''Device = "/dev/ttyUSB0"
mqttserver = "mqtt.example.test"
MqttPort = "8883"
MqttLogin = "test-user"
MqttPass = 'fixture # "quoted" \ password'
Mqtt_topic_base = "heatpump/main"
Mqtt_set_base = "heatpump/set"
MqttClientID = "keep-this-id"
MqttUseTLS = true
MqttCaCertFile = "/etc/certs/ca.pem"
MqttClientCertFile = "/etc/certs/client.pem"
MqttClientKeyFile = "/etc/certs/client.key"
HAAutoDiscover = true
Aquarea2mqttCompatible = true
Aquarea2mqttPumpID = "id"
Readonly = false
EnableCommand = true
UnknownLegacy = "drop me"
'''


class PrepareConfig(unittest.TestCase):
    def run_tool(self, legacy, existing=None):
        with tempfile.TemporaryDirectory() as d:
            source, out = (pathlib.Path(d) / n for n in ('legacy.toml', 'v2.toml'))
            source.write_bytes(legacy)
            if existing is not None:
                out.write_bytes(existing)
            run = subprocess.run([sys.executable, TOOL, source, out], capture_output=True)
            self.assertEqual(source.read_bytes(), legacy)
            self.assertNotIn(b'fixture #', run.stdout + run.stderr)
            if not out.exists():
                return run, None, None
            return run, out.read_bytes(), stat.S_IMODE(out.stat().st_mode)

    def test_preserves_compatible_settings_and_pins_policy(self):
        run, rendered, mode = self.run_tool(LEGACY)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(mode, 0o600)
        expected = tomllib.loads(LEGACY.decode())
        expected['MqttServer'] = expected.pop('mqttserver')
        del expected['UnknownLegacy']
        expected.update(Readonly=True, EnableCommand=False, MqttTLSInsecure=False)
        self.assertEqual(tomllib.loads(rendered.decode()), expected)

    def test_refusals_do_not_create_output(self):
        for bad in (
            LEGACY + b'MqttTLSInsecure = true\n',
            LEGACY + b'MqttServer = "duplicate"\n',
            LEGACY.replace(b'"8883"', b'8883'),
            LEGACY.replace(b'/etc/certs/ca.pem', b''),
            LEGACY.replace(b'/etc/certs/client.key', b''),
            LEGACY + b'LogLevel = "unclosed\n',
            LEGACY + b'#' * (16 * 1024),
        ):
            with self.subTest(case=bad[-45:]):
                run, rendered, _ = self.run_tool(bad)
                self.assertEqual(run.returncode, 1)
                self.assertIsNone(rendered)

    def test_does_not_replace_existing_candidate(self):
        run, rendered, _ = self.run_tool(LEGACY, existing=b'keep this')
        self.assertEqual(run.returncode, 1)
        self.assertEqual(rendered, b'keep this')


if __name__ == '__main__':
    unittest.main()
