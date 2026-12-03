#!/usr/bin/env python3
"""Exercise the descriptor checks without changing the test runner's UID."""

import ctypes
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'src/mqtt_material.c'


class MqttMaterial(unittest.TestCase):
    def test_only_private_regular_files_are_opened(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            lib = root / 'material.so'
            subprocess.run(['cc', '-shared', '-fPIC', '-o', lib, SOURCE], check=True)
            open_pem = ctypes.CDLL(str(lib)).ghm_open_private_mqtt_pem
            open_pem.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            open_pem.restype = ctypes.c_int
            inbox = root / 'inbox'
            inbox.mkdir(mode=0o700)
            pem = inbox / 'test.pem'
            pem.write_bytes(b'fixture')
            pem.chmod(0o600)

            def open_material(where=inbox, name=pem.name, uid=os.getuid()):
                return open_pem(os.fsencode(where), os.fsencode(name), uid)

            fd = open_material()
            self.assertGreaterEqual(fd, 0)
            try:
                self.assertEqual(os.read(fd, 32), b'fixture')
            finally:
                os.close(fd)
            self.assertEqual(open_material(uid=os.getuid() + 1), -1)
            (root / 'dir-link').symlink_to(inbox, target_is_directory=True)
            self.assertEqual(open_material(where=root / 'dir-link'), -1)
            (inbox / 'link.pem').symlink_to(pem)
            self.assertEqual(open_material(name='link.pem'), -1)
            os.mkfifo(inbox / 'fifo.pem', 0o600)
            self.assertEqual(open_material(name='fifo.pem'), -1)
            os.link(pem, inbox / 'hardlink.pem')
            self.assertEqual(open_material(), -1)
            (inbox / 'hardlink.pem').unlink()
            pem.chmod(0o640)
            self.assertEqual(open_material(), -1)
            pem.chmod(0o600)
            inbox.chmod(0o750)
            self.assertEqual(open_material(), -1)


if __name__ == '__main__':
    unittest.main()
