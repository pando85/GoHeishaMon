#!/usr/bin/env python3
"""PTY heat-pump simulator, used by the Zig daemon's integration tests.

The daemon owns the serial side of this relationship: it opens ``Device``, sets
9600 8N1, writes a 110-byte status query plus a checksum byte, and expects a
203-byte answer whose bytes sum to zero. This module holds the other end of a
pseudo-terminal and answers exactly that, so the tests exercise the real
framing code, the real checksum rule, the change detection in ``telemetry.zig``
and the real MQTT publish path — nothing is stubbed on the daemon side.

Wire format, as ported in ``src/frame.zig`` and ``src/checksum.zig``:

* every message starts with ``0x71`` (read) or ``0xF1`` (write), then a length
  byte, then ``0x01 0x10`` for a 203-byte telemetry frame (``0x11 .. 0x50`` is
  the 20-byte optional message);
* the frame is that length plus three, so ``0x6c`` means 111 bytes on the wire;
* the final byte makes the sum of all bytes zero modulo 256.

The daemon writes the payload and the checksum as two separate ``write`` calls,
exactly like the Go original, so the simulator scans a byte stream instead of
reading one frame per ``read``.

Faults are switched from the test thread while the link thread keeps serving:
:meth:`pause` stops answering (which is how a stalled or unplugged adapter looks
to the daemon), :meth:`garble` sends a frame with a broken checksum,
:meth:`junk` puts noise on the wire before a good frame, :meth:`truncate` sends
half a frame, and :meth:`silent` stops the pump from replying to nothing else.
A K/L series pump is ``values={EXTRA_FLAG: 3}``: its main frame advertises the
extra data block, and ``extra`` (a dict of byte offsets, or ``None`` for a pump
that ignores the query) is what it answers the ``0x21`` query with;
``unsolicited_extra`` sends that block after every main frame, asked or not.
``byte_s`` paces every answer one byte at a time, :data:`BYTE_S` being the device's line.
A lost *port* (``open`` failing with ENOENT) is not simulated here: closing the
master of a pty makes the slave path unopenable for good, and that path is
covered by the mock transport in ``tests/serial_test.zig``.
"""

import os
import pty
import select
import threading
import time

QUERY_SYNC = 0x71
COMMAND_SYNC = 0xF1
TELEMETRY_LEN = 203
EXTRA_TYPE = 0x21
# Byte of the main frame that says the pump has the extra data block (>= 3).
EXTRA_FLAG = 0xC7
OPTIONAL_LEN = 20
# One byte at 9600 8E1: 11 bits.
BYTE_S = 11 / 9600.0

# Offsets inside the 203-byte frame, taken from `TopicData.topic_bit`. They count
# from the start of the frame, header included, which is how Go indexes them.
OFFSETS = {
    "Heatpump_State": 4,
    "Main_Inlet_Temp": 143,
    "Main_Outlet_Temp": 144,
    "Main_Target_Temp": 153,
    "Compressor_Freq": 166,
    "Outside_Temp": 142,
}


def checksum(data: bytes) -> int:
    """Go's ``calcChecksum``: (sum ^ 0xFF) + 1, truncated to a byte."""
    return (((sum(data) & 0xFF) ^ 0xFF) + 1) & 0xFF


def build_frame(header: bytes, body_len: int, values: dict, sync: int = QUERY_SYNC) -> bytes:
    """A frame of ``body_len`` bytes plus checksum, with ``values`` written at their offsets.

    Keys may be byte offsets or the topic names in :data:`OFFSETS`, which is what a
    test would rather write.
    """
    frame = bytearray(body_len)
    frame[0:len(header)] = header
    for key, value in values.items():
        offset = key if isinstance(key, int) else OFFSETS.get(key)
        if offset is not None and 4 <= offset < body_len - 1:
            frame[offset] = value & 0xFF
    frame.append(checksum(frame))
    return bytes(frame)


def telemetry_frame(values: dict) -> bytes:
    return build_frame(bytes([QUERY_SYNC, 0xC8, 0x01, 0x10]), TELEMETRY_LEN - 1, values)


def extra_frame(values: dict) -> bytes:
    return build_frame(bytes([QUERY_SYNC, 0xC8, 0x01, EXTRA_TYPE]), TELEMETRY_LEN - 1, values)


def optional_frame(values: dict) -> bytes:
    return build_frame(bytes([QUERY_SYNC, 0x11, 0x01, 0x50]), OPTIONAL_LEN - 1, values)


class HeatPumpSim:
    """The pump end of a pseudo-terminal.

    ``start`` returns the slave path to put in the daemon's ``Device`` option;
    everything else is observed through :attr:`queries`, :attr:`commands` and
    :attr:`frames_sent`.
    """

    def __init__(self, values=None, respond=True, with_optional=False, extra=None, unsolicited_extra=False, byte_s=0.0):
        self.values = dict(values or {})
        self.byte_s = byte_s
        self.sending = False
        self.reply_ends = []
        self.extra = extra
        self.unsolicited_extra = unsolicited_extra
        self.extra_queries = 0
        self.respond = respond
        self.with_optional = with_optional
        self.queries = 0
        self.commands = []
        self.frames_sent = 0
        self.junk_next = 0
        self.garble_next = 0
        self.truncate_next = 0
        self.bad_length_next = 0
        self.error = None
        self.rx_bytes = 0
        self.log = []
        self._rx = bytearray()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._master = None
        self._slave = None
        self._thread = None
        self.path = None

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        self._master, self._slave = pty.openpty()
        self.path = os.ttyname(self._slave)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self.path

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        for fd in (self._slave, self._master):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._master = self._slave = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_exc):
        self.stop()

    # -- faults ------------------------------------------------------------

    def pause(self):
        """Stop answering: the port stays open and goes quiet."""
        self.respond = False

    def resume(self, values=None):
        self.respond = True
        if values:
            self.values.update(values)

    def set_values(self, **values):
        self.values.update(values)

    def junk(self, count=8):
        """Noise in front of the next answer, which the framing has to resynchronise past."""
        self.junk_next = count

    def garble(self, times=1):
        """Next answers carry a wrong checksum byte."""
        self.garble_next = times

    def truncate(self, times=1):
        """Next answers are cut in half: a partial frame the reader must not latch onto."""
        self.truncate_next = times

    def bad_length(self, times=1):
        """Next answers claim to be longer than they are."""
        self.bad_length_next = times

    # -- link thread -------------------------------------------------------

    def _serve(self):
        # A crash in the link thread would otherwise be invisible to the test, and
        # every check that follows would read as "the daemon published nothing".
        try:
            self._serve_loop()
        except Exception as exc:  # noqa: BLE001
            import traceback

            with self._lock:
                self.error = "%s: %s | %s" % (
                    type(exc).__name__,
                    exc,
                    traceback.format_exc().splitlines()[-3:],
                )

    def _serve_loop(self):
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._master], [], [], 0.05)
            except (OSError, ValueError):
                return
            if self._master not in ready:
                continue
            try:
                data = os.read(self._master, 4096)
            except OSError:
                return  # the daemon closed the slave
            if not data:
                return
            self.rx_bytes += len(data)
            self._consume(data)

    def _consume(self, data):
        self._rx.extend(data)
        while True:
            start = _find_start(self._rx)
            if start is None:
                with self._lock:
                    self.log.append("discarded %d bytes" % len(self._rx))
                self._rx.clear()
                return
            if start:
                del self._rx[:start]
            if len(self._rx) < 4:
                return
            length = self._rx[1] + 3
            if len(self._rx) < length:
                return
            frame = bytes(self._rx[:length])
            del self._rx[:length]
            if checksum(frame) != 0:
                with self._lock:
                    self.log.append("bad checksum on %d bytes" % length)
                continue
            self._handle(frame)

    def _handle(self, frame):
        # The sync byte tells the two apart: 0x71 is a read (the periodic status
        # query), 0xF1 is a write. Length alone does not, because both are 111 bytes.
        if frame[0] == COMMAND_SYNC:
            with self._lock:
                self.commands.append(frame)
        elif frame[3] == EXTRA_TYPE:
            with self._lock:
                self.extra_queries += 1
                extra = None if self.extra is None else dict(self.extra)
            if extra is not None and self.respond:
                try:
                    self._send(extra_frame(extra))
                except OSError:
                    pass
            return
        else:
            with self._lock:
                self.queries += 1
        self._answer()

    def _send(self, data):
        """Puts bytes on the line: at once, or one every ``byte_s`` like a real UART.

        The schedule is absolute, so a late wakeup of this thread does not stretch the frame."""
        if not self.byte_s:
            os.write(self._master, data)
            return
        self.sending = True
        try:
            begun = time.monotonic()
            for i in range(len(data)):
                late = begun + (i + 1) * self.byte_s - time.monotonic()
                if late > 0:
                    time.sleep(late)
                os.write(self._master, data[i:i + 1])
            self.reply_ends.append(time.monotonic())
        finally:
            self.sending = False

    def _answer(self):
        if not self.respond:
            return
        with self._lock:
            values = dict(self.values)
            junk = self.junk_next
            garble = self.garble_next
            truncate = self.truncate_next
            bad_length = self.bad_length_next
            self.bad_length_next = max(0, bad_length - 1)
            self.junk_next = max(0, junk - 1)
            self.garble_next = max(0, garble - 1)
            self.truncate_next = max(0, truncate - 1)
            self.sending = bool(self.byte_s)
        try:
            if junk:
                self._send(bytes((i * 37 + 11) & 0xFF for i in range(junk)))
            frame = telemetry_frame(values)
            if bad_length:
                # The header claims 258 bytes; the checksum still adds up over the real 203.
                frame = bytearray(frame[:-1])
                frame[1] = 0xFF
                frame = bytes(frame) + bytes([checksum(frame)])
            if garble:
                frame = frame[:-1] + bytes([(frame[-1] + 1) & 0xFF])
            if truncate:
                # Half a frame, then the next query gets a whole one: the reader has
                # to drop the fragment rather than decode it as telemetry.
                self._send(frame[: TELEMETRY_LEN // 2])
                return
            self._send(frame)
            if self.with_optional:
                self._send(optional_frame(values))
            if self.unsolicited_extra:
                self._send(extra_frame(self.extra or {}))
            self.frames_sent += 1
        except OSError:
            pass

    # -- helpers for the tests --------------------------------------------

    def wait_for_query(self, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if self.queries or self.commands:
                    return True
            time.sleep(0.05)
        return False

    def command_count(self):
        with self._lock:
            return len(self.commands)

    def command_with(self, index: int, value: int) -> bool:
        """True if any received command frame carries ``value`` at ``index``."""
        with self._lock:
            frames = list(self.commands)
        return any(len(f) > index and f[index] == value for f in frames)


def _find_start(buf: bytearray):
    for i, b in enumerate(buf):
        if b in (QUERY_SYNC, COMMAND_SYNC):
            return i
    return None


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser(description="standalone PTY heat-pump simulator")
    ap.add_argument("--values", default="{}", help="JSON of {topic name: byte value}")
    ap.add_argument("--optional", action="store_true", help="also send the 20-byte message")
    args = ap.parse_args()

    raw = {OFFSETS.get(k, 143): v for k, v in json.loads(args.values).items()}
    sim = HeatPumpSim(values=raw, with_optional=args.optional)
    print(sim.start(), flush=True)
    try:
        while True:
            time.sleep(1)
            print("queries=%d commands=%d" % (sim.queries, len(sim.commands)), flush=True)
    except KeyboardInterrupt:
        sim.stop()
