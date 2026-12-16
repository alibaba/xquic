#!/usr/bin/env python3
"""Check that the demo_server stop cases fail where they prove no stop."""

# usage: demo_server_stop_test.py <build>
#
# Runs demo_server_stop.py against the server under test with flood
# processes that send nothing, or fewer datagrams than one read event reads,
# and with a CASE_TEST_SERVER_BIN that exits at once. Each run must fail, the
# busy ones before SIGTERM.

import contextlib
import os
from pathlib import Path
import signal
import socket
import sys
import unittest
from unittest import mock

import demo_server_stop as stop_case


# fewer than RECV_BATCH datagrams in all
SHORT_FLOOD = stop_case.RECV_BATCH // stop_case.FLOOD_PROCESSES - 1


def sleeping_flood(*_args):
    """Send nothing until terminated."""
    signal.pause()


def short_flood(port, datagram, sent):
    """Send SHORT_FLOOD datagrams, then nothing until terminated."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while sent.value < SHORT_FLOOD:
            with contextlib.suppress(OSError):
                sock.sendto(datagram, ("127.0.0.1", port))
                sent.value += 1
    signal.pause()


class StopCaseTest(unittest.TestCase):
    """The stop cases fail where they prove no stop."""

    build = Path()

    def setUp(self):
        """Run in a directory of its own, apart from the cases' logs."""
        work = Path.cwd() / "demo-server-stop-selftest"
        work.mkdir(exist_ok=True)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(work)

    @mock.patch.object(stop_case, "flood", sleeping_flood)
    def test_sleeping_flood(self):
        """Flood processes that send nothing fail the busy case."""
        with self.assertRaisesRegex(AssertionError,
                                    r"busy: 0 datagrams sent, 0 read,"):
            stop_case.main(self.build, "busy")

    @mock.patch.object(stop_case, "flood", short_flood)
    def test_short_flood(self):
        """Datagrams that the server reads in smaller events fail it too."""
        total = SHORT_FLOOD * stop_case.FLOOD_PROCESSES
        with self.assertRaisesRegex(AssertionError,
                                    f"busy: {total} datagrams sent, "
                                    f"{total} read,"):
            stop_case.main(self.build, "busy")

    @mock.patch.dict(os.environ, {"CASE_TEST_SERVER_BIN": "false"})
    def test_server_override(self):
        """CASE_TEST_SERVER_BIN replaces the build's demo_server."""
        with self.assertRaisesRegex(AssertionError,
                                    "exited with 1 before serving"):
            stop_case.main(self.build, "idle")


if __name__ == "__main__":
    StopCaseTest.build = Path(sys.argv.pop(1)).resolve()
    unittest.main()
