#!/usr/bin/env python3
"""Check the ready report of test_server, with and without a watched port."""

# usage: test_server_ready.py <build> <listening|bind-failure|watch-failure>
#
# case_test_start_server passes the server the descriptor of a pipe in
# XQC_TEST_SERVER_READY_FD and waits for the line "ready" on it. Here the
# server holds the only write end of the pipe, which it closes after the
# line: the end of the pipe tells that it closed the pipe, or exited.
#
# In listening mode the server binds its port and watches it. All that it
# writes to the pipe must be one "ready" line, and a datagram sent after
# that must reach it. In bind-failure mode a socket without SO_REUSEADDR
# holds the port, so the bind of the server fails. In watch-failure mode the
# bind succeeds, but libevent has no event mechanism, so that adding the
# read event of the socket fails. In both, the server must close the pipe
# without "ready" and exit with a failure status by itself.

import os
from pathlib import Path
import select
import shutil
import signal
import socket
# Runs the test server under test, without a shell.
import subprocess  # nosec B404
import sys
import time


REPORT_TIMEOUT = 5
READ_TIMEOUT = 5
EXIT_TIMEOUT = 5
PROBE_SIZE = 64
# RFC 9000 Section 14.1: a server discards an Initial packet in a datagram
# of less than 1200 bytes, before it creates any connection state
PROBE_READ = (b"|discard undersized new-conn packet|pkt_type:INIT|size:%d|"
              % PROBE_SIZE)
BIND_FAILED = b"bind socket failed"
WATCH_FAILED = b"add socket event error"
# libevent skips each event mechanism that its environment disables; without
# one, a read event has no event base, and adding it fails
NO_EVENT_MECHANISM = {"EVENT_NOEPOLL": "1", "EVENT_NOPOLL": "1",
                      "EVENT_NOSELECT": "1"}


def work_dir(build, name):
    """Return an empty directory for the run, with the server certificate."""
    work = Path.cwd() / name
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    for cert in ("server.crt", "server.key"):
        shutil.copyfile(build / cert, work / cert)
    return work


def listen_port():
    """Return the case runner's port, or a free loopback port."""
    port = os.environ.get("CASE_TEST_PORT")
    if port:
        return int(port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start(build, work, port, env=None):
    """Start the server with a ready pipe; return it and the read end."""
    read_fd, write_fd = os.pipe()
    env = dict(os.environ, **(env or {}),
               XQC_TEST_SERVER_READY_FD=str(write_fd))
    with (work / "server.stdout").open("w") as stdout:
        server = subprocess.Popen(  # nosec B603
            [str(build / "tests" / "test_server"), "-p", str(port), "-l", "d"],
            cwd=work, env=env, pass_fds=(write_fd,), stdout=stdout,
            stderr=subprocess.STDOUT)
    os.close(write_fd)
    return server, read_fd


def read_pipe(read_fd):
    """Return all that the server writes to the pipe, up to its end."""
    report = b""
    deadline = time.monotonic() + REPORT_TIMEOUT
    while True:
        left = deadline - time.monotonic()
        assert left > 0, (f"the pipe did not end within {REPORT_TIMEOUT} s, "
                          f"read {report!r}")
        if not select.select([read_fd], [], [], left)[0]:
            continue
        data = os.read(read_fd, 64)
        if not data:
            return report
        report += data


def stop(server):
    """Stop the server if it still runs; return its exit status."""
    if server.poll() is None:
        server.send_signal(signal.SIGTERM)
        try:
            server.wait(timeout=EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
    return server.returncode


def listening(build):
    """The server reports ready once, then reads a datagram sent to it."""
    work = work_dir(build, "test-server-ready-listening")
    port = listen_port()
    slog = work / "slog"
    server, read_fd = start(build, work, port)
    try:
        report = read_pipe(read_fd)
        assert report == b"ready\n", (
            f"listening: wrote {report!r} to the pipe, server status "
            f"{server.poll()}, see {work}")
        probe = bytearray(PROBE_SIZE)
        # a QUIC version 1 Initial packet with an 8-byte DCID
        probe[:15] = b"\xc0\x00\x00\x00\x01\x08" + os.urandom(8) + b"\x00"
        start_read = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(probe, ("127.0.0.1", port))
        while not slog.exists() or PROBE_READ not in slog.read_bytes():
            assert server.poll() is None, (
                f"listening: server exited with {server.returncode} after "
                f"its report, see {work}")
            assert time.monotonic() - start_read < READ_TIMEOUT, (
                "listening: the datagram sent after the report did not reach "
                f"the server within {READ_TIMEOUT} s, see {work}")
            time.sleep(0.05)
        elapsed = time.monotonic() - start_read
    finally:
        os.close(read_fd)
        status = stop(server)
    assert status == 0, f"listening: exit status {status}, see {work}"
    print(f"listening: one ready line, then read the datagram sent after it "
          f"in {elapsed * 1000:.0f} ms")


def failure(build, mode, message, env=None, holder=None):
    """The server ends the pipe without a report and exits with a failure."""
    work = work_dir(build, f"test-server-ready-{mode}")
    port = holder.getsockname()[1] if holder else listen_port()
    server, read_fd = start(build, work, port, env)
    try:
        report = read_pipe(read_fd)
        try:
            server.wait(timeout=EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            pass
        running = server.poll() is None
    finally:
        os.close(read_fd)
        status = stop(server)
    assert report == b"", (
        f"{mode}: the server wrote {report!r} to the pipe without a watched "
        f"socket, see {work}")
    assert not running, (
        f"{mode}: still running {EXIT_TIMEOUT} s after the end of the pipe, "
        f"see {work}")
    assert status != 0, f"{mode}: exit status 0, see {work}"
    # the failure is the one that the mode makes
    stdout = (work / "server.stdout").read_bytes()
    assert message in stdout, (
        f"{mode}: the server did not print {message!r}, see {work}")
    print(f"{mode}: {message.decode()}, end of the pipe without a report, "
          f"exit status {status}")


def bind_failure(build):
    """With its port held, the bind of the server fails."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(("0.0.0.0", listen_port()))  # nosec B104
        failure(build, "bind-failure", BIND_FAILED, holder=holder)


def watch_failure(build):
    """The bind succeeds, and adding the read event of the socket fails."""
    failure(build, "watch-failure", WATCH_FAILED, env=NO_EVENT_MECHANISM)


def main(build, mode):
    """Check the report in the given mode."""
    modes = {"listening": listening, "bind-failure": bind_failure,
             "watch-failure": watch_failure}
    assert mode in modes, f"unknown mode {mode}"
    modes[mode](build)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])
