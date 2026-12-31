#!/usr/bin/env python3
"""Check the ready report of demo_server, with and without a bound port."""

# usage: demo_server_ready.py <build> <listening|bind-failure>
#
# case_test_start_server passes the server the descriptor of a pipe in
# XQC_TEST_SERVER_READY_FD and waits for the line "ready" on it. Here the
# server holds the only write end of the pipe, so the end of file tells that
# it closed the pipe, or exited, without the line.
#
# In listening mode the server binds its port. It must send "ready", and a
# single datagram sent after that must reach it: the report comes with a
# usable listener. In bind-failure mode, sockets without SO_REUSEADDR hold
# the port on IPv4 and IPv6, so both binds of the server fail. It must close
# the pipe without "ready" and exit with a failure status.

import os
from pathlib import Path
import select
import shutil
import signal
import socket
# Runs the demo server under test, without a shell.
import subprocess  # nosec B404
import sys
import time

import demo_server_stop as stop_case


REPORT_TIMEOUT = 5
READ_TIMEOUT = 5
EXIT_TIMEOUT = 5
BIND_FAILED = b"bind socket failed, family: %d,"


def work_dir(build, name):
    """Return an empty directory for the run, with the server certificate."""
    work = Path.cwd() / name
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    for cert in ("server.crt", "server.key"):
        shutil.copyfile(build / cert, work / cert)
    return work


def start(build, work, port):
    """Start the server with a ready pipe; return it and the read end."""
    read_fd, write_fd = os.pipe()
    env = dict(os.environ, XQC_TEST_SERVER_READY_FD=str(write_fd))
    with (work / "server.stdout").open("w") as stdout:
        server = subprocess.Popen(  # nosec B603
            [stop_case.server_binary(build), "-p", str(port), "-l", "d",
             "-L", "slog"],
            cwd=work, env=env, pass_fds=(write_fd,), stdout=stdout,
            stderr=subprocess.STDOUT)
    os.close(write_fd)
    return server, read_fd


def read_report(read_fd):
    """Return what the server writes to the pipe up to a line end or EOF."""
    report = b""
    deadline = time.monotonic() + REPORT_TIMEOUT
    while not report.endswith(b"\n"):
        left = deadline - time.monotonic()
        assert left > 0, (f"neither a report nor the end of the pipe within "
                          f"{REPORT_TIMEOUT} s, read {report!r}")
        if not select.select([read_fd], [], [], left)[0]:
            continue
        data = os.read(read_fd, 64)
        if not data:
            break
        report += data
    return report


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


def hold_port(port):
    """Bind the port on IPv4 and IPv6 without SO_REUSEADDR."""
    holders = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM)]
    holders[0].bind(("0.0.0.0", port))  # nosec B104
    try:
        ipv6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        # without IPv6, the IPv6 socket of the server fails as well
        return holders
    holders.append(ipv6)
    # the IPv4 socket holds the IPv4 port: this one takes IPv6 only
    ipv6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    ipv6.bind(("::", port))
    return holders


def listening(build):
    """The server reports ready, and then reads a datagram sent to it."""
    work = work_dir(build, "demo-server-ready-listening")
    port = stop_case.listen_port()
    slog = work / "slog"
    server, read_fd = start(build, work, port)
    try:
        report = read_report(read_fd)
        assert report == b"ready\n", (
            f"listening: report {report!r}, server status {server.poll()}, "
            f"see {work}")
        start_read = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(stop_case.undersized_initial(stop_case.PROBE_SIZE),
                        ("127.0.0.1", port))
        while stop_case.PROBE_READ not in slog.read_bytes():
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
    print(f"listening: ready, then read the datagram sent after the report "
          f"in {elapsed * 1000:.0f} ms")


def bind_failure(build):
    """With its port held, the server exits without a report."""
    work = work_dir(build, "demo-server-ready-bind-failure")
    port = stop_case.listen_port()
    holders = hold_port(port)
    try:
        server, read_fd = start(build, work, port)
        try:
            report = read_report(read_fd)
            try:
                server.wait(timeout=EXIT_TIMEOUT)
            except subprocess.TimeoutExpired:
                pass
            running = server.poll() is None
        finally:
            os.close(read_fd)
            status = stop(server)
    finally:
        for sock in holders:
            sock.close()
    stdout = (work / "server.stdout").read_bytes()
    families = [family for family in (socket.AF_INET, socket.AF_INET6)
                if BIND_FAILED % family in stdout]
    assert len(holders) == 1 or len(families) == 2, (
        f"bind-failure: binds failed for families {families}, see {work}")
    assert report == b"", (
        f"bind-failure: the server reported {report!r} without a socket, "
        f"see {work}")
    assert not running, (
        f"bind-failure: still running {EXIT_TIMEOUT} s after the end of the "
        f"pipe, without a socket, see {work}")
    assert status != 0, (
        f"bind-failure: exit status 0 without a socket, see {work}")
    print(f"bind-failure: {len(families)} binds failed, end of the pipe "
          f"without a report, exit status {status}")


def main(build, mode):
    """Check the report in the given mode."""
    modes = {"listening": listening, "bind-failure": bind_failure}
    assert mode in modes, f"unknown mode {mode}"
    modes[mode](build)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])
