#!/usr/bin/env python3
"""Stop the legacy MoQ demo servers with SIGINT and SIGTERM."""

# In idle mode the server is waiting for datagrams when the signal arrives. In
# busy mode flood processes keep its receive queue full before and after the
# signal, so a read callback that drains the queue until it is empty never
# returns to the event loop that dispatches the signal. Each stop must end the
# server with status 0 within EXIT_TIMEOUT seconds and destroy its engine once.

import multiprocessing
import os
from pathlib import Path
import shutil
import signal
import socket
# Runs the demo servers of the build under test, without a shell.
import subprocess  # nosec B404
import sys
import time


SERVERS = ("moq_demo_server", "moq_demo_audio_server")
SIGNALS = (signal.SIGINT, signal.SIGTERM)
FLOOD_PROCESSES = 2
READY_TIMEOUT = 5
OVERFLOW_TIMEOUT = 5
EXIT_TIMEOUT = 5
PROBE_LOGGED = b"discard undersized new-conn packet"
ENGINE_DESTROYED = b"|xqc_engine_destroy|begin|"


def undersized_initial():
    """Return a QUIC version 1 Initial packet in a 64-byte datagram."""
    # RFC 9000 section 14.1: a server MUST discard an Initial packet carried
    # in a datagram smaller than 1200 bytes. The server drops it before
    # creating connection state, and its packet processing succeeds.
    dcid = os.urandom(8)
    header = b"\xc0\x00\x00\x00\x01" + bytes([len(dcid)]) + dcid + b"\x00"
    return header.ljust(64, b"\x00")


def listen_port():
    """Return the case runner's port, or a free loopback port."""
    port = os.environ.get("CASE_TEST_PORT")
    if port:
        return int(port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def udp_drops(port):
    """Return the datagrams dropped at the full queue of the port's socket."""
    # None where the kernel has no /proc/net/udp table
    try:
        rows = Path("/proc/net/udp").read_text().splitlines()[1:]
    except FileNotFoundError:
        return None
    for row in rows:
        fields = row.split()
        if int(fields[1].rsplit(":", 1)[1], 16) == port:
            return int(fields[-1])
    raise AssertionError(f"no UDP socket is bound to port {port}")


def flood(port, datagram):
    """Send the datagram to the port as fast as possible until terminated."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        while True:
            try:
                sock.send(datagram)
            except OSError:
                pass


def wait_until_serving(server, port, slog):
    """Probe until the server logs a probe datagram."""
    # The read event runs only inside the event loop, which starts after
    # stop() is registered for SIGINT and SIGTERM.
    probe = undersized_initial()
    deadline = time.monotonic() + READY_TIMEOUT
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while not (slog.exists() and PROBE_LOGGED in slog.read_bytes()):
            assert server.poll() is None, (
                f"server exited with {server.returncode} before serving")
            assert time.monotonic() < deadline, "server did not read a probe"
            sock.sendto(probe, ("127.0.0.1", port))
            time.sleep(0.05)


def wait_until_overflowing(server, port, baseline):
    """Wait until the kernel drops datagrams at the server's full queue."""
    deadline = time.monotonic() + OVERFLOW_TIMEOUT
    while (drops := udp_drops(port)) == baseline:
        assert server.poll() is None, (
            f"server exited with {server.returncode} under the flood")
        assert time.monotonic() < deadline, (
            "the flood did not fill the server's receive queue")
        time.sleep(0.01)
    return drops


def stop(build, binary, signum, busy):
    """Start one server, signal it, and check how it ends."""
    mode = "busy" if busy else "idle"
    name = f"{binary}-{signum.name.lower()}-{mode}"
    work = Path.cwd() / f"moq-stop-{name}"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    for cert in ("server.crt", "server.key"):
        shutil.copyfile(build / cert, work / cert)
    port = listen_port()
    slog = work / "slog"
    note = ""
    floods = []
    with (work / "server.stdout").open("w") as stdout:
        server = subprocess.Popen(  # nosec B603
            [build / "moq/demo" / binary, "-p", str(port), "-l", "d"],
            cwd=work, stdout=stdout, stderr=subprocess.STDOUT)
    try:
        wait_until_serving(server, port, slog)
        if busy:
            baseline = udp_drops(port)
            datagram = undersized_initial()
            floods = [multiprocessing.Process(target=flood,
                                              args=(port, datagram),
                                              daemon=True)
                      for _ in range(FLOOD_PROCESSES)]
            for process in floods:
                process.start()
            if baseline is not None:
                drops = wait_until_overflowing(server, port, baseline)
                note = f", {drops} datagrams dropped before the signal"
        start = time.monotonic()
        server.send_signal(signum)
        try:
            server.wait(timeout=EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{name}: still running {EXIT_TIMEOUT} s "
                                 f"after {signum.name}") from None
        elapsed = time.monotonic() - start
        assert all(process.is_alive() for process in floods), (
            f"{name}: a flood process ended before the server")
    finally:
        for process in floods:
            process.terminate()
        for process in floods:
            process.join()
        if server.poll() is None:
            server.kill()
            server.wait()
    assert server.returncode == 0, (
        f"{name}: exit status {server.returncode}, see {work}")
    teardowns = slog.read_bytes().count(ENGINE_DESTROYED)
    assert teardowns == 1, f"{name}: {teardowns} engine teardowns, see {work}"
    print(f"{name}: exit status 0 {elapsed * 1000:.0f} ms after "
          f"{signum.name}, 1 engine teardown{note}")


def main(build, mode):
    """Stop each server with each signal in the given mode."""
    assert mode in ("idle", "busy"), f"unknown mode {mode}"
    for binary in SERVERS:
        for signum in SIGNALS:
            stop(build, binary, signum, mode == "busy")
    print(f"moq demo stop {mode} passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), sys.argv[2])
