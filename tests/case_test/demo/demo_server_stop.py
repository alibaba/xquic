#!/usr/bin/env python3
"""Stop demo_server or test_server with SIGTERM, idle or under a flood."""

# usage: demo_server_stop.py <build> <idle|busy> [demo_server|test_server]
#
# The server under test is CASE_TEST_SERVER_BIN, as in the other cases of
# its group, or else the demo_server, by default, or the test_server of the
# build. In idle mode it is waiting for datagrams when SIGTERM arrives. In
# busy mode flood processes keep its read loop busy before and after the
# signal, so a read callback that reads until the receive queue is empty
# never returns to the event loop that acts on the signal. The stop must end
# the server with status 0 within EXIT_TIMEOUT seconds and destroy its engine
# once.
#
# The busy mode sends SIGTERM only once the server's own log shows a read
# event that read RECV_BATCH flood datagrams, which takes a flood that
# refills the receive queue as fast as the server reads it. A flood that
# sends nothing, or too little for that, fails the case before the signal,
# on every platform.

import multiprocessing
import os
from pathlib import Path
import shutil
import signal
import socket
# Runs the demo server under test, without a shell.
import subprocess  # nosec B404
import sys
import time


FLOOD_PROCESSES = 2
READY_TIMEOUT = 5
BUSY_TIMEOUT = 5
EXIT_TIMEOUT = 5
# XQC_DEMO_SVR_RECV_BATCH and XQC_TEST_SVR_RECV_BATCH: the most datagrams
# that demo_server and test_server read in one read event before they return
# to their event loop
RECV_BATCH = 256
PROBE_SIZE = 64
FLOOD_SIZE = 100
DISCARDED = b"|discard undersized new-conn packet|pkt_type:INIT|size:%d|"
PROBE_READ = DISCARDED % PROBE_SIZE
FLOOD_READ = DISCARDED % FLOOD_SIZE
# xqc_engine_finish_recv() ends each read event, and its main logic logs this
LOOP_PASS = b"|xqc_engine_main_logic|BEGIN|"
ENGINE_DESTROYED = b"|xqc_engine_destroy|begin|"
# each server of the build, and its options besides the port: a debug log in
# slog
SERVERS = {
    "demo_server": ("demo/demo_server", ["-l", "d", "-L", "slog"]),
    "test_server": ("tests/test_server", ["-l", "d", "-o", "slog"]),
}


def undersized_initial(size):
    """Return a QUIC version 1 Initial packet in a datagram of the size."""
    # RFC 9000 section 14.1: a server MUST discard an Initial packet carried
    # in a datagram smaller than 1200 bytes. The server drops it before
    # creating connection state, and its packet processing succeeds.
    dcid = os.urandom(8)
    header = b"\xc0\x00\x00\x00\x01" + bytes([len(dcid)]) + dcid + b"\x00"
    return header.ljust(size, b"\x00")


def listen_port():
    """Return the case runner's port, or a free loopback port."""
    port = os.environ.get("CASE_TEST_PORT")
    if port:
        return int(port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def server_binary(build, kind):
    """Return the path of CASE_TEST_SERVER_BIN or the build's server."""
    server = (os.environ.get("CASE_TEST_SERVER_BIN")
              or str(build / SERVERS[kind][0]))
    # a name without a slash is looked up in PATH, as a shell would
    return os.path.abspath(shutil.which(server) or server)


def flood(port, datagram, sent):
    """Send the datagram to the port as fast as possible until terminated."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        while True:
            try:
                sock.send(datagram)
            except OSError:
                continue
            sent.value += 1


def start_flood(port):
    """Start the flood processes, each with its count of datagrams sent."""
    datagram = undersized_initial(FLOOD_SIZE)
    sent = [multiprocessing.RawValue("Q", 0) for _ in range(FLOOD_PROCESSES)]
    floods = [multiprocessing.Process(target=flood,
                                      args=(port, datagram, count),
                                      daemon=True)
              for count in sent]
    for process in floods:
        process.start()
    return floods, sent


def served(slog):
    """Tell whether the log shows a probe read, then the end of its event."""
    log = slog.read_bytes() if slog.exists() else b""
    return LOOP_PASS in log.partition(PROBE_READ)[2]


def wait_until_serving(server, port, slog):
    """Probe until the server reads a probe and ends its read event."""
    # The server reads datagrams only inside its event loop, which starts
    # after its SIGTERM handling is set up.
    # The end of the event also shows that the server logs LOOP_PASS, which
    # wait_until_busy() needs to tell read events apart.
    probe = undersized_initial(PROBE_SIZE)
    deadline = time.monotonic() + READY_TIMEOUT
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        while not served(slog):
            assert server.poll() is None, (
                f"server exited with {server.returncode} before serving")
            assert time.monotonic() < deadline, (
                "server did not read a probe and end its read event")
            sock.sendto(probe, ("127.0.0.1", port))
            time.sleep(0.05)


def wait_until_busy(server, slog, offset, sent):
    """Wait until the server reads RECV_BATCH flood datagrams in one event."""
    # The datagrams logged between two LOOP_PASS lines were read in one read
    # event: each recvfrom() of the event found a datagram in the queue.
    deadline = time.monotonic() + BUSY_TIMEOUT
    pending = b""
    read = run = busiest = 0
    while busiest < RECV_BATCH:
        assert server.poll() is None, (
            f"server exited with {server.returncode} under the flood")
        assert time.monotonic() < deadline, (
            "the flood did not keep the server's read loop busy: "
            f"{sum(count.value for count in sent)} datagrams sent, {read} "
            f"read, at most {busiest} of them in one read event")
        time.sleep(0.01)
        with slog.open("rb") as log:
            log.seek(offset)
            data = log.read()
        offset += len(data)
        *lines, pending = (pending + data).split(b"\n")
        for line in lines:
            if FLOOD_READ in line:
                read += 1
                run += 1
                busiest = max(busiest, run)
            elif LOOP_PASS in line:
                run = 0
    return read


def stop(build, busy, kind):
    """Start the server, send it SIGTERM, and check how it ends."""
    name = f"{kind.replace('_', '-')}-stop-{'busy' if busy else 'idle'}"
    work = Path.cwd() / name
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
            [server_binary(build, kind), "-p", str(port)] + SERVERS[kind][1],
            cwd=work, stdout=stdout, stderr=subprocess.STDOUT)
    try:
        wait_until_serving(server, port, slog)
        if busy:
            offset = slog.stat().st_size
            floods, sent = start_flood(port)
            read = wait_until_busy(server, slog, offset, sent)
            note = (f", {sum(count.value for count in sent)} datagrams sent "
                    f"and {read} read before the signal, {RECV_BATCH} of "
                    "them in one read event")
        start = time.monotonic()
        server.send_signal(signal.SIGTERM)
        try:
            server.wait(timeout=EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{name}: still running {EXIT_TIMEOUT} s "
                                 "after SIGTERM") from None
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
    print(f"{name}: exit status 0 {elapsed * 1000:.0f} ms after SIGTERM, "
          f"1 engine teardown{note}")


def main(build, mode, kind="demo_server"):
    """Stop the server of the kind in the given mode."""
    assert mode in ("idle", "busy"), f"unknown mode {mode}"
    assert kind in SERVERS, f"unknown server {kind}"
    stop(build, mode == "busy", kind)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), *sys.argv[2:])
