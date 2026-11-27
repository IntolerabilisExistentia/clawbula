#!/usr/bin/env python3
"""Small network probe/transfer helper for the clawbula e2e harness.

Subcommands (all print a single result word/line on stdout):

  probe-tcp HOST PORT TIMEOUT
      Try to connect. Prints "open <sec>", "refused <sec>", "timeout <sec>",
      "unreach <sec>" or "error:<errno> <sec>".
  probe-udp HOST PORT TIMEOUT
      Send a datagram on a connected UDP socket and wait for an echo or an
      ICMP error. Prints "reply", "refused" (port unreachable), "unreach"
      (host/admin unreachable), "timeout", each followed by elapsed seconds.
  serve PROTO PORT [PORT...]
      PROTO is tcp or udp. TCP: read until EOF, reply with the hex sha256 of
      what was received, close. UDP: echo every datagram. Runs forever.
  xfer HOST PORT BYTES TIMEOUT [SECONDS]
      Send BYTES random bytes over TCP, half-close, read back the sha256 and
      compare. Prints "ok <bytes> <sec> <MB/s>" or "mismatch"/"error:...".
      With SECONDS the bytes are paced evenly over that long (one long-lived
      connection).
"""
import errno
import hashlib
import os
import socket
import sys
import threading
import time


def family_for(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def classify(err):
    e = err.errno if isinstance(err, OSError) else None
    if e == errno.ECONNREFUSED:
        return "refused"
    if e in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM):
        return "unreach"
    if isinstance(err, (socket.timeout, TimeoutError)):
        return "timeout"
    return "error:%s" % (errno.errorcode.get(e, e) if e else type(err).__name__)


def probe_tcp(host, port, timeout):
    t0 = time.monotonic()
    s = socket.socket(family_for(host), socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        res = "open"
    except Exception as err:  # noqa: BLE001
        res = classify(err)
    finally:
        s.close()
    print("%s %.3f" % (res, time.monotonic() - t0))


def probe_udp(host, port, timeout):
    t0 = time.monotonic()
    s = socket.socket(family_for(host), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    res = "timeout"
    try:
        s.connect((host, port))
        deadline = t0 + timeout
        # Resend a few times: the first datagram may trigger a handshake.
        while time.monotonic() < deadline:
            s.send(b"e2e-probe")
            s.settimeout(min(0.5, max(0.01, deadline - time.monotonic())))
            try:
                s.recv(2048)
                res = "reply"
                break
            except (socket.timeout, TimeoutError):
                continue
    except Exception as err:  # noqa: BLE001
        res = classify(err)
    finally:
        s.close()
    print("%s %.3f" % (res, time.monotonic() - t0))


def serve_tcp_conn(conn):
    h = hashlib.sha256()
    try:
        while True:
            b = conn.recv(1 << 16)
            if not b:
                break
            h.update(b)
        conn.sendall(h.hexdigest().encode())
    except OSError:
        pass
    finally:
        conn.close()


def serve_tcp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve_tcp_conn, args=(c,), daemon=True).start()


def serve_udp(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    while True:
        b, a = s.recvfrom(4096)
        s.sendto(b, a)


def serve(proto, ports):
    fn = serve_tcp if proto == "tcp" else serve_udp
    threads = [threading.Thread(target=fn, args=(p,), daemon=True) for p in ports]
    for t in threads:
        t.start()
    print("listening", flush=True)
    for t in threads:
        t.join()


def xfer(host, port, nbytes, timeout, pace=0.0):
    t0 = time.monotonic()
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        h = hashlib.sha256()
        sent = 0
        chunk = os.urandom(1 << 16)
        while sent < nbytes:
            b = chunk[: min(len(chunk), nbytes - sent)]
            s.sendall(b)
            h.update(b)
            sent += len(b)
            if pace > 0:
                ahead = t0 + pace * sent / nbytes - time.monotonic()
                if ahead > 0:
                    time.sleep(ahead)
        s.shutdown(socket.SHUT_WR)
        got = b""
        while True:
            b = s.recv(128)
            if not b:
                break
            got += b
        s.close()
    except Exception as err:  # noqa: BLE001
        print("%s %.3f" % (classify(err), time.monotonic() - t0))
        return 1
    dt = time.monotonic() - t0
    if got.decode(errors="replace") != h.hexdigest():
        print("mismatch %.3f" % dt)
        return 1
    print("ok %d %.3f %.1f" % (nbytes, dt, nbytes / dt / 1e6))
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "probe-tcp":
        probe_tcp(argv[2], int(argv[3]), float(argv[4]))
    elif cmd == "probe-udp":
        probe_udp(argv[2], int(argv[3]), float(argv[4]))
    elif cmd == "serve":
        serve(argv[2], [int(p) for p in argv[3:]])
    elif cmd == "xfer":
        pace = float(argv[6]) if len(argv) > 6 else 0.0
        return xfer(argv[2], int(argv[3]), int(argv[4]), float(argv[5]), pace)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
