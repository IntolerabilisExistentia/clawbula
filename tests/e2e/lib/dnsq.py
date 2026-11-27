#!/usr/bin/env python3
"""Minimal DNS client for the e2e harness (no dependencies).

  dnsq.py SERVER NAME TYPE [--tcp] [--port N] [--edns SIZE] [--timeout SEC]

TYPE is A, AAAA, PTR, SOA, NS, ANY, TXT or a number. For PTR, NAME may be
an IP address; it is turned into its in-addr.arpa / ip6.arpa name.

Output, one item per line:

  status RCODE [aa] [tc]
  answer TYPE OWNER VALUE
  authority TYPE OWNER VALUE
  additional TYPE OWNER VALUE

Owner names and name values are lowercase with a trailing dot; the question
is sent in the case given. Exits 2 on timeout or a malformed response.
"""
import ipaddress
import random
import socket
import struct
import sys

TYPES = {"A": 1, "NS": 2, "SOA": 6, "PTR": 12, "TXT": 16, "AAAA": 28, "OPT": 41, "ANY": 255}
NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if label:
            b = label.encode()
            out += bytes([len(b)]) + b
    return out + b"\0"


def read_name(msg, pos):
    labels, end, hops = [], None, 0
    while True:
        n = msg[pos]
        if n & 0xC0 == 0xC0:
            if end is None:
                end = pos + 2
            pos = ((n & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            if hops > 64:
                raise ValueError("pointer loop")
            continue
        if n == 0:
            return ".".join(labels).lower() + ".", (end if end is not None else pos + 1)
        labels.append(msg[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n


def rdata(msg, rtype, start, length):
    if rtype == 1 and length == 4:
        return str(ipaddress.IPv4Address(msg[start:start + 4]))
    if rtype == 28 and length == 16:
        return str(ipaddress.IPv6Address(msg[start:start + 16]))
    if rtype in (2, 12):
        return read_name(msg, start)[0]
    if rtype == 6:
        mname, p = read_name(msg, start)
        rname, p = read_name(msg, p)
        serial, refresh, retry, expire, minimum = struct.unpack("!5I", msg[p:p + 20])
        return "%s %s %d %d %d %d %d" % (mname, rname, serial, refresh, retry, expire, minimum)
    return msg[start:start + length].hex()


def main():
    args = sys.argv[1:]
    tcp = "--tcp" in args
    opts = {}
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--tcp":
            pass
        elif a in ("--port", "--edns", "--timeout"):
            opts[a] = args[i + 1]
            i += 1
        else:
            pos.append(a)
        i += 1
    server, name, qtype = pos
    port = int(opts.get("--port", 53))
    timeout = float(opts.get("--timeout", 3))
    qt = TYPES.get(qtype.upper()) or int(qtype)
    if qt == 12:
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass

    qid = random.randrange(65536)
    edns = "--edns" in opts
    msg = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    msg += encode_name(name) + struct.pack("!2H", qt, 1)
    if edns:
        msg += b"\0" + struct.pack("!HHIH", 41, int(opts["--edns"]), 0, 0)

    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        if tcp:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((server, port))
            s.sendall(struct.pack("!H", len(msg)) + msg)
            buf = b""
            while len(buf) < 2 or len(buf) < 2 + struct.unpack("!H", buf[:2])[0]:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            resp = buf[2:]
        else:
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            s.sendto(msg, (server, port))
            resp = s.recv(65536)
    except OSError as e:
        print("error %s" % e)
        sys.exit(2)

    try:
        rid, flags, qd, an, ns, ar = struct.unpack("!6H", resp[:12])
        if rid != qid or not flags & 0x8000:
            raise ValueError("bad id or not a response")
        status = ["status", RCODES.get(flags & 0xF, str(flags & 0xF))]
        if flags & 0x0400:
            status.append("aa")
        if flags & 0x0200:
            status.append("tc")
        lines = [" ".join(status)]
        p = 12
        for _ in range(qd):
            _, p = read_name(resp, p)
            p += 4
        for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
            for _ in range(count):
                owner, p = read_name(resp, p)
                rtype, _cls, _ttl, length = struct.unpack("!HHIH", resp[p:p + 10])
                p += 10
                lines.append("%s %s %s %s" % (section, NAMES.get(rtype, rtype), owner,
                                              rdata(resp, rtype, p, length)))
                p += length
        if p != len(resp):
            raise ValueError("trailing bytes")
    except (ValueError, IndexError, struct.error) as e:
        print("malformed %s" % e)
        sys.exit(2)
    print("\n".join(lines))


if __name__ == "__main__":
    main()
