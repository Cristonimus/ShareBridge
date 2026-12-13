#!/usr/bin/env python3
"""Unit test of relay_server.ProtocolTap: a made-up exchange in the consoles'
real format (see research/ounce-update/NOTES.md), fed in random pieces."""
import os
import random
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import relay_server  # noqa: E402


def msg(magic, cmd, payload):
    return magic + bytes([cmd, 0, 0, 0]) + struct.pack("<Q", len(payload)) + payload


key = struct.pack("<QIBBH", 0x0100F4C009322800, 327680, 0x81, 0, 0)
content = bytes(range(16))
requests = (msg(b"LDRq", 1, key) + msg(b"LDRq", 3, b"\x11" * 16) + msg(b"LDRq", 2, content + b"\0" * 8)
            + msg(b"LDRq", 4, struct.pack("<Q", 123456)) + msg(b"LDRq", 0, b""))
blob = os.urandom(300000)
answers = (msg(b"LDRs", 1, b"\x22" * 56) + msg(b"LDRs", 3, struct.pack("<II", 704, 1792) + b"t" * 704 + b"c" * 1792)
           + msg(b"LDRs", 2, blob) + msg(b"LDRs", 4, b""))

ok = True
for label, magic, stream, want in (("rq", b"LDRq", requests, [
        "rq cmd 1 meta info: meta 0100f4c009322800 v327680 type 0x81",
        "rq cmd 3 ticket: rights id 11111111111111111111111111111111",
        "rq cmd 2 content: content 000102030405060708090a0b0c0d0e0f +0000000000000000",
        "rq cmd 4 progress: value 123456",
        "rq cmd 0 end: "]),
        ("rs", b"LDRs", answers, [
        "rs cmd 1 meta info: 56 bytes",
        "rs cmd 3 ticket: 2504 bytes (ticket 704, certificates 1792)",
        "rs cmd 2 content: 300000 bytes",
        "rs cmd 4 progress: 0 bytes"])):
    for trial in range(50):
        lines = []
        tap = relay_server.ProtocolTap(label, magic, lines.append)
        pos = 0
        while pos < len(stream):
            n = random.randint(1, 40000)
            tap.feed(stream[pos:pos + n])
            pos += n
        if len(lines) != len(want) or any(not l.startswith(w) for l, w in zip(lines, want)):
            print("FAIL", label, trial, lines)
            ok = False
            break
lines = []
bad = relay_server.ProtocolTap("x", b"LDRq", lines.append)
bad.feed(b"\x01" * 100)
ok = ok and len(lines) == 1 and "not the console protocol" in lines[0]
print("tap: PASS" if ok else "tap: FAIL")
sys.exit(0 if ok else 1)
