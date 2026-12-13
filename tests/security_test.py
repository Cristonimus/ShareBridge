#!/usr/bin/env python3
"""Security checks of relay_server.py and pc_update.py (1.0): what someone who
finds the relay's address (a public tunnel) or hands over a bad file can do.

    security_test.py PORT
"""
import asyncio
import os
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
import pc_update  # noqa: E402

HELLO = struct.Struct("<4sIccBBIQQ")
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"security {name}: {'ok' if ok else 'FAILED'}{('  ' + detail) if detail else ''}")


async def hello(port, room, role=b"R", channel=b"I", token=0):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(HELLO.pack(b"SBR3", room, role, channel, 0, 1, 0, token, 0))
    await w.drain()
    return r, w


async def first_byte(r, timeout=10):
    try:
        return await asyncio.wait_for(r.read(1), timeout)
    except asyncio.TimeoutError:
        return None


async def network_checks(port):
    # 1. A wrong room code is refused.
    r, w = await hello(port, 1111)
    check("wrong room refused", await first_byte(r) == b"X")
    w.close()
    # 2. Guessing room codes: after a few, each answer comes slowly.
    t0 = time.monotonic()
    for room in range(2000, 2008):
        r, w = await hello(port, room)
        await first_byte(r)
        w.close()
    took = time.monotonic() - t0
    check("room guessing slowed down", took >= 6, f"8 guesses took {took:.1f} s")
    # 3. A flood of connections that never say hello: the relay keeps working.
    idle = []
    for _ in range(60):
        try:
            idle.append(await asyncio.open_connection("127.0.0.1", port))
        except OSError:
            break
    await asyncio.sleep(0.5)
    closed = 0
    for r, w in idle:
        try:
            if await asyncio.wait_for(r.read(1), 0.05) == b"":
                closed += 1
        except asyncio.TimeoutError:
            pass
    check("connection flood capped", closed >= 60 - 32, f"{closed} of 60 idle connections turned away")
    for _, w in idle:
        w.close()
    await asyncio.sleep(0.5)
    r, w = await hello(port, 4321)
    check("still answers the right room after the flood", await first_byte(r) == b"W")
    w.close()
    # 4. A "receiving system" connection nobody asked for is dropped.
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"LDRq" + bytes(12))
    await w.drain()
    check("unexpected system connection dropped", await first_byte(r) == b"")
    w.close()
    # 5. Garbage instead of a hello.
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(os.urandom(64))
    await w.drain()
    check("garbage hello dropped", await first_byte(r) == b"")
    w.close()


def file_checks(tmp):
    def bad(name, data, expect):
        p = os.path.join(tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        try:
            pc_update.Update(p)
            check(f"file: {expect}", False, "accepted")
        except pc_update.UpdateError as e:
            check(f"file: {expect}", True, str(e)[:70])
        except Exception as e:
            check(f"file: {expect}", False, f"crashed: {e!r}")

    bad("huge.nsp", b"PFS0" + struct.pack("<III", 0xFFFFFF, 0xFFFFFF, 0), "impossible file table")
    bad("short.nsp", b"PFS0" + struct.pack("<III", 2, 64, 0) + bytes(10), "cut-short NSP")
    names = b"x\xff\xfe\0"
    bad("badname.nsp", b"PFS0" + struct.pack("<III", 1, len(names), 0)
        + struct.pack("<QQII", 0, 0, 0, 0) + names, "undecodable names")
    bad("past.nsp", b"PFS0" + struct.pack("<III", 1, 8, 0) + struct.pack("<QQII", 0, 1 << 40, 0, 0)
        + b"a.nca\0\0\0", "file past the end")
    xml = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">'
           b'<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><ContentMeta>&b;</ContentMeta>')
    try:
        pc_update.parse_cnmt_xml(xml)
        check("file: .cnmt.xml with entities", False, "accepted")
    except pc_update.UpdateError:
        check("file: .cnmt.xml with entities", True)


async def main():
    port = int(sys.argv[1])
    relay = subprocess.Popen([sys.executable, "-I", os.path.join(ROOT, "relay_server.py"),
                              "--room", "4321", str(port)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        await asyncio.sleep(1)
        await network_checks(port)
    finally:
        relay.terminate()
        out = relay.communicate()[0].decode(errors="replace")
    check("no Python error in the relay", "Traceback" not in out and "never retrieved" not in out)
    with tempfile.TemporaryDirectory() as tmp:
        file_checks(tmp)
    print("security: PASS" if all(results) else "security: FAIL")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
