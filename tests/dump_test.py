#!/usr/bin/env python3
"""PC test of relay_server.py --dump: a stand-in for a SENDING console (its
ShareBridge app's offer, file list and data link, and its system answering
requests from an update file) sends an update; the relay must save it as an NSP
whose files are byte-identical.

Cases (0.6):
  keys+list           Switch 1 update, prod.keys, a 0.6 console (sends the file list)
  refuse-ticket       the same; the console refuses the ticket (what it does for
                      personalized ones): the NSP is written without a ticket
  keys-0.5            prod.keys, a 0.5 console (no file list): as in 0.5
  nokeys+list         no prod.keys: the list comes from the console
  nokeys-0.5          no prod.keys, no list: nothing to go on; only the metadata
                      file is kept, no NSP
  s2+list             a Switch 2 format update (NHR0 headers nobody can decrypt),
                      no prod.keys: NSP "[Switch 2]" with a .cnmt.xml, which
                      pc_update then reads again (--serve of a Switch 2 dump)
  s2+keys+list        the same with prod.keys (they can't help; the list is used)
  s2-0.5              a Switch 2 update from a 0.5 console: metadata file only

    dump_test.py WORK_DIR PORT [UPDATE.nsp PROD.KEYS]   (prints "dump: PASS" / "dump: FAIL ...")
With an NSP and keys, that real update is the Switch 1 one the stand-in console sends."""
import asyncio
import hashlib
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import pc_update  # noqa: E402
from make_test_nsp import pfs0  # noqa: E402

HELLO = struct.Struct("<4sIccBBIQQ")
FRAME = struct.Struct("<BBHIQ")
OFFER_HEAD = struct.Struct("<4sBB2xQQIII16s256s4x")
FILE_LIST_HEAD = struct.Struct("<4sIII")
FILE_ENTRY = struct.Struct("<16s16sQBBBB4x")


def file_list(entries, status=0):
    """What a 0.6 console sends after 'G': entries = [(content id, size, type, rights id or None)]."""
    body = b"".join(FILE_ENTRY.pack(cid, rid or bytes(16), size, ctype, 0, 0, 1)
                    for cid, size, ctype, rid in entries)
    return FILE_LIST_HEAD.pack(b"SBCL", len(entries), status, 0) + body


def console_entries(update, types):
    """The list a console's content database gives for an update: its contents and
    the metadata file, each with the rights ID (all of them use the one ticket)."""
    rights = next(iter(update.tickets), None)
    out = [(cid, size, types[cid], rights) for cid, size, _t, _h in update.contents]
    return out + [(update.meta_id, update.content_size(update.meta_id), 0, None)]


def make_s2_nsp(work):
    """A Switch 2 format update: every NCA starts with the plain "NHR0" header prefix,
    the rest is random (no keys exist for it). Named the usual way."""
    rnd = os.urandom

    def nhr0(size):
        b = bytearray(rnd(size))
        b[0x200:0x210] = b"NHR0" + bytes([1]) + bytes(11)
        return bytes(b)

    app, version = 0x0100F00D00010000, 65536
    patch = app | 0x800
    rights = patch.to_bytes(8, "big") + bytes(7) + b"\x15"
    meta = nhr0(0x1400)
    contents = [(1, nhr0(2 << 20)), (3, nhr0(300000)), (5, nhr0(70000))]
    types = {}
    files = []
    for ctype, body in contents:
        cid = hashlib.sha256(body).digest()[:16]
        types[cid] = ctype
        files.append((cid.hex() + ".nca", body))
    files.append((hashlib.sha256(meta).digest()[:16].hex() + ".cnmt.nca", meta))
    files += [(rights.hex() + ".tik", rnd(0x2C0)), (rights.hex() + ".cert", rnd(0x700))]
    path = os.path.join(work, f"S2Game[{patch:016X}][v{version}].nsp")
    with open(path, "wb") as f:
        f.write(pfs0(files))
    return path, types


async def console(port, room, update, refuse_ticket, listing):
    token = int.from_bytes(os.urandom(8), "little") | 1
    # offer channel
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(HELLO.pack(b"SBR3", room, b"S", b"I", 0, 1, 0, 0, 0))
    while (c := await r.readexactly(1)) != b"P":
        assert c == b"W", c
    offer = OFFER_HEAD.pack(b"SBR3", update.platform, 1, token, update.application_id, update.version,
                            1, 1, b"1.2.0", b"Test Game")
    offer += update.meta_key + bytes(17 * 16) + bytes(16 * 0x100)
    w.write(offer)
    assert await r.readexactly(1) == b"R", "the PC didn't accept"
    w.write(b"G")
    if listing is not None:          # 0.6
        w.write(listing)
    await w.drain()
    # data channel
    dr, dw = await asyncio.open_connection("127.0.0.1", port)
    dw.write(HELLO.pack(b"SBR3", room, b"S", b"D", 0, 1, 0, token, 0))
    while (c := await dr.readexactly(1)) != b"P":
        assert c == b"W", c
    out_pos = 0          # our stream (answers)
    inbox = bytearray()  # the relay's stream (requests)
    in_rx = 0

    def frame(t, flags=0, value=0, payload=b""):
        dw.write(FRAME.pack(t, flags, 0, len(payload), value) + payload)

    async def send(data):
        nonlocal out_pos
        for i in range(0, len(data), 0x8000):
            chunk = data[i:i + 0x8000]
            frame(ord("D"), 0, out_pos, chunk)
            out_pos += len(chunk)
            await dw.drain()

    async def finish():
        frame(ord("F"), 0, out_pos)
        frame(ord("B"), 1)
        await dw.drain()

    def done():
        dw.close()
        w.close()

    while True:
        try:
            hdr = await dr.readexactly(16)
            t, flags, _, n, value = FRAME.unpack(hdr)
            payload = await dr.readexactly(n) if n else b""
        except asyncio.IncompleteReadError:
            done()
            return
        if t == ord("S") and value == 2:   # the PC stopped (couldn't save it)
            await finish()
            done()
            return
        if t != ord("D") or value + n <= in_rx:
            continue
        inbox += payload[in_rx - value:]
        in_rx = value + n
        frame(ord("A"), 0, in_rx)
        while len(inbox) >= 16:
            size = struct.unpack_from("<Q", inbox, 8)[0]
            if len(inbox) < 16 + size:
                break
            cmd, req = inbox[4], bytes(inbox[16:16 + size])
            del inbox[:16 + size]
            head = lambda c, sz: b"LDRs" + bytes([c, 0, 0, 0]) + struct.pack("<Q", sz)  # noqa: E731
            if cmd == 0:
                await finish()
                done()
                return
            if cmd == 1:
                await send(head(1, 56) + update.meta_info)
            elif cmd == 2:
                cid = req[:16]
                total = update.content_size(cid)
                await send(head(2, total) + update.read_content(cid, 0, total))
            elif cmd == 3:
                if refuse_ticket:  # a console ends the session for a personalized ticket
                    await finish()
                    done()
                    return
                tik, cert = update.tickets[req[:16]]
                body = struct.pack("<II", len(tik), len(cert)) + tik + cert
                await send(head(3, len(body)) + body)
            elif cmd == 4:
                await send(head(4, 0))


def check(case, out, src, keys, refuse, expect):
    """Problems with what the relay saved (an empty list = PASS)."""
    bad = []
    names = os.listdir(out) if os.path.isdir(out) else []
    nsps = [f for f in names if f.endswith(".nsp")]
    if expect == "meta":
        metas = [f for f in names if f.endswith("_meta.nca")]
        if nsps:
            bad.append("an NSP was saved without a file list")
        if len(metas) != 1:
            bad.append("the metadata file wasn't kept")
        elif open(os.path.join(out, metas[0]), "rb").read() != src.nsp.read(src.meta_name):
            bad.append("the kept metadata file differs")
        return bad
    if len(nsps) != 1:
        return ["no NSP saved"]
    s2 = expect == "s2"
    if ("[Switch 2]" in nsps[0]) != s2:
        bad.append(f"file name {nsps[0]!r}")
    path = os.path.join(out, nsps[0])
    nsp = pc_update.Pfs0(open(path, "rb"))
    for name in src.nsp.files:
        if name.endswith(".cnmt.xml"):
            continue
        if refuse and (name.endswith(".tik") or name.endswith(".cert")):
            if name in nsp.files:
                bad.append(f"{name} present although the ticket was refused")
            continue
        if name not in nsp.files or nsp.read(name) != src.nsp.read(name):
            bad.append(f"{name} missing or different")
    xmls = [n for n in nsp.files if n.endswith(".cnmt.xml")]
    if s2 != bool(xmls):
        bad.append(".cnmt.xml " + ("missing" if s2 else "written for a Switch 1 update"))
    if xmls:
        tid, ver, mtype, app, contents = pc_update.parse_cnmt_xml(nsp.read(xmls[0]))
        want = sorted((c[0], c[1]) for c in src.contents)
        if (tid, ver, mtype, app) != (src.title_id, src.version, 0x81, src.application_id):
            bad.append(".cnmt.xml: wrong ID/version")
        if sorted((c[0], c[1]) for c in contents) != want:
            bad.append(".cnmt.xml: wrong file list")
        for cid, _size, _t, sha in contents:
            if hashlib.sha256(nsp.read(cid.hex() + ".nca")).digest() != sha:
                bad.append(f".cnmt.xml: wrong hash for {cid.hex()}")
    if not refuse:
        # --serve must be able to send it again: with keys (Switch 1), else from the
        # .cnmt.xml (Switch 2) or the file name
        try:
            again = pc_update.Update(path, keys if keys and not s2 else None)
            if again.check_hashes():
                bad.append("saved NSP has bad hashes")
            if s2 and (again.platform != 2 or "cnmt.xml" not in again.source):
                bad.append(f"saved Switch 2 NSP read back wrong ({again.platform}, {again.source})")
        except pc_update.UpdateError as e:
            bad.append(f"saved NSP unreadable: {e}")
    return bad


def main():
    work, port = sys.argv[1], int(sys.argv[2])
    os.makedirs(work, exist_ok=True)
    if len(sys.argv) > 4:
        src_path, keys = sys.argv[3], sys.argv[4]
    else:
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "make_test_nsp.py"), work],
                       check=True, stdout=subprocess.DEVNULL)
        src_path, keys = os.path.join(work, "update.nsp"), os.path.join(work, "test.keys")
    s1 = pc_update.Update(src_path, keys)
    s1_list = file_list(console_entries(s1, {c[0]: c[2] for c in s1.contents}))
    s2_path, s2_types = make_s2_nsp(work)
    s2 = pc_update.Update(s2_path)
    s2_list = file_list(console_entries(s2, s2_types))
    # name, source, prod.keys, the console's list, refuse the ticket, expected result
    cases = [("keys+list", s1, keys, s1_list, False, "s1"),
             ("refuse-ticket", s1, keys, s1_list, True, "s1"),
             ("keys-0.5", s1, keys, None, False, "s1"),
             ("nokeys+list", s1, None, s1_list, False, "s1"),
             ("nokeys-0.5", s1, None, None, False, "meta"),
             ("s2+list", s2, None, s2_list, False, "s2"),
             ("s2+keys+list", s2, keys, s2_list, False, "s2"),
             ("s2-0.5", s2, keys, None, False, "meta")]
    ok = True
    for case, src, k, listing, refuse, expect in cases:
        out = os.path.join(work, "saved-" + case)
        args = [str(port), "--dump", out, "--room", "4321"] + (["--keys", k] if k else [])
        relay = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "..", "relay_server.py")] + args,
                                 stdout=open(os.path.join(work, f"dump-relay-{case}.log"), "w"),
                                 stderr=subprocess.STDOUT)
        time.sleep(1)
        try:
            asyncio.run(asyncio.wait_for(console(port, 4321, src, refuse, listing), 60))
            time.sleep(1.5)
        except (asyncio.TimeoutError, AssertionError, OSError) as e:
            print(f"dump {case}: the stand-in console failed ({e!r})")
        finally:
            relay.terminate()
            relay.wait()
        log = open(os.path.join(work, f"dump-relay-{case}.log")).read()
        bad = check(case, out, src, k, refuse, expect)
        if "Traceback" in log:
            bad.append("the relay logged a Python error")
        print(f"dump {case}: " + ("ok" if not bad else "FAIL: " + "; ".join(bad)))
        ok = ok and not bad
    print("dump: PASS" if ok else "dump: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
