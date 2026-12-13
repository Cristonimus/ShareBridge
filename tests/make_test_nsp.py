#!/usr/bin/env python3
"""Builds a synthetic game update NSP for the PC-sender test, with its own
random keys: a metadata NCA encrypted like a real one (AES-XTS header,
AES-CTR section, key area under key_area_key_application_00), two fake
content files, a ticket and a certificate chain.

    make_test_nsp.py OUT_DIR   ->  update.nsp (+ a copy named "Test Game [ID][vVERSION].nsp"),
                                   test.keys, plan.txt

plan.txt is what the stand-in for the receiving console's system asks, in the
order a real one does (research/ounce-update/NOTES.md), with the size and an
FNV-1a 64 hash of each answer's payload: "cmd payload_hex size hash"."""
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h


def pfs0(files):
    names = b"".join(n.encode() + b"\0" for n, _ in files)
    names += b"\0" * (-len(names) % 0x20)
    head, data, name_off = b"", b"", 0
    for n, body in files:
        head += struct.pack("<QQII", len(data), len(body), name_off, 0)
        name_off += len(n) + 1
        data += body
    return b"PFS0" + struct.pack("<III", len(files), len(names), 0) + head + names + data


def xts(key, data):
    out = b""
    for i in range(0, len(data), 0x200):
        e = Cipher(algorithms.AES(key), modes.XTS((i // 0x200).to_bytes(16, "big"))).encryptor()
        out += e.update(data[i:i + 0x200]) + e.finalize()
    return out


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    rnd = os.urandom
    header_key, kak = rnd(32), rnd(16)
    app_id, version = 0x0100ABCD12340000, 327680
    patch_id = app_id | 0x800
    rights = patch_id.to_bytes(8, "big") + bytes(7) + b"\x0b"

    def content_nca(ctype, size):
        """A content file with a real (encrypted) NCA header carrying the rights ID, like a
        title-key encrypted update file; the body is random."""
        h = bytearray(0xC00)
        h[0x200:0x204] = b"NCA3"
        h[0x205] = {1: 0, 3: 2}[ctype]                     # NCA content type: program / control
        struct.pack_into("<QQ", h, 0x208, size, patch_id)
        h[0x230:0x240] = rights
        return xts(header_key, bytes(h)) + rnd(size - 0xC00)

    contents = [(1, content_nca(1, 3 << 20)), (3, content_nca(3, 200000))]  # program, control
    records = b""
    for ctype, body in contents:
        h = hashlib.sha256(body).digest()
        records += h + h[:16] + len(body).to_bytes(5, "little") + bytes([0, ctype, 0])
    ext = struct.pack("<QIIQ", app_id, 0, 0, 0)
    cnmt = (struct.pack("<QIBBHHHB3xII", patch_id, version, 0x81, 0, len(ext), len(contents), 0, 0x08, 0, 0)
            + ext + records + bytes(32))
    inner = pfs0([(f"Patch_{patch_id:016x}.cnmt", cnmt)])
    inner += b"\0" * (-len(inner) % 0x200)
    # metadata NCA: header (0xC00) + one section: [hash table 0x200][PFS0]
    keys4 = [rnd(16) for _ in range(4)]
    section_ctr = rnd(8)
    sec_off, pfs_off = 0xC00, 0x200
    counter = section_ctr[::-1] + ((sec_off + pfs_off) >> 4).to_bytes(8, "big")
    enc = Cipher(algorithms.AES(keys4[2]), modes.CTR(counter)).encryptor()
    section = bytes(0x200) + enc.update(inner) + enc.finalize()
    hdr = bytearray(0xC00)
    hdr[0x200:0x204] = b"NCA3"
    hdr[0x205] = 1                                           # content type: meta
    struct.pack_into("<QQ", hdr, 0x208, 0xC00 + len(section), patch_id)
    struct.pack_into("<II", hdr, 0x240, sec_off // 0x200, (sec_off + len(section)) // 0x200)
    e = Cipher(algorithms.AES(kak), modes.ECB()).encryptor()
    hdr[0x300:0x340] = e.update(b"".join(keys4)) + e.finalize()
    fsh = bytearray(0x200)
    fsh[0:4] = bytes([2, 0, 1, 2])                           # version 2, PFS0, hierarchical SHA-256
    fsh[4] = 3                                               # AES-CTR
    struct.pack_into("<II", fsh, 0x28, 0x200, 2)            # block size, layer count
    struct.pack_into("<QQQQ", fsh, 0x30, 0, 0x20, pfs_off, len(inner))
    fsh[0x140:0x148] = section_ctr
    hdr[0x400:0x600] = fsh
    meta_nca = xts(header_key, bytes(hdr)) + section
    meta_hash = hashlib.sha256(meta_nca).digest()
    tik, cert = rnd(0x2C0), rnd(0x700)
    files = [(meta_hash[:16].hex() + ".cnmt.nca", meta_nca)]
    files += [(hashlib.sha256(b).digest()[:16].hex() + ".nca", b) for _t, b in contents]
    files += [(rights.hex() + ".tik", tik), (rights.hex() + ".cert", cert)]
    with open(os.path.join(out, "update.nsp"), "wb") as f:
        f.write(pfs0(files))
    # 0.6: the same file named the usual way, for --serve without prod.keys (the ID and
    # version then come from the name)
    with open(os.path.join(out, f"TestGame[{patch_id:016X}][v{version}].nsp"), "wb") as f:
        f.write(pfs0(files))
    with open(os.path.join(out, "test.keys"), "w") as f:
        f.write(f"header_key = {header_key.hex()}\nkey_area_key_application_00 = {kak.hex()}\n")
    meta_key = struct.pack("<QIBBH", patch_id, version, 0x81, 0, 0)
    meta_info = meta_hash + meta_hash[:16] + len(meta_nca).to_bytes(5, "little") + bytes(3)
    total = len(meta_nca) + sum(len(b) for _t, b in contents)
    plan = [(1, meta_key, meta_info),
            (2, meta_hash[:16] + struct.pack("<Q", 1), meta_nca),
            (4, struct.pack("<Q", total), b""),
            (2, meta_hash[:16] + struct.pack("<Q", 0), meta_nca),
            (3, rights, struct.pack("<II", len(tik), len(cert)) + tik + cert)]
    plan += [(2, hashlib.sha256(b).digest()[:16] + struct.pack("<Q", 0), b) for _t, b in contents]
    with open(os.path.join(out, "plan.txt"), "w") as f:
        for cmd, payload, answer in plan:
            f.write(f"{cmd} {payload.hex()} {len(answer)} {fnv(answer):016x}\n")
        f.write("0 - 0 0\n")


if __name__ == "__main__":
    main()
