#!/usr/bin/env python3
"""Stand-in for Pinggy in tests: forwards a new public port to the relay's
local port and prints tcp://127.0.0.1:<port> like Pinggy does.

    fake_tunnel.py LOCAL_PORT

Misbehaviour, from the environment (seconds):
  FAKE_LIFETIME     close everything and exit after this long (Pinggy's 60 min)
  FAKE_DROP_EVERY   close every open connection this often, keep accepting
  FAKE_FREEZE_AT    from then on, connections open at that moment stop passing
                    bytes without closing (a silently dead path)
  FAKE_NOISE        print screen-redraw style status output with no line ends
                    (carriage returns, terminal escape codes), 200 KB at once
                    and then more every second
"""
import asyncio
import os
import socket
import sys

LOCAL_PORT = int(sys.argv[1])
LIFETIME = float(os.environ.get("FAKE_LIFETIME", "0"))
DROP_EVERY = float(os.environ.get("FAKE_DROP_EVERY", "0"))
FREEZE_AT = float(os.environ.get("FAKE_FREEZE_AT", "0"))
NOISE = os.environ.get("FAKE_NOISE") == "1"

conns = set()
frozen = set()


async def pump(src, dst, pair):
    try:
        while data := await src.read(1 << 16):
            while pair in frozen:
                await asyncio.sleep(3600)
            dst.write(data)
            await dst.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        dst.close()


async def handle(reader, writer):
    try:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", LOCAL_PORT)
    except OSError:
        writer.close()
        return
    pair = (writer, up_writer)
    conns.add(pair)
    try:
        await asyncio.gather(pump(reader, up_writer, pair), pump(up_reader, writer, pair))
    finally:
        conns.discard(pair)


def drop_all():
    for a, b in list(conns):
        for w in (a, b):
            sock = w.get_extra_info("socket")
            try:  # reset, like a tunnel server going away
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            except OSError:
                pass
            w.close()
    conns.clear()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    print(f"You are now connected. tcp://127.0.0.1:{port}", flush=True)
    start = asyncio.get_running_loop().time()

    async def dropper():
        while True:
            await asyncio.sleep(DROP_EVERY)
            print(f"dropping {len(conns)} connection(s)", flush=True)
            drop_all()

    async def freezer():
        await asyncio.sleep(FREEZE_AT)
        print(f"freezing {len(conns)} connection(s)", flush=True)
        frozen.update(conns)

    async def noise():
        n = 0
        while True:
            burst = 2000 if n == 0 else 20
            for _ in range(burst):
                n += 1
                sys.stdout.write(f"\x1b[2J\x1b[H\x1b[?25lConnections: {len(conns)}  "
                                 f"refresh {n}\x1b[K\r")
            sys.stdout.flush()
            await asyncio.sleep(1)

    if NOISE:
        asyncio.create_task(noise())
    if DROP_EVERY:
        asyncio.create_task(dropper())
    if FREEZE_AT:
        asyncio.create_task(freezer())
    if LIFETIME:
        await asyncio.sleep(LIFETIME)
        print("tunnel expired", flush=True)
        drop_all()
        server.close()
        return
    await asyncio.Event().wait()


asyncio.run(main())
