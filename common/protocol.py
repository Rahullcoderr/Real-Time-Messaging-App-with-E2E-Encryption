"""
Length-prefixed JSON framing used by every socket in this app
(client <-> load balancer <-> chat server).

Wire format: 4-byte big-endian length header, followed by that many
bytes of UTF-8 JSON. Framing is what lets a single TCP stream carry
many independent messages without them running into each other.
"""

import json
import struct

HEADER_SIZE = 4


def send_msg(sock, obj: dict) -> None:
    data = json.dumps(obj).encode("utf-8")
    header = struct.pack("!I", len(data))
    sock.sendall(header + data)


def _recv_exact(sock, n: int):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock):
    """Blocks until one full JSON message is read, or returns None on disconnect."""
    header = _recv_exact(sock, HEADER_SIZE)
    if header is None:
        return None
    (length,) = struct.unpack("!I", header)
    body = _recv_exact(sock, length)
    if body is None:
        return None
    return json.loads(body.decode("utf-8"))
