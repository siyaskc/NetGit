"""A very small DNS client over UDP (A records). Standard library only."""
from __future__ import annotations

import secrets
import socket
import struct
from dataclasses import dataclass, field


@dataclass
class Reply:
    rcode: int
    addresses: list = field(default_factory=list)


def build_query(ident: int, name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part for part in name.rstrip(".").encode("idna").split(b"."))
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


def _skip_name(data: bytes, at: int) -> int:
    while True:
        length = data[at]
        if length & 0xC0 == 0xC0:
            return at + 2
        at += 1 + length
        if not length:
            return at


def parse_reply(data: bytes, ident: int) -> Reply:
    try:
        got, flags, questions, answers = struct.unpack("!HHHH", data[:8])
        if got != ident or not flags & 0x8000:
            raise ValueError("not a reply to this query")
        at = 12
        for _ in range(questions):
            at = _skip_name(data, at) + 4
        found = []
        for _ in range(answers):
            at = _skip_name(data, at)
            kind, _cls, _ttl, size = struct.unpack("!HHIH", data[at:at + 10])
            at += 10
            if kind == 1 and size == 4:
                found.append(socket.inet_ntoa(data[at:at + 4]))
            at += size
        return Reply(flags & 0x000F, found)
    except (IndexError, struct.error, OSError) as exc:
        raise ValueError(f"malformed DNS reply: {exc}") from None


def query(server: str, name: str, timeout: float = 2.0, port: int = 53) -> Reply | None:
    """None if the server did not give a usable answer in time."""
    ident = secrets.randbits(16)
    try:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))          # only datagrams from this server are accepted
            sock.send(build_query(ident, name))
            for _ in range(3):
                try:
                    return parse_reply(sock.recv(4096), ident)
                except ValueError:
                    continue
    except OSError:
        return None
    return None
