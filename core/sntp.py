"""Clock offset against an NTP server (SNTP, RFC 4330). Read-only; sends one UDP packet per sample."""
from __future__ import annotations

import socket
import struct
import time

NTP_EPOCH = 2208988800          # seconds between 1900 and 1970


def request() -> bytes:
    return b"\x23" + 47 * b"\0"          # LI 0, version 4, mode 3 (client)


def offset_from_reply(data: bytes, sent: float, received: float) -> float:
    """Seconds the local clock is behind (+) or ahead (-) of the server."""
    if len(data) < 48 or data[0] & 0x07 not in (4, 5) or data[1] == 0:       # server mode; stratum 0 = kiss-of-death
        raise ValueError("not a usable NTP reply")
    seconds, fraction, tx_s, tx_f = struct.unpack("!IIII", data[32:48])
    receive = seconds - NTP_EPOCH + fraction / 2 ** 32
    transmit = tx_s - NTP_EPOCH + tx_f / 2 ** 32
    if transmit <= 0:
        raise ValueError("the server has no time")
    return ((receive - sent) + (transmit - received)) / 2


def sample(server: str, timeout: float = 3.0, clock=time.time) -> float:
    """One offset measurement. Raises OSError or ValueError."""
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 123))
        sent = clock()
        sock.send(request())
        data = sock.recv(512)
        return offset_from_reply(data, sent, clock())


def measure(server: str, samples: int = 3, timeout: float = 3.0) -> list[float]:
    found = []
    for _ in range(samples):
        try:
            found.append(round(sample(server, timeout), 3))
        except (OSError, ValueError):
            continue
    return found
