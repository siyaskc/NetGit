"""Builds small synthetic .pcap files so the analysis can be tested against real tshark."""
import socket
import struct

BROADCAST = "ff:ff:ff:ff:ff:ff"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def ethernet(dst, src, kind, payload):
    return mac(dst) + mac(src) + struct.pack("!H", kind) + payload


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src, dst, proto, payload, ident=1):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + payload


def udp(src, dst, sport, dport, payload, smac="3c:52:82:00:00:01", dmac="aa:bb:cc:00:00:01"):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ethernet(dmac, smac, 0x0800, ipv4(src, dst, 17, segment))


def dns(ident, name, response=False, rcode=0):
    flags = (0x8180 | rcode) if response else 0x0100
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", ident, flags, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)


def dhcp(kind, server=None):
    reply = kind in (2, 5, 6)
    body = struct.pack("!BBBBIHH", 2 if reply else 1, 1, 6, 0, 0x1234, 0, 0x8000) + bytes(16)
    body += mac("3c:52:82:00:00:01") + bytes(10) + bytes(192) + bytes.fromhex("63825363")
    options = bytes([53, 1, kind])
    if server:
        options += bytes([54, 4]) + socket.inet_aton(server)
    return body + options + b"\xff"


def arp(opcode, smac, sip, tip, dmac=BROADCAST):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, opcode) + mac(smac) + socket.inet_aton(sip)
    body += bytes(6) + socket.inet_aton(tip)
    return ethernet(dmac, smac, 0x0806, body)


def tcp(seq, flags=0x18, payload=b"x" * 100, sport=50000, dport=443, ident=1):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 0x50, flags, 8192, 0, 0) + payload
    return ethernet("aa:bb:cc:00:00:01", "3c:52:82:00:00:01", 0x0800,
                    ipv4("192.168.10.57", "93.184.216.34", 6, segment, ident))


def write(path, frames):
    """frames: list of (seconds, bytes)."""
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for when, data in frames:
            whole = int(when)
            handle.write(struct.pack("<IIII", 1_700_000_000 + whole, int((when - whole) * 1e6),
                                     len(data), len(data)) + data)
