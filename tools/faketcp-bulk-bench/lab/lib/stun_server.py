#!/usr/bin/env python3
"""Minimal STUN server for the FakeTCP lab (RFC 5389 binding + RFC 3489/5780 CHANGE-REQUEST).

EasyTier classifies NAT types with STUN binding requests that ask the server to answer
from another IP and/or port. This server listens on two addresses (primary, alternate)
and two ports on each, over UDP, and on both addresses over TCP. It answers every
binding request with MAPPED-ADDRESS, XOR-MAPPED-ADDRESS and OTHER-ADDRESS, and honours
CHANGE-REQUEST for UDP by sending the answer from the requested socket.

Usage: stun_server.py <primary-ip> <alternate-ip> [port] [alt-port]
"""

import selectors
import socket
import struct
import sys

MAGIC = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
ATTR_MAPPED = 0x0001
ATTR_CHANGE_REQUEST = 0x0003
ATTR_XOR_MAPPED = 0x0020
ATTR_OTHER_ADDRESS = 0x802C


def attr(kind: int, value: bytes) -> bytes:
    pad = (4 - len(value) % 4) % 4
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * pad


def addr_value(ip: str, port: int) -> bytes:
    return struct.pack("!BBH", 0, 1, port) + socket.inet_aton(ip)


def xor_addr_value(ip: str, port: int) -> bytes:
    raw_ip = struct.unpack("!I", socket.inet_aton(ip))[0]
    return struct.pack("!BBHI", 0, 1, port ^ (MAGIC >> 16), raw_ip ^ MAGIC)


def parse_request(data: bytes):
    """Return (transaction_id_with_cookie, change_ip, change_port) or None."""
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if msg_type != BINDING_REQUEST or len(data) < 20 + length:
        return None
    change_ip = change_port = False
    offset = 20
    while offset + 4 <= 20 + length:
        kind, alen = struct.unpack("!HH", data[offset : offset + 4])
        value = data[offset + 4 : offset + 4 + alen]
        if kind == ATTR_CHANGE_REQUEST and len(value) >= 4:
            flags = struct.unpack("!I", value[:4])[0]
            change_ip = bool(flags & 0x04)
            change_port = bool(flags & 0x02)
        offset += 4 + alen + ((4 - alen % 4) % 4)
    return data[4:20], change_ip, change_port, cookie


def build_response(tid_with_cookie: bytes, client, other) -> bytes:
    body = attr(ATTR_MAPPED, addr_value(*client))
    body += attr(ATTR_XOR_MAPPED, xor_addr_value(*client))
    body += attr(ATTR_OTHER_ADDRESS, addr_value(*other))
    return struct.pack("!HH", BINDING_SUCCESS, len(body)) + tid_with_cookie + body


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    ips = [sys.argv[1], sys.argv[2]]
    ports = [int(sys.argv[3]) if len(sys.argv) > 3 else 3478]
    ports.append(int(sys.argv[4]) if len(sys.argv) > 4 else ports[0] + 1)

    sel = selectors.DefaultSelector()
    udp = {}
    for ip_index, ip in enumerate(ips):
        for port_index, port in enumerate(ports):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((ip, port))
            sock.setblocking(False)
            udp[(ip_index, port_index)] = sock
            sel.register(sock, selectors.EVENT_READ, ("udp", ip_index, port_index))
    for ip_index, ip in enumerate(ips):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((ip, ports[0]))
        listener.listen(256)
        listener.setblocking(False)
        sel.register(listener, selectors.EVENT_READ, ("listen", ip_index, 0))
    print(f"STUN_READY udp={ips}x{ports} tcp={ips}x{ports[0]}", flush=True)

    buffers = {}
    while True:
        for key, _ in sel.select():
            kind, ip_index, port_index = key.data
            sock = key.fileobj
            if kind == "udp":
                try:
                    data, client = sock.recvfrom(2048)
                except OSError:
                    continue
                parsed = parse_request(data)
                if parsed is None:
                    continue
                tid, change_ip, change_port, _ = parsed
                out_ip = 1 - ip_index if change_ip else ip_index
                out_port = 1 - port_index if change_port else port_index
                other = (ips[1 - ip_index], ports[1 - port_index])
                try:
                    udp[(out_ip, out_port)].sendto(build_response(tid, client, other), client)
                except OSError:
                    pass
            elif kind == "listen":
                try:
                    conn, client = sock.accept()
                except OSError:
                    continue
                conn.setblocking(False)
                buffers[conn] = (b"", client, ip_index)
                sel.register(conn, selectors.EVENT_READ, ("tcp", ip_index, 0))
            else:
                try:
                    chunk = sock.recv(4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    sel.unregister(sock)
                    buffers.pop(sock, None)
                    sock.close()
                    continue
                data, client, idx = buffers[sock]
                data += chunk
                while len(data) >= 20:
                    length = struct.unpack("!H", data[2:4])[0]
                    if len(data) < 20 + length:
                        break
                    parsed = parse_request(data[: 20 + length])
                    data = data[20 + length :]
                    if parsed is None:
                        continue
                    tid = parsed[0]
                    other = (ips[1 - idx], ports[0])
                    try:
                        sock.sendall(build_response(tid, client, other))
                    except OSError:
                        pass
                buffers[sock] = (data, client, idx)


if __name__ == "__main__":
    sys.exit(main())
