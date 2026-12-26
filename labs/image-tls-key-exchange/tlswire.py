"""What a TLS 1.3 peer says about key exchange, read from the bytes. No TLS library takes part.

    accepts(connect, group)    does a server accept this group?
    offered(sock)              which groups does a client offer?

A TLS 1.3 server that gets a ClientHello with one group and no key share has two answers (RFC 8446, section 4.1.1): a
HelloRetryRequest that asks for a share of this group, or a refusal. So one short message per group shows the server's
whole list, and the group does not have to be computed. Any other answer is an error here and never counts as a refusal.
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Callable

# https://www.iana.org/assignments/tls-parameters, "TLS Supported Groups"
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
    0x001F: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13", 0x0021: "brainpoolP512r1tls13",
    0x0029: "curveSM2",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x11EE: "curveSM2MLKEM768",
}
HYBRID = {"SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024", "curveSM2MLKEM768"}
HELLO_RETRY_REQUEST = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
SIGNATURES = bytes.fromhex("040305030603080408050806080708080809080a080b040105010601")
CLIENT_HELLO, SERVER_HELLO, ALERT = 1, 2, -1
# How a server refuses: no group in common, no TLS 1.3, not secure enough. Any other alert is a fault.
REFUSALS = {40: "handshake_failure", 70: "protocol_version", 71: "insufficient_security"}


def _exactly(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError(f"closed after {len(data)} of {count} bytes")
        data += part
    return data


def _message(sock: socket.socket) -> tuple[int, bytes]:
    """The next handshake message, from as many records as it takes, or (ALERT, its two bytes)."""
    data = b""
    while len(data) < 4 or len(data) < 4 + int.from_bytes(data[1:4], "big"):
        kind, _, size = struct.unpack("!BHH", _exactly(sock, 5))
        body = _exactly(sock, size)
        if kind == 21:
            return ALERT, body
        if kind != 22:
            raise ValueError(f"record of type {kind} where a handshake was expected")
        data += body
    return data[0], data[4:4 + int.from_bytes(data[1:4], "big")]


def _extensions(data: bytes) -> dict[int, bytes]:
    found, at = {}, 0
    while at + 4 <= len(data):
        kind, size = struct.unpack("!HH", data[at:at + 4])
        found[kind] = data[at + 4:at + 4 + size]
        at += 4 + size
    return found


def _vector(data: bytes, width: int) -> bytes:
    return len(data).to_bytes(width, "big") + data


def client_hello(group: int, host: str) -> bytes:
    """A TLS 1.3 ClientHello that names one group and has no key share for it."""
    extensions = {
        0: _vector(b"\0" + _vector(host.encode(), 2), 2),   # server_name
        43: _vector(b"\x03\x04", 1),                        # supported_versions: TLS 1.3 only
        10: _vector(group.to_bytes(2, "big"), 2),           # supported_groups
        51: _vector(b"", 2),                                # key_share: none
        13: _vector(SIGNATURES, 2),                         # signature_algorithms
    }
    body = b"\x03\x03" + os.urandom(32) + _vector(os.urandom(32), 1) + _vector(bytes.fromhex("130113021303"), 2)
    body += b"\x01\0" + _vector(b"".join(kind.to_bytes(2, "big") + _vector(data, 2) for kind, data in extensions.items()), 2)
    return b"\x16\x03\x01" + _vector(b"\x01" + _vector(body, 3), 2)


def accepts(connect: Callable[[], socket.socket], group: int, host: str = "lab.test") -> bool:
    """Whether the server asks for a share of this group."""
    with connect() as sock:
        sock.sendall(client_hello(group, host))
        kind, body = _message(sock)
    if kind == ALERT and body[1] in REFUSALS:
        return False
    if kind == SERVER_HELLO and body[2:34] == HELLO_RETRY_REQUEST:
        at = 34 + 1 + body[34] + 2 + 1                   # after session id, cipher suite and compression method
        if int.from_bytes(_extensions(body[at + 2:]).get(51, b""), "big") == group:
            return True
    what = f"alert {body[1]}" if kind == ALERT else f"message {kind}"
    raise ValueError(f"{what} is neither a request for a share of group {group:#06x} nor a refusal")


def offered(sock: socket.socket) -> list[str]:
    """The groups in the ClientHello that arrives on this socket, in the client's order, without GREASE (RFC 8701)."""
    kind, body = _message(sock)
    if kind != CLIENT_HELLO:
        raise ValueError(f"message {kind} where a ClientHello was expected")
    at = 34
    at += 1 + body[at]                                  # session id
    at += 2 + int.from_bytes(body[at:at + 2], "big")    # cipher suites
    at += 1 + body[at]                                  # compression methods
    listed = _extensions(body[at + 2:]).get(10, b"\0\0")[2:]
    codes = [int.from_bytes(listed[i:i + 2], "big") for i in range(0, len(listed), 2)]
    return [GROUPS.get(code, f"0x{code:04x}") for code in codes if code & 0x0F0F != 0x0A0A]


def key_exchange(groups: list[str]) -> str:
    """The two classes of the lab, in cdxgen's words."""
    return "hybrid-pq" if HYBRID & set(groups) else "classical"
