"""試しに開くためのpcapを作る(DNS、TCPの3ウェイハンドシェイクとHTTP、ICMP、ARP)。

    python3 tools/make_sample.py sample.pcap

パケットはこのスクリプトで組み立てたもので、実際の通信を記録したものではない。
"""
import struct
import sys

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")
CLIENT = bytes([192, 168, 0, 10])
SERVER = bytes([192, 168, 0, 1])
WEB = bytes([203, 0, 113, 10])     # 文書用のアドレス(RFC 5737)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ether(dst, src, kind, payload):
    return dst + src + struct.pack("!H", kind) + payload


def ipv4(src, dst, proto, payload, ident=1):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, src, dst)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + payload


def udp(src, dst, sport, dport, payload):
    head = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 17, len(head) + len(payload))
    c = checksum(pseudo + head + payload) or 0xFFFF
    return head[:6] + struct.pack("!H", c) + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(head) + len(payload))
    c = checksum(pseudo + head + payload)
    return head[:16] + struct.pack("!H", c) + head[18:] + payload


def dns_query(ident, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q


def dns_answer(ident, name, addr):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    a = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + addr
    return struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + q + a


def icmp_echo(kind, ident, seq, data):
    head = struct.pack("!BBHHH", kind, 0, 0, ident, seq)
    c = checksum(head + data)
    return head[:2] + struct.pack("!H", c) + head[4:] + data


def arp(op, smac, sip, tmac, tip):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, smac, sip, tmac, tip)


def packets():
    t = 1767225600.0      # 2026-01-01 00:00:00 UTC
    out = []

    def add(dt, frame):
        nonlocal t
        t += dt
        out.append((t, frame))

    add(0, ether(b"\xff" * 6, CLIENT_MAC, 0x0806, arp(1, CLIENT_MAC, CLIENT, b"\0" * 6, SERVER)))
    add(0.0003, ether(CLIENT_MAC, SERVER_MAC, 0x0806, arp(2, SERVER_MAC, SERVER, CLIENT_MAC, CLIENT)))
    add(0.01, ether(SERVER_MAC, CLIENT_MAC, 0x0800,
                    ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 53000, 53, dns_query(0x1234, "example.com")))))
    add(0.02, ether(CLIENT_MAC, SERVER_MAC, 0x0800,
                    ipv4(SERVER, CLIENT, 17, udp(SERVER, CLIENT, 53, 53000, dns_answer(0x1234, "example.com", WEB)))))
    seq, srv = 1000, 5000
    add(0.01, ether(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 50000, 80, seq, 0, 0x02))))
    add(0.03, ether(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(WEB, CLIENT, 6, tcp(WEB, CLIENT, 80, 50000, srv, seq + 1, 0x12))))
    add(0.0001, ether(SERVER_MAC, CLIENT_MAC, 0x0800,
                      ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 50000, 80, seq + 1, srv + 1, 0x10))))
    req = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pcapterm-sample\r\n\r\n"
    add(0.0002, ether(SERVER_MAC, CLIENT_MAC, 0x0800,
                      ipv4(CLIENT, WEB, 6, tcp(CLIENT, WEB, 50000, 80, seq + 1, srv + 1, 0x18, req))))
    body = b"<html><body>hello</body></html>\n"
    res = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    add(0.04, ether(CLIENT_MAC, SERVER_MAC, 0x0800,
                    ipv4(WEB, CLIENT, 6, tcp(WEB, CLIENT, 80, 50000, srv + 1, seq + 1 + len(req), 0x18, res))))
    for i in range(3):
        add(0.5, ether(SERVER_MAC, CLIENT_MAC, 0x0800,
                       ipv4(CLIENT, WEB, 1, icmp_echo(8, 7, i + 1, b"pcapterm" * 4), ident=100 + i)))
        add(0.02, ether(CLIENT_MAC, SERVER_MAC, 0x0800,
                        ipv4(WEB, CLIENT, 1, icmp_echo(0, 7, i + 1, b"pcapterm" * 4), ident=200 + i)))
    return out


def write(path):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))   # Ethernet
        for t, frame in packets():
            sec = int(t)
            f.write(struct.pack("<IIII", sec, int(round((t - sec) * 1e6)), len(frame), len(frame)))
            f.write(frame)


if __name__ == "__main__":
    write(sys.argv[1] if len(sys.argv) > 1 else "sample.pcap")
