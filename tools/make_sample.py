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


def write(path, frames=None, linktype=1):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for t, frame in packets() if frames is None else frames:
            if isinstance(t, int):           # ナノ秒
                sec, usec = t // 1000000000, t % 1000000000 // 1000
            else:
                sec = int(t)
                usec = int(round((t - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)


# ---------------------------------------------------------------- 内蔵の読み解きを試すための、ほかの形

V6_CLIENT = bytes.fromhex("20010db8000000000000000000000010")     # 文書用のアドレス(RFC 3849)
V6_SERVER = bytes.fromhex("20010db8000000000000000000000001")
V6_LINK = bytes.fromhex("fe800000000000000000000000000010")
V6_SOLICITED = bytes.fromhex("ff0200000000000000000001ff000001")


def ipv6(src, dst, nxt, payload, hlim=64):
    return struct.pack("!IHBB", 6 << 28, len(payload), nxt, hlim) + src + dst + payload


def checksum6(src, dst, nxt, data):
    return checksum(src + dst + struct.pack("!IxxxB", len(data), nxt) + data)


def udp6(src, dst, sport, dport, payload):
    head = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    c = checksum6(src, dst, 17, head + payload) or 0xFFFF
    return head[:6] + struct.pack("!H", c) + payload


def tcp6_syn(src, dst, sport, dport, seq):
    options = struct.pack("!BBH", 2, 4, 1440) + b"\x01" + struct.pack("!BBB", 3, 3, 7) + struct.pack("!BB", 4, 2) \
        + b"\x00\x00"
    head = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 + len(options) // 4) << 4, 0x02, 65535, 0, 0) + options
    c = checksum6(src, dst, 6, head)
    return head[:16] + struct.pack("!H", c) + head[18:]


def neighbor_solicitation(src, dst, target, lladdr):
    body = struct.pack("!BBHI", 135, 0, 0, 0) + target + struct.pack("!BB", 1, 1) + lladdr
    c = checksum6(src, dst, 58, body)
    return body[:2] + struct.pack("!H", c) + body[4:]


def dns_answer6(ident, name, addr):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 28, 1)
    a = struct.pack("!HHHIH", 0xC00C, 28, 1, 60, 16) + addr
    return struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0) + q + a


def dns_query6(ident, name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 28, 1)
    return struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + q


def vlan(vid, kind, payload, prio=3):
    return struct.pack("!HH", prio << 13 | vid, kind) + payload


def other_packets():
    """VLAN、IPv6、ICMPv6、TCPのオプション、ICMPのエラー、IPの断片。時刻はナノ秒(整数)。"""
    t = 1767229200 * 10 ** 9      # 2026-01-01 01:00:00 UTC
    out = []

    def add(dt, frame):
        nonlocal t
        t += int(round(dt * 1e9))
        out.append((t, frame))

    add(0, ether(SERVER_MAC, CLIENT_MAC, 0x8100, vlan(100, 0x0800, ipv4(
        CLIENT, SERVER, 17, udp(CLIENT, SERVER, 53001, 53, dns_query6(0x5678, "example.com"))))))
    add(0.000123456, ether(CLIENT_MAC, SERVER_MAC, 0x86DD, ipv6(V6_SERVER, V6_CLIENT, 17, udp6(
        V6_SERVER, V6_CLIENT, 53, 53001, dns_answer6(0x5678, "example.com", V6_SERVER)))))
    add(0.01, ether(b"\x33\x33\xff\x00\x00\x01", CLIENT_MAC, 0x86DD, ipv6(V6_LINK, V6_SOLICITED, 58, neighbor_solicitation(
        V6_LINK, V6_SOLICITED, V6_SERVER, CLIENT_MAC), hlim=255)))
    add(0.02, ether(SERVER_MAC, CLIENT_MAC, 0x86DD, ipv6(V6_CLIENT, V6_SERVER, 6, tcp6_syn(
        V6_CLIENT, V6_SERVER, 50443, 443, 123456789))))
    add(0.03, ether(SERVER_MAC, CLIENT_MAC, 0x0800, ipv4(CLIENT, SERVER, 17, udp(
        CLIENT, SERVER, 40000, 9999, b"hello, pcapterm\n"), ident=7)))
    original = ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 40000, 9999, b"hello, pcapterm\n"), ident=7)[:28]
    add(0.0001, ether(CLIENT_MAC, SERVER_MAC, 0x0800, ipv4(SERVER, CLIENT, 1, icmp_error(3, 3, original), ident=9)))
    frag = bytearray(ipv4(CLIENT, WEB, 17, udp(CLIENT, WEB, 40001, 9999, b"x" * 40), ident=0x4242))
    frag[6:8] = struct.pack("!H", 0x2000)          # More fragments(最初の断片)
    frag[10:12] = b"\0\0"
    frag[10:12] = struct.pack("!H", checksum(bytes(frag[:20])))
    add(0.05, ether(SERVER_MAC, CLIENT_MAC, 0x0800, bytes(frag)))
    return out


def icmp_error(kind, code, original):
    head = struct.pack("!BBHI", kind, code, 0, 0)
    c = checksum(head + original)
    return head[:2] + struct.pack("!H", c) + head[4:] + original


def write_pcapng(path, frames, linktype=1):
    """pcapngで書く。時刻はナノ秒(if_tsresol=9)、パケットはEnhanced Packet Block。"""
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        options = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)
        f.write(block(1, struct.pack("<HHI", linktype, 0, 0) + options))
        for t, frame in frames:
            ns = t if isinstance(t, int) else int(round(t * 1e9))
            f.write(block(6, struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, len(frame), len(frame)) + frame))


def cooked(frames, version):
    """Ethernetのフレームを、Linux cooked capture(tcpdump -i any)の形にする。"""
    out = []
    for t, frame in frames:
        src, kind, payload = frame[6:12], struct.unpack("!H", frame[12:14])[0], frame[14:]
        if version == 1:
            head = struct.pack("!HHH", 4, 1, 6) + src + b"\0\0" + struct.pack("!H", kind)
        else:
            head = struct.pack("!HHIHBB", kind, 0, 2, 1, 4, 6) + src + b"\0\0"
        out.append((t, head + payload))
    return out


if __name__ == "__main__":
    write(sys.argv[1] if len(sys.argv) > 1 else "sample.pcap")
