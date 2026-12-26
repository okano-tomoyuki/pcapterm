"""パケットを読み解く(標準ライブラリだけ)。

Ethernet(802.1Qも)、Linux cooked capture(v1、v2)、Null/Loopback、raw IPの上の、ARP、IPv4、IPv6、ICMP、ICMPv6、
TCP、UDP、DNS(mDNSも)を読む。TCPの再組み立てやIPの断片の組み立てはしない。

dissect()は、一覧の列(src、dst、protocol、info)、絞り込みに使う値(fields)、項目の木(layers。treeが真のときだけ
細かく作る)を返す。項目の文は、Wiresharkの詳細の欄に近くしてある。
"""

import functools
import socket
import struct
import time as _time

from .model import Node


class Malformed(Exception):
    pass


# 絞り込みで使える名前と、値の種類
FIELDS = {}


def _fields(kind, names):
    for name in names.split():
        FIELDS[name] = kind


_fields("proto", "frame eth sll vlan null arp ip ipv6 icmp icmpv6 tcp udp dns mdns data")
_fields("int", "frame.number frame.len frame.cap_len eth.type sll.pkttype sll.hatype sll.etype sll.ifindex "
               "vlan.priority vlan.dei vlan.id vlan.etype "
               "arp.hw.type arp.proto.type arp.opcode "
               "ip.version ip.hdr_len ip.dsfield ip.dsfield.dscp ip.dsfield.ecn ip.len ip.id ip.flags ip.flags.df "
               "ip.flags.mf ip.frag_offset ip.ttl ip.proto ip.checksum "
               "ipv6.version ipv6.tclass ipv6.flow ipv6.plen ipv6.nxt ipv6.hlim "
               "icmp.type icmp.code icmp.checksum icmp.ident icmp.seq "
               "icmpv6.type icmpv6.code icmpv6.checksum icmpv6.echo.identifier icmpv6.echo.sequence_number "
               "tcp.srcport tcp.dstport tcp.port tcp.seq_raw tcp.ack_raw tcp.hdr_len tcp.flags tcp.flags.fin "
               "tcp.flags.syn tcp.flags.reset tcp.flags.push tcp.flags.ack tcp.flags.urg tcp.flags.ece "
               "tcp.flags.cwr tcp.flags.ae tcp.window_size_value tcp.checksum tcp.urgent_pointer tcp.len "
               "udp.srcport udp.dstport udp.port udp.length udp.checksum "
               "dns.id dns.flags dns.flags.response dns.flags.opcode dns.flags.rcode dns.count.queries "
               "dns.count.answers dns.count.auth_rr dns.count.add_rr dns.qry.type dns.qry.class dns.resp.type "
               "dns.resp.class dns.resp.ttl dns.srv.port data.len")
_fields("float", "frame.time_relative frame.time_epoch")
_fields("ipv4", "ip.src ip.dst ip.addr arp.src.proto_ipv4 arp.dst.proto_ipv4 dns.a")
_fields("ipv6", "ipv6.src ipv6.dst ipv6.addr icmpv6.nd.ns.target_address icmpv6.nd.na.target_address dns.aaaa")
_fields("mac", "eth.src eth.dst eth.addr sll.src.eth arp.src.hw_mac arp.dst.hw_mac")
_fields("str", "dns.qry.name dns.resp.name dns.cname dns.ns dns.ptr.domain_name dns.mx.mail_exchange dns.txt "
               "dns.srv.target")

LINKTYPES = {0: "Null/Loopback", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP", 101: "Raw IP",
             113: "Linux cooked-mode capture v1", 228: "Raw IPv4", 229: "Raw IPv6",
             276: "Linux cooked-mode capture v2"}

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x8100: "802.1Q Virtual LAN",
              0x88A8: "802.1ad Provider Bridge (Q-in-Q)", 0x88CC: "802.1 Link Layer Discovery Protocol (LLDP)",
              0x888E: "802.1X Authentication", 0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session",
              0x8847: "MPLS label switched packet", 0x88F7: "PTPv2 over Ethernet (IEEE1588)", 0x8035: "RARP",
              0x9000: "Configuration Test Protocol (loopback)"}
# 読み解かないものの、一覧のProtocolの列の名前
ETHER_PROTOCOLS = {0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoED", 0x8864: "PPPoES", 0x8847: "MPLS",
                   0x88F7: "PTPv2", 0x8035: "RARP", 0x9000: "LOOP"}

IP_PROTOCOLS = {0: "IPv6 Hop-by-Hop Option", 1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6",
                43: "Routing Header for IPv6", 44: "Fragment Header for IPv6", 47: "GRE", 50: "ESP", 51: "AH",
                58: "ICMPv6", 59: "IPv6 No Next Header", 60: "Destination Options for IPv6", 89: "OSPF",
                103: "PIM", 112: "VRRP", 132: "SCTP"}

DSCP = {0: "CS0", 8: "CS1", 10: "AF11", 12: "AF12", 14: "AF13", 16: "CS2", 18: "AF21", 20: "AF22", 22: "AF23",
        24: "CS3", 26: "AF31", 28: "AF32", 30: "AF33", 32: "CS4", 34: "AF41", 36: "AF42", 38: "AF43", 40: "CS5",
        44: "VOICE-ADMIT", 46: "EF", 48: "CS6", 56: "CS7"}
ECN = {0: "Not-ECT", 1: "ECT(1)", 2: "ECT(0)", 3: "CE"}

TCP_FLAGS = [(0x100, "AE", "Accurate ECN"), (0x080, "CWR", "Congestion Window Reduced"),
             (0x040, "ECE", "ECN-Echo"), (0x020, "URG", "Urgent"), (0x010, "ACK", "Acknowledgment"),
             (0x008, "PSH", "Push"), (0x004, "RST", "Reset"), (0x002, "SYN", "Syn"), (0x001, "FIN", "Fin")]
TCP_FLAG_FIELDS = {"AE": "ae", "CWR": "cwr", "ECE": "ece", "URG": "urg", "ACK": "ack", "PSH": "push",
                   "RST": "reset", "SYN": "syn", "FIN": "fin"}

ICMP_TYPES = {0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench (flow control)",
              5: "Redirect", 8: "Echo (ping) request", 9: "Router advertisement", 10: "Router solicitation",
              11: "Time-to-live exceeded", 12: "Parameter problem", 13: "Timestamp request", 14: "Timestamp reply"}
ICMP_CODES = {
    3: {0: "Network unreachable", 1: "Host unreachable", 2: "Protocol unreachable", 3: "Port unreachable",
        4: "Fragmentation needed", 5: "Source route failed", 6: "Destination network unknown",
        7: "Destination host unknown", 9: "Destination network administratively prohibited",
        10: "Destination host administratively prohibited", 13: "Communication administratively filtered"},
    5: {0: "Redirect for network", 1: "Redirect for host"},
    11: {0: "Time to live exceeded in transit", 1: "Fragment reassembly time exceeded"},
}
ICMPV6_TYPES = {1: "Destination Unreachable", 2: "Packet Too Big", 3: "Time Exceeded", 4: "Parameter Problem",
                128: "Echo (ping) request", 129: "Echo (ping) reply", 130: "Multicast Listener Query",
                131: "Multicast Listener Report", 132: "Multicast Listener Done", 133: "Router Solicitation",
                134: "Router Advertisement", 135: "Neighbor Solicitation", 136: "Neighbor Advertisement",
                137: "Redirect", 143: "Multicast Listener Report Message v2"}
ND_OPTIONS = {1: "Source link-layer address", 2: "Target link-layer address", 3: "Prefix information",
              5: "MTU", 25: "Recursive DNS Server"}

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA",
             33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB",
             65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA"}
DNS_CLASSES = {1: "IN", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
DNS_OPCODES = {0: "Standard query", 1: "Inverse query", 2: "Server status request", 4: "Zone change notification",
               5: "Dynamic update"}
DNS_RCODES = {0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented",
              5: "Refused"}
SLL_TYPES = {0: "Unicast to us", 1: "Broadcast", 2: "Multicast", 3: "Unicast to another host", 4: "Sent by us"}

MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


class Dissection:
    def __init__(self, data, tree):
        self.data = data
        self.tree = tree
        self.fields = {}          # 名前 -> 値のリスト(同じ名前が何度も出ることがある)
        self.layers = []          # 項目の木のいちばん上(Node)
        self.src = self.dst = ""
        self.protocol = ""
        self.info = ""
        self.ttl = None           # ICMPのInfoに出す
        self._layer = None

    def layer(self, name, text, pos, size):
        self.fields.setdefault(name, []).append(True)
        node = Node(text, pos, size, name)
        self.layers.append(node)
        self._layer = node
        return node

    def value(self, name, value):
        self.fields.setdefault(name, []).append(value)

    def add(self, name, pos, size, value, fmt, *args, **kw):
        """値を足し、木を作るときは項目も足す。親はparent(無ければいまの層)。"""
        if name:
            self.fields.setdefault(name, []).append(value)
        if not self.tree:
            return None
        node = Node(fmt % args if args else fmt, pos, size, name)
        (kw.get("parent") or self._layer).children.append(node)
        return node

    def need(self, pos, n):
        if pos + n > len(self.data):
            raise Malformed()


@functools.lru_cache(maxsize=4096)
def bits(value, mask, width):
    """Wiresharkのビットの欄(例: "0100 ....")。同じ値が何度も出るので、作った文を使い回す。"""
    out = []
    for i in range(width - 1, -1, -1):
        out.append(str(value >> i & 1) if mask >> i & 1 else ".")
        if i and i % 4 == 0:
            out.append(" ")
    return "".join(out)


def mac(b):
    return ":".join("%02x" % x for x in b)


def ipv4_text(b):
    return socket.inet_ntoa(bytes(b))


def ipv6_text(b):
    return socket.inet_ntop(socket.AF_INET6, bytes(b))


def set_text(b):
    return "Set" if b else "Not set"


def time_text(ns, precision):
    """経過時間の文("0.010300")。"""
    sign = "-" if ns < 0 else ""
    sec, frac = divmod(abs(ns), 1000000000)
    if precision >= 9:
        return "%s%d.%09d" % (sign, sec, frac)
    return "%s%d.%0*d" % (sign, sec, precision, frac // 10 ** (9 - precision))


def _arrival(ns, utc):
    sec, frac = divmod(ns, 1000000000)
    try:
        t = _time.gmtime(sec) if utc else _time.localtime(sec)
    except (OverflowError, OSError, ValueError):
        return "%d.%09d" % (sec, frac)
    zone = "UTC" if utc else _time.strftime("%Z", t)
    return "%s %2d, %d %02d:%02d:%02d.%09d %s" % (MONTHS[t.tm_mon - 1], t.tm_mday, t.tm_year, t.tm_hour,
                                                   t.tm_min, t.tm_sec, frac, zone)


# ==================================================================== 入り口

def dissect(packet, number, first=None, precision=6, tree=False):
    """packet(pcapfile.Packet)を読み解く。firstは最初のパケットの時刻(経過時間の基準)。"""
    data = packet.data
    d = Dissection(data, tree)
    rel = packet.time - (packet.time if first is None else first)
    n, c = packet.length, packet.caplen
    d.layer("frame", "Frame %d: %d bytes on wire (%d bits), %d bytes captured (%d bits)" % (number, n, n * 8, c, c * 8),
            0, c)
    d.value("frame.number", number)
    d.value("frame.len", n)
    d.value("frame.cap_len", c)
    d.value("frame.time_relative", rel / 1e9)
    d.value("frame.time_epoch", packet.time / 1e9)
    if tree:
        lt = packet.linktype
        d.add("", None, None, None, "Encapsulation type: %s (%d)", LINKTYPES.get(lt, "Unknown"), lt)
        d.add("", None, None, None, "Arrival Time: %s", _arrival(packet.time, False))
        d.add("", None, None, None, "UTC Arrival Time: %s", _arrival(packet.time, True))
        d.add("", None, None, None, "Epoch Arrival Time: %s", time_text(packet.time, 9))
        d.add("", None, None, None, "Time since reference or first frame: %s seconds", time_text(rel, 9))
        d.add("", None, None, None, "Frame Number: %d", number)
        d.add("", None, None, None, "Frame Length: %d bytes (%d bits)", n, n * 8)
        d.add("", None, None, None, "Capture Length: %d bytes (%d bits)", c, c * 8)
    try:
        link(d, packet.linktype)
    except (Malformed, struct.error, IndexError):
        name = d.layers[-1].name.upper() if len(d.layers) > 1 else "Frame"
        d.layer("_ws.malformed", "[Malformed Packet: %s]" % name, None, None)
        d.info = (d.info + " " if d.info else "") + "[Malformed Packet]"
        d.protocol = d.protocol or name
    return d


def link(d, linktype):
    if linktype == 1:
        ether(d, 0)
    elif linktype == 113:
        sll(d, 0)
    elif linktype == 276:
        sll2(d, 0)
    elif linktype == 0:
        null(d, 0)
    elif linktype == 228:
        ipv4(d, 0)
    elif linktype == 229:
        ipv6(d, 0)
    elif linktype in (12, 14, 101):
        d.need(0, 1)
        version = d.data[0] >> 4
        if version == 4:
            ipv4(d, 0)
        elif version == 6:
            ipv6(d, 0)
        else:
            raise Malformed()
    else:
        d.protocol = "N/A"
        d.info = "Link type %d is not supported" % linktype
        data(d, 0, len(d.data))


# ==================================================================== リンク層

def ether(d, pos):
    d.need(pos, 14)
    b = d.data
    t, s = mac(b[pos:pos + 6]), mac(b[pos + 6:pos + 12])
    kind = struct.unpack_from("!H", b, pos + 12)[0]
    d.src, d.dst = s, t
    if kind <= 1500:
        d.layer("eth", "IEEE 802.3 Ethernet", pos, 14)
    else:
        d.layer("eth", "Ethernet II, Src: %s, Dst: %s" % (s, t), pos, 14)
    d.add("eth.dst", pos, 6, t, "Destination: %s", t)
    d.add("eth.src", pos + 6, 6, s, "Source: %s", s)
    d.value("eth.addr", t)
    d.value("eth.addr", s)
    if kind <= 1500:
        d.add("", pos + 12, 2, None, "Length: %d", kind)
        d.protocol = "LLC"
        d.info = "802.3 frame"
        data(d, pos + 14, min(len(b), pos + 14 + kind))
        return
    d.add("eth.type", pos + 12, 2, kind, "Type: %s (0x%04x)", ETHERTYPES.get(kind, "Unknown"), kind)
    ethertype(d, kind, pos + 14)


def ethertype(d, kind, pos):
    if kind == 0x0800:
        ipv4(d, pos)
    elif kind == 0x86DD:
        ipv6(d, pos)
    elif kind == 0x0806:
        arp(d, pos)
    elif kind in (0x8100, 0x88A8):
        vlan(d, pos)
    else:
        d.protocol = ETHER_PROTOCOLS.get(kind, "0x%04x" % kind)
        d.info = d.info or "Ethernet II"
        data(d, pos, len(d.data))


def vlan(d, pos):
    d.need(pos, 4)
    tci, kind = struct.unpack_from("!HH", d.data, pos)
    prio, dei, vid = tci >> 13, tci >> 12 & 1, tci & 0xFFF
    d.layer("vlan", "802.1Q Virtual LAN, PRI: %d, DEI: %d, ID: %d" % (prio, dei, vid), pos, 4)
    d.add("vlan.priority", pos, 2, prio, "%s = Priority: %d", bits(tci, 0xE000, 16), prio)
    d.add("vlan.dei", pos, 2, dei, "%s = DEI: %s", bits(tci, 0x1000, 16), "Eligible" if dei else "Ineligible")
    d.add("vlan.id", pos, 2, vid, "%s = ID: %d", bits(tci, 0x0FFF, 16), vid)
    d.add("vlan.etype", pos + 2, 2, kind, "Type: %s (0x%04x)", ETHERTYPES.get(kind, "Unknown"), kind)
    ethertype(d, kind, pos + 4)


def _sll_address(d, b, alen):
    if alen == 6:
        return mac(b[:6])
    return b[:alen].hex()


def sll(d, pos):
    d.need(pos, 16)
    ptype, hatype, alen = struct.unpack_from("!HHH", d.data, pos)
    addr = _sll_address(d, d.data[pos + 6:pos + 14], min(alen, 8))
    proto = struct.unpack_from("!H", d.data, pos + 14)[0]
    d.layer("sll", "Linux cooked capture v1", pos, 16)
    _sll_fields(d, pos, 2, ptype, pos + 2, hatype, pos + 4, alen, pos + 6, addr)
    d.add("sll.etype", pos + 14, 2, proto, "Protocol: %s (0x%04x)", ETHERTYPES.get(proto, "Unknown"), proto)
    _sll_payload(d, proto, pos + 16)


def sll2(d, pos):
    d.need(pos, 20)
    proto, _, ifindex, hatype, ptype, alen = struct.unpack_from("!HHIHBB", d.data, pos)
    addr = _sll_address(d, d.data[pos + 12:pos + 20], min(alen, 8))
    d.layer("sll", "Linux cooked capture v2", pos, 20)
    d.add("sll.etype", pos, 2, proto, "Protocol: %s (0x%04x)", ETHERTYPES.get(proto, "Unknown"), proto)
    d.add("sll.ifindex", pos + 4, 4, ifindex, "Interface index: %d", ifindex)
    _sll_fields(d, pos + 10, 1, ptype, pos + 8, hatype, pos + 11, alen, pos + 12, addr)
    _sll_payload(d, proto, pos + 20)


def _sll_fields(d, ppos, psize, ptype, hpos, hatype, apos, alen, addr_pos, addr):
    d.add("sll.pkttype", ppos, psize, ptype, "Packet type: %s (%d)", SLL_TYPES.get(ptype, "Unknown"), ptype)
    d.add("sll.hatype", hpos, 2, hatype, "Link-layer address type: %s (%d)",
          "Ethernet" if hatype == 1 else "Unknown", hatype)
    d.add("", apos, 1 if psize == 1 else 2, alen, "Link-layer address length: %d", alen)
    if alen == 6:
        d.add("sll.src.eth", addr_pos, 6, addr, "Source: %s", addr)
    elif alen:
        d.add("", addr_pos, min(alen, 8), addr, "Source: %s", addr)
    d.src = addr


def _sll_payload(d, proto, pos):
    if proto in (0x0001, 0x0004):     # 802.3 / 802.2 LLC
        d.protocol = "LLC"
        d.info = "802.2 frame"
        data(d, pos, len(d.data))
    else:
        ethertype(d, proto, pos)


def null(d, pos):
    d.need(pos, 4)
    le, be = struct.unpack_from("<I", d.data, pos)[0], struct.unpack_from(">I", d.data, pos)[0]
    family = le if le in (2, 24, 28, 30) else be
    d.layer("null", "Null/Loopback", pos, 4)
    name = "IP" if family == 2 else "IPv6" if family in (24, 28, 30) else "Unknown"
    d.add("", pos, 4, family, "Family: %s (%d)", name, family)
    if family == 2:
        ipv4(d, pos + 4)
    elif family in (24, 28, 30):
        ipv6(d, pos + 4)
    else:
        d.protocol = "NULL"
        data(d, pos + 4, len(d.data))


# ==================================================================== IP

def _ds_text(ds):
    return "DSCP: %s, ECN: %s" % (DSCP.get(ds >> 2, str(ds >> 2)), ECN[ds & 3])


def ipv4(d, pos):
    d.need(pos, 20)
    b = d.data
    vihl = b[pos]
    version, ihl = vihl >> 4, (vihl & 15) * 4
    tos, total, ident, frag, ttl, proto, csum = struct.unpack_from("!BHHHBBH", b, pos + 1)
    s, t = ipv4_text(b[pos + 12:pos + 16]), ipv4_text(b[pos + 16:pos + 20])
    d.layer("ip", "Internet Protocol Version 4, Src: %s, Dst: %s" % (s, t), pos, max(ihl, 20))
    d.src, d.dst = s, t
    d.protocol = "IPv4"
    d.add("ip.version", pos, 1, version, "%s = Version: %d", bits(vihl, 0xF0, 8), version)
    d.add("ip.hdr_len", pos, 1, ihl, "%s = Header Length: %d bytes (%d)", bits(vihl, 0x0F, 8), ihl, ihl // 4)
    if version != 4 or ihl < 20:
        raise Malformed()
    d.need(pos, ihl)
    ds = d.add("ip.dsfield", pos + 1, 1, tos, "Differentiated Services Field: 0x%02x (%s)", tos, _ds_text(tos))
    d.add("ip.dsfield.dscp", pos + 1, 1, tos >> 2, "%s = Differentiated Services Codepoint: %s (%d)",
          bits(tos, 0xFC, 8), DSCP.get(tos >> 2, "Unknown"), tos >> 2, parent=ds)
    d.add("ip.dsfield.ecn", pos + 1, 1, tos & 3, "%s = Explicit Congestion Notification: %s (%d)",
          bits(tos, 0x03, 8), ECN[tos & 3], tos & 3, parent=ds)
    d.add("ip.len", pos + 2, 2, total, "Total Length: %d", total)
    d.add("ip.id", pos + 4, 2, ident, "Identification: 0x%04x (%d)", ident, ident)
    flags, offset = frag >> 13, (frag & 0x1FFF) * 8
    names = ", ".join(n for m, n in ((2, "Don't fragment"), (1, "More fragments")) if flags & m)
    f = d.add("ip.flags", pos + 6, 1, flags, "%s = Flags: 0x%d%s", bits(frag >> 8, 0xE0, 8), flags,
              ", " + names if names else "")
    d.add("", pos + 6, 1, None, "%s = Reserved bit: %s", bits(frag >> 8, 0x80, 8), set_text(flags & 4), parent=f)
    d.add("ip.flags.df", pos + 6, 1, flags >> 1 & 1, "%s = Don't fragment: %s", bits(frag >> 8, 0x40, 8),
          set_text(flags & 2), parent=f)
    d.add("ip.flags.mf", pos + 6, 1, flags & 1, "%s = More fragments: %s", bits(frag >> 8, 0x20, 8),
          set_text(flags & 1), parent=f)
    d.add("ip.frag_offset", pos + 6, 2, offset, "%s = Fragment Offset: %d", bits(frag, 0x1FFF, 16), offset)
    d.add("ip.ttl", pos + 8, 1, ttl, "Time to Live: %d", ttl)
    d.add("ip.proto", pos + 9, 1, proto, "Protocol: %s (%d)", IP_PROTOCOLS.get(proto, "Unknown"), proto)
    d.add("ip.checksum", pos + 10, 2, csum, "Header Checksum: 0x%04x", csum)
    d.add("ip.src", pos + 12, 4, s, "Source Address: %s", s)
    d.add("ip.dst", pos + 16, 4, t, "Destination Address: %s", t)
    d.value("ip.addr", s)
    d.value("ip.addr", t)
    if ihl > 20:
        d.add("", pos + 20, ihl - 20, None, "Options: (%d bytes)", ihl - 20)
    d.ttl = ttl
    end = pos + total if ihl <= total and pos + total <= len(b) else len(b)
    if flags & 1 or offset:
        d.info = "Fragmented IP protocol (proto=%s %d, off=%d, ID=%04x)" % (
            IP_PROTOCOLS.get(proto, "Unknown"), proto, offset, ident)
        data(d, pos + ihl, end)
        return
    transport(d, proto, pos + ihl, end, 4)


def ipv6(d, pos):
    d.need(pos, 40)
    b = d.data
    first, plen, nxt, hlim = struct.unpack_from("!IHBB", b, pos)
    version, tc, flow = first >> 28, first >> 20 & 0xFF, first & 0xFFFFF
    s, t = ipv6_text(b[pos + 8:pos + 24]), ipv6_text(b[pos + 24:pos + 40])
    layer = d.layer("ipv6", "Internet Protocol Version 6, Src: %s, Dst: %s" % (s, t), pos, 40)
    d.src, d.dst = s, t
    d.protocol = "IPv6"
    d.add("ipv6.version", pos, 1, version, "%s = Version: %d", bits(b[pos], 0xF0, 8), version)
    if version != 6:
        raise Malformed()
    d.add("ipv6.tclass", pos, 4, tc, "Traffic Class: 0x%02x (%s)", tc, _ds_text(tc))
    d.add("ipv6.flow", pos + 1, 3, flow, "Flow Label: 0x%05x", flow)
    d.add("ipv6.plen", pos + 4, 2, plen, "Payload Length: %d", plen)
    d.add("ipv6.nxt", pos + 6, 1, nxt, "Next Header: %s (%d)", IP_PROTOCOLS.get(nxt, "Unknown"), nxt)
    d.add("ipv6.hlim", pos + 7, 1, hlim, "Hop Limit: %d", hlim)
    d.add("ipv6.src", pos + 8, 16, s, "Source Address: %s", s)
    d.add("ipv6.dst", pos + 24, 16, t, "Destination Address: %s", t)
    d.value("ipv6.addr", s)
    d.value("ipv6.addr", t)
    d.ttl = hlim
    end = pos + 40 + plen if plen and pos + 40 + plen <= len(b) else len(b)
    p = pos + 40
    while nxt in (0, 43, 44, 60):
        d.need(p, 8)
        if nxt == 44:
            n2, _, offm, ident = struct.unpack_from("!BBHI", b, p)
            offset, more = offm & 0xFFF8, offm & 1
            h = d.add("", p, 8, None, "Fragment Header for IPv6", parent=layer)
            d.add("", p, 1, None, "Next header: %s (%d)", IP_PROTOCOLS.get(n2, "Unknown"), n2, parent=h)
            d.add("", p + 2, 2, None, "Offset: %d (%d bytes)", offset >> 3, offset, parent=h)
            d.add("", p + 2, 2, None, "More Fragments: %s", "Yes" if more else "No", parent=h)
            d.add("", p + 4, 4, None, "Identification: 0x%08x", ident, parent=h)
            p += 8
            if offset or more:
                d.info = "IPv6 fragment (off=%d more=%s ident=0x%08x nxt=%d)" % (
                    offset, "y" if more else "n", ident, n2)
                data(d, p, end)
                return
        else:
            n2, hl = b[p], b[p + 1]
            size = (hl + 1) * 8
            d.need(p, size)
            h = d.add("", p, size, None, "%s", IP_PROTOCOLS[nxt], parent=layer)
            d.add("", p, 1, None, "Next Header: %s (%d)", IP_PROTOCOLS.get(n2, "Unknown"), n2, parent=h)
            d.add("", p + 1, 1, None, "Length: %d (%d bytes)", hl, size, parent=h)
            p += size
        nxt = n2
    transport(d, nxt, p, end, 6)


def transport(d, proto, pos, end, version):
    if proto == 6:
        tcp(d, pos, end)
    elif proto == 17:
        udp(d, pos, end)
    elif proto == 1:
        icmp(d, pos, end)
    elif proto == 58:
        icmpv6(d, pos, end)
    elif proto == 4:
        ipv4(d, pos)
    elif proto == 41:
        ipv6(d, pos)
    elif proto == 59:
        pass
    else:
        name = IP_PROTOCOLS.get(proto)
        if name:
            d.protocol = name
        d.info = d.info or "%s (%d)" % (name or "Unknown IP protocol", proto)
        data(d, pos, end)


# ==================================================================== ARP

def arp(d, pos):
    d.need(pos, 8)
    b = d.data
    htype, ptype, hlen, plen, op = struct.unpack_from("!HHBBH", b, pos)
    d.need(pos, 8 + 2 * (hlen + plen))
    p = pos + 8

    def address(p, n, hw):
        raw = b[p:p + n]
        if hw:
            return mac(raw) if n == 6 else raw.hex()
        return ipv4_text(raw) if n == 4 and ptype == 0x0800 else raw.hex()

    sha, spa = address(p, hlen, True), address(p + hlen, plen, False)
    tha, tpa = address(p + hlen + plen, hlen, True), address(p + 2 * hlen + plen, plen, False)
    opname = {1: "request", 2: "reply", 3: "reverse request", 4: "reverse reply"}.get(op, "unknown")
    d.layer("arp", "Address Resolution Protocol (%s)" % opname, pos, 8 + 2 * (hlen + plen))
    d.protocol = "ARP"
    d.add("arp.hw.type", pos, 2, htype, "Hardware type: %s (%d)", "Ethernet" if htype == 1 else "Unknown", htype)
    d.add("arp.proto.type", pos + 2, 2, ptype, "Protocol type: %s (0x%04x)", ETHERTYPES.get(ptype, "Unknown"), ptype)
    d.add("", pos + 4, 1, hlen, "Hardware size: %d", hlen)
    d.add("", pos + 5, 1, plen, "Protocol size: %d", plen)
    d.add("arp.opcode", pos + 6, 2, op, "Opcode: %s (%d)", opname, op)
    d.add("arp.src.hw_mac", p, hlen, sha, "Sender MAC address: %s", sha)
    d.add("arp.src.proto_ipv4", p + hlen, plen, spa, "Sender IP address: %s", spa)
    d.add("arp.dst.hw_mac", p + hlen + plen, hlen, tha, "Target MAC address: %s", tha)
    d.add("arp.dst.proto_ipv4", p + 2 * hlen + plen, plen, tpa, "Target IP address: %s", tpa)
    if op in (1, 2) and spa == tpa:
        d.info = "Gratuitous ARP for %s (%s)" % (spa, "Request" if op == 1 else "Reply")
    elif op == 1:
        d.info = "Who has %s? Tell %s" % (tpa, spa)
    elif op == 2:
        d.info = "%s is at %s" % (spa, sha)
    else:
        d.info = "ARP %s" % opname


# ==================================================================== ICMP

def icmp(d, pos, end):
    d.need(pos, 4)
    b = d.data
    kind, code, csum = struct.unpack_from("!BBH", b, pos)
    name = ICMP_TYPES.get(kind, "Unknown")
    codename = ICMP_CODES.get(kind, {}).get(code)
    d.layer("icmp", "Internet Control Message Protocol", pos, end - pos)
    d.protocol = "ICMP"
    d.add("icmp.type", pos, 1, kind, "Type: %d (%s)", kind, name)
    d.add("icmp.code", pos + 1, 1, code, "Code: %d%s", code, " (%s)" % codename if codename else "")
    d.add("icmp.checksum", pos + 2, 2, csum, "Checksum: 0x%04x", csum)
    p = pos + 4
    if kind in (0, 8, 13, 14) and end - pos >= 8:
        ident, seq = struct.unpack_from("!HH", b, p)
        le_id, le_seq = struct.unpack_from("<HH", b, p)
        d.add("icmp.ident", p, 2, ident, "Identifier (BE): %d (0x%04x)", ident, ident)
        d.add("", p, 2, None, "Identifier (LE): %d (0x%04x)", le_id, le_id)
        d.add("icmp.seq", p + 2, 2, seq, "Sequence Number (BE): %d (0x%04x)", seq, seq)
        d.add("", p + 2, 2, None, "Sequence Number (LE): %d (0x%04x)", le_seq, le_seq)
        d.info = "%-21sid=0x%04x, seq=%d/%d" % (name, ident, seq, le_seq)
        if d.ttl is not None:
            d.info += ", ttl=%d" % d.ttl
        p += 4
    else:
        d.info = name + (" (%s)" % codename if codename else "")
        if kind in (3, 4, 5, 11, 12):
            p += 4
    if end <= p:
        return
    if kind in (3, 4, 5, 11, 12):
        _inner(d, p, end)
    else:
        d.add("data", p, end - p, True, "Data (%d bytes)", end - p)
        d.value("data.len", end - p)


def _inner(d, pos, end):
    """ICMPのエラーに入っている、元のパケットの頭(IPv4)。木はICMPの下に付け、一覧の列は変えない。"""
    inner = Dissection(d.data[:end], d.tree)
    try:
        ipv4(inner, pos)
    except (Malformed, struct.error, IndexError):
        pass
    for name, values in inner.fields.items():
        d.fields.setdefault(name, []).extend(values)
    if d.tree:
        d._layer.children.extend(inner.layers)


def icmpv6(d, pos, end):
    d.need(pos, 4)
    b = d.data
    kind, code, csum = struct.unpack_from("!BBH", b, pos)
    name = ICMPV6_TYPES.get(kind, "Unknown")
    d.layer("icmpv6", "Internet Control Message Protocol v6", pos, end - pos)
    d.protocol = "ICMPv6"
    d.add("icmpv6.type", pos, 1, kind, "Type: %s (%d)", name, kind)
    d.add("icmpv6.code", pos + 1, 1, code, "Code: %d", code)
    d.add("icmpv6.checksum", pos + 2, 2, csum, "Checksum: 0x%04x", csum)
    d.info = name
    p = pos + 4
    if kind in (128, 129) and end - pos >= 8:
        ident, seq = struct.unpack_from("!HH", b, p)
        d.add("icmpv6.echo.identifier", p, 2, ident, "Identifier: 0x%04x", ident)
        d.add("icmpv6.echo.sequence_number", p + 2, 2, seq, "Sequence: %d", seq)
        d.info = "%s id=0x%04x, seq=%d" % (name, ident, seq)
        if d.ttl is not None:
            d.info += ", hop limit=%d" % d.ttl
        p += 4
        if end > p:
            d.add("data", p, end - p, True, "Data (%d bytes)", end - p)
            d.value("data.len", end - p)
        return
    options = None
    if kind in (135, 136) and end - pos >= 24:
        target = ipv6_text(b[pos + 8:pos + 24])
        if kind == 135:
            d.add("icmpv6.nd.ns.target_address", pos + 8, 16, target, "Target Address: %s", target)
            d.info = "%s for %s" % (name, target)
        else:
            flags = struct.unpack_from("!I", b, p)[0]
            names = [n for m, n in ((0x80000000, "rtr"), (0x40000000, "sol"), (0x20000000, "ovr")) if flags & m]
            d.add("", p, 4, None, "Flags: 0x%08x%s", flags, ", " + ", ".join(names) if names else "")
            d.add("icmpv6.nd.na.target_address", pos + 8, 16, target, "Target Address: %s", target)
            d.info = "%s %s%s" % (name, target, " (%s)" % ", ".join(names) if names else "")
        options = pos + 24
    elif kind == 133:
        options = pos + 8
    elif kind == 134:
        options = pos + 16
    if options is None:
        if end > p:
            d.add("", p, end - p, None, "Data (%d bytes)", end - p)
        return
    p = options
    while p + 2 <= end:
        otype, olen = b[p], b[p + 1] * 8
        if olen == 0 or p + olen > end:
            break
        oname = ND_OPTIONS.get(otype, "Unknown (%d)" % otype)
        if otype in (1, 2) and olen == 8:
            addr = mac(b[p + 2:p + 8])
            d.add("", p, olen, None, "ICMPv6 Option (%s : %s)", oname, addr)
            d.info += (" from %s" if otype == 1 else " is at %s") % addr
        else:
            d.add("", p, olen, None, "ICMPv6 Option (%s)", oname)
        p += olen


# ==================================================================== TCP、UDP

def tcp(d, pos, end):
    d.need(pos, 20)
    b = d.data
    sport, dport, seq, ack, offres, low, win, csum, urg = struct.unpack_from("!HHIIBBHHH", b, pos)
    hlen = (offres >> 4) * 4
    flags = (offres & 0x0F) << 8 | low
    if hlen < 20:
        raise Malformed()
    d.need(pos, hlen)
    n = max(end - pos - hlen, 0)
    text = "Transmission Control Protocol, Src Port: %d, Dst Port: %d, Seq: %d" % (sport, dport, seq)
    if flags & 0x010:
        text += ", Ack: %d" % ack
    d.layer("tcp", text + ", Len: %d" % n, pos, hlen)
    d.protocol = "TCP"
    d.add("tcp.srcport", pos, 2, sport, "Source Port: %d", sport)
    d.add("tcp.dstport", pos + 2, 2, dport, "Destination Port: %d", dport)
    d.value("tcp.port", sport)
    d.value("tcp.port", dport)
    d.add("tcp.len", None, None, n, "[TCP Segment Len: %d]", n)
    d.add("tcp.seq_raw", pos + 4, 4, seq, "Sequence Number (raw): %d", seq)
    d.add("tcp.ack_raw", pos + 8, 4, ack, "Acknowledgment number (raw): %d", ack)
    d.add("tcp.hdr_len", pos + 12, 1, hlen, "%s = Header Length: %d bytes (%d)", bits(offres, 0xF0, 8), hlen,
          hlen // 4)
    names = [short for m, short, _ in reversed(TCP_FLAGS) if flags & m]
    f = d.add("tcp.flags", pos + 12, 2, flags, "Flags: 0x%03x (%s)", flags, ", ".join(names) or "<None>")
    d.add("", pos + 12, 1, None, "%s = Reserved: %s", bits(flags, 0xE00, 12), set_text(flags & 0xE00), parent=f)
    for m, short, long_name in TCP_FLAGS:
        p = pos + 12 if m & 0xF00 else pos + 13        # Wiresharkと同じく、そのビットのあるバイト
        d.add("tcp.flags." + TCP_FLAG_FIELDS[short], p, 1, 1 if flags & m else 0, "%s = %s: %s",
              bits(flags, m, 12), long_name, set_text(flags & m), parent=f)
    d.add("tcp.window_size_value", pos + 14, 2, win, "Window: %d", win)
    d.add("tcp.checksum", pos + 16, 2, csum, "Checksum: 0x%04x", csum)
    d.add("tcp.urgent_pointer", pos + 18, 2, urg, "Urgent Pointer: %d", urg)
    extra = _tcp_options(d, pos + 20, pos + hlen)
    d.info = "%d → %d [%s] Seq=%d" % (sport, dport, ", ".join(names) or "<None>", seq)
    if flags & 0x010:
        d.info += " Ack=%d" % ack
    d.info += " Win=%d Len=%d" % (win, n) + "".join(" " + e for e in extra)
    p = pos + hlen
    if n:
        d.add("", p, n, None, "TCP payload (%d bytes)", n)
        if 53 in (sport, dport) and n >= 2:
            size = struct.unpack_from("!H", b, p)[0]
            if 2 + size <= n:
                dns(d, p + 2, p + 2 + size, length_pos=p)
                return
        data(d, p, p + n)


def _tcp_options(d, p, end):
    if p >= end:
        return []
    b = d.data
    top = d.add("", p, end - p, None, "Options: (%d bytes)", end - p)
    extra = []
    while p < end:
        kind = b[p]
        if kind == 0:
            d.add("", p, 1, None, "TCP Option - End of Option List (EOL)", parent=top)
            break
        if kind == 1:
            d.add("", p, 1, None, "TCP Option - No-Operation (NOP)", parent=top)
            p += 1
            continue
        if p + 2 > end:
            break
        n = b[p + 1]
        if n < 2 or p + n > end:
            break
        if kind == 2 and n == 4:
            mss = struct.unpack_from("!H", b, p + 2)[0]
            d.add("", p, n, None, "TCP Option - Maximum segment size: %d bytes", mss, parent=top)
            extra.append("MSS=%d" % mss)
        elif kind == 3 and n == 3:
            shift = b[p + 2]
            d.add("", p, n, None, "TCP Option - Window scale: %d (multiply by %d)", shift, 1 << shift, parent=top)
            extra.append("WS=%d" % (1 << shift))
        elif kind == 4:
            d.add("", p, n, None, "TCP Option - SACK permitted", parent=top)
            extra.append("SACK_PERM")
        elif kind == 5:
            edges = struct.unpack_from("!%dI" % ((n - 2) // 4), b, p + 2)
            d.add("", p, n, None, "TCP Option - SACK %s", " ".join(
                "%d-%d" % edges[i:i + 2] for i in range(0, len(edges) - 1, 2)), parent=top)
            extra += ["SLE=%d SRE=%d" % edges[i:i + 2] for i in range(0, len(edges) - 1, 2)]
        elif kind == 8 and n == 10:
            tsval, tsecr = struct.unpack_from("!II", b, p + 2)
            d.add("", p, n, None, "TCP Option - Timestamps: TSval %d, TSecr %d", tsval, tsecr, parent=top)
            extra.append("TSval=%d TSecr=%d" % (tsval, tsecr))
        else:
            d.add("", p, n, None, "TCP Option - Unknown (kind %d, %d bytes)", kind, n, parent=top)
        p += n
    return extra


def udp(d, pos, end):
    d.need(pos, 8)
    b = d.data
    sport, dport, length, csum = struct.unpack_from("!HHHH", b, pos)
    if 8 <= length and pos + length <= end:
        end = pos + length
    n = max(end - pos - 8, 0)
    d.layer("udp", "User Datagram Protocol, Src Port: %d, Dst Port: %d" % (sport, dport), pos, 8)
    d.protocol = "UDP"
    d.add("udp.srcport", pos, 2, sport, "Source Port: %d", sport)
    d.add("udp.dstport", pos + 2, 2, dport, "Destination Port: %d", dport)
    d.value("udp.port", sport)
    d.value("udp.port", dport)
    d.add("udp.length", pos + 4, 2, length, "Length: %d", length)
    d.add("udp.checksum", pos + 6, 2, csum, "Checksum: 0x%04x", csum)
    d.info = "%d → %d Len=%d" % (sport, dport, n)
    if n:
        d.add("", pos + 8, n, None, "UDP payload (%d bytes)", n)
        if 5353 in (sport, dport):
            dns(d, pos + 8, end, mdns=True)
        elif 53 in (sport, dport):
            dns(d, pos + 8, end)
        else:
            data(d, pos + 8, end)


# ==================================================================== DNS

def _name(b, p, base, end):
    """pの名前と、その次の位置。名前の圧縮(ポインター)をたどる。"""
    labels = []
    after = None
    hops = 0
    while True:
        if p >= end:
            raise Malformed()
        n = b[p]
        if n == 0:
            p += 1
            break
        if n & 0xC0 == 0xC0:
            if p + 1 >= end:
                raise Malformed()
            if after is None:
                after = p + 2
            hops += 1
            p = base + ((n & 0x3F) << 8 | b[p + 1])
            if hops > 64:
                raise Malformed()
            continue
        if n & 0xC0 or p + 1 + n > end:
            raise Malformed()
        labels.append(b[p + 1:p + 1 + n].decode("utf-8", "replace"))
        p += 1 + n
    return ".".join(labels) or "<Root>", (after if after is not None else p)


def _type_text(t):
    return DNS_TYPES.get(t, "Unknown (%d)" % t)


def dns(d, pos, end, mdns=False, length_pos=None):
    b = d.data
    if end - pos < 12:
        raise Malformed()
    ident, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", b, pos)
    qr, opcode, rcode = flags >> 15, flags >> 11 & 15, flags & 15
    name = "mdns" if mdns else "dns"
    d.layer(name, "%s (%s)" % ("Multicast Domain Name System" if mdns else "Domain Name System",
                               "response" if qr else "query"), pos, end - pos)
    d.protocol = "MDNS" if mdns else "DNS"
    if length_pos is not None:
        d.add("", length_pos, 2, None, "Length: %d", end - pos)
    op = DNS_OPCODES.get(opcode, "Unknown operation (%d)" % opcode)
    summary = op + (" response, %s" % DNS_RCODES.get(rcode, "Unknown error (%d)" % rcode) if qr else "")
    d.add("dns.id", pos, 2, ident, "Transaction ID: 0x%04x", ident)
    f = d.add("dns.flags", pos + 2, 2, flags, "Flags: 0x%04x %s", flags, summary)
    d.add("dns.flags.response", pos + 2, 2, qr, "%s = Response: %s", bits(flags, 0x8000, 16),
          "Message is a response" if qr else "Message is a query", parent=f)
    d.add("dns.flags.opcode", pos + 2, 2, opcode, "%s = Opcode: %s (%d)", bits(flags, 0x7800, 16), op, opcode,
          parent=f)
    d.add("", pos + 2, 2, None, "%s = Truncated: %s", bits(flags, 0x0200, 16),
          "Message is truncated" if flags & 0x200 else "Message is not truncated", parent=f)
    d.add("", pos + 2, 2, None, "%s = Recursion desired: %s", bits(flags, 0x0100, 16),
          "Do query recursively" if flags & 0x100 else "Don't do query recursively", parent=f)
    if qr:
        d.add("", pos + 2, 2, None, "%s = Recursion available: %s", bits(flags, 0x0080, 16),
              "Server can do recursive queries" if flags & 0x80 else "Server can't do recursive queries", parent=f)
        d.add("dns.flags.rcode", pos + 2, 2, rcode, "%s = Reply code: %s (%d)", bits(flags, 0x000F, 16),
              DNS_RCODES.get(rcode, "Unknown"), rcode, parent=f)
    d.add("dns.count.queries", pos + 4, 2, qd, "Questions: %d", qd)
    d.add("dns.count.answers", pos + 6, 2, an, "Answer RRs: %d", an)
    d.add("dns.count.auth_rr", pos + 8, 2, ns, "Authority RRs: %d", ns)
    d.add("dns.count.add_rr", pos + 10, 2, ar, "Additional RRs: %d", ar)

    info = [op + (" response" if qr else "") + " 0x%04x" % ident]
    if qr and rcode:
        info.append(DNS_RCODES.get(rcode, "Unknown error"))
    p = pos + 12
    questions = []
    if qd:
        top = d.add("", p, 0, None, "Queries")
        for _ in range(qd):
            start = p
            qname, p = _name(b, p, pos, end)
            if p + 4 > end:
                raise Malformed()
            qtype, qclass = struct.unpack_from("!HH", b, p)
            cls = qclass & 0x7FFF if mdns else qclass
            q = d.add("", start, p + 4 - start, None, "%s: type %s, class %s", qname, _type_text(qtype),
                      DNS_CLASSES.get(cls, "0x%04x" % cls), parent=top)
            d.add("dns.qry.name", start, p - start, qname, "Name: %s", qname, parent=q)
            d.add("dns.qry.type", p, 2, qtype, "Type: %s (%d)", _type_text(qtype), qtype, parent=q)
            d.add("dns.qry.class", p + 2, 2, cls, "Class: %s (0x%04x)", DNS_CLASSES.get(cls, "Unknown"), cls,
                  parent=q)
            if mdns:
                d.add("", p + 2, 2, None, "\"%s\" question: %s", "QU" if qclass & 0x8000 else "QM",
                      "True" if qclass & 0x8000 else "False", parent=q)
            questions.append("%s %s" % (_type_text(qtype), qname))
            p += 4
        if top is not None:
            top.size = p - top.pos
    info.append(", ".join(questions))
    answers = []
    for count, title in ((an, "Answers"), (ns, "Authoritative nameservers"), (ar, "Additional records")):
        if not count:
            continue
        top = d.add("", p, 0, None, title)
        for _ in range(count):
            p, text = _record(d, b, p, pos, end, mdns, top)
            if title == "Answers":
                answers.append(text)
        if top is not None:
            top.size = p - top.pos
    d.info = " ".join(s for s in info + answers if s)


def _record(d, b, p, base, end, mdns, top):
    start = p
    rname, p = _name(b, p, base, end)
    if p + 10 > end:
        raise Malformed()
    rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", b, p)
    r = p + 10
    if r + rdlen > end:
        raise Malformed()
    cls = rclass & 0x7FFF if mdns else rclass
    tname = _type_text(rtype)
    node = d.add("", start, r + rdlen - start, None, "%s: type %s", rname, tname, parent=top)
    d.add("dns.resp.name", start, p - start, rname, "Name: %s", rname, parent=node)
    d.add("dns.resp.type", p, 2, rtype, "Type: %s (%d)", tname, rtype, parent=node)
    if rtype == 41:     # OPT
        d.add("", p + 2, 2, None, "UDP payload size: %d", rclass, parent=node)
        d.add("", p + 4, 4, None, "Higher bits in extended RCODE: 0x%02x", ttl >> 24, parent=node)
        d.add("", p + 4, 4, None, "EDNS0 version: %d", ttl >> 16 & 0xFF, parent=node)
        d.add("", p + 8, 2, None, "Data length: %d", rdlen, parent=node)
        if node is not None:
            node.text = "%s: type OPT" % rname
        return r + rdlen, ""
    d.add("dns.resp.class", p + 2, 2, cls, "Class: %s (0x%04x)", DNS_CLASSES.get(cls, "Unknown"), cls, parent=node)
    if mdns:
        d.add("", p + 2, 2, None, "Cache flush: %s", "True" if rclass & 0x8000 else "False", parent=node)
    d.add("dns.resp.ttl", p + 4, 4, ttl, "Time to live: %d", ttl, parent=node)
    d.add("", p + 8, 2, None, "Data length: %d", rdlen, parent=node)
    rend = r + rdlen
    summary, info = "", tname
    if rtype == 1 and rdlen == 4:
        a = ipv4_text(b[r:r + 4])
        d.add("dns.a", r, 4, a, "Address: %s", a, parent=node)
        summary, info = "addr " + a, "A " + a
    elif rtype == 28 and rdlen == 16:
        a = ipv6_text(b[r:r + 16])
        d.add("dns.aaaa", r, 16, a, "AAAA Address: %s", a, parent=node)
        summary, info = "addr " + a, "AAAA " + a
    elif rtype in (2, 5, 12):
        target, _ = _name(b, r, base, end)
        field, label, short = {2: ("dns.ns", "Name Server", "ns"), 5: ("dns.cname", "CNAME", "cname"),
                               12: ("dns.ptr.domain_name", "Domain Name", "")}[rtype]
        d.add(field, r, rdlen, target, "%s: %s", label, target, parent=node)
        summary, info = ("%s %s" % (short, target)).strip(), "%s %s" % (tname, target)
    elif rtype == 15 and rdlen >= 3:
        pref = struct.unpack_from("!H", b, r)[0]
        target, _ = _name(b, r + 2, base, end)
        d.add("", r, 2, None, "Preference: %d", pref, parent=node)
        d.add("dns.mx.mail_exchange", r + 2, rdlen - 2, target, "Mail Exchange: %s", target, parent=node)
        summary, info = "preference %d, mx %s" % (pref, target), "MX %d %s" % (pref, target)
    elif rtype == 33 and rdlen >= 7:
        prio, weight, port = struct.unpack_from("!HHH", b, r)
        target, _ = _name(b, r + 6, base, end)
        d.add("", r, 2, None, "Priority: %d", prio, parent=node)
        d.add("", r + 2, 2, None, "Weight: %d", weight, parent=node)
        d.add("dns.srv.port", r + 4, 2, port, "Port: %d", port, parent=node)
        d.add("dns.srv.target", r + 6, rdlen - 6, target, "Target: %s", target, parent=node)
        summary, info = "priority %d, weight %d, port %d, target %s" % (prio, weight, port, target), \
            "SRV %d %d %d %s" % (prio, weight, port, target)
    elif rtype == 16:
        q = r
        texts = []
        while q < rend:
            n = b[q]
            text = b[q + 1:q + 1 + n].decode("utf-8", "replace")
            d.add("dns.txt", q, 1 + n, text, "TXT: %s", text, parent=node)
            texts.append(text)
            q += 1 + n
        summary = " ".join(texts)
    elif rtype == 6:
        mname, q = _name(b, r, base, end)
        rname2, q = _name(b, q, base, end)
        d.add("", r, 0, None, "Primary name server: %s", mname, parent=node)
        d.add("", r, 0, None, "Responsible authority's mailbox: %s", rname2, parent=node)
        if q + 20 <= rend:
            serial = struct.unpack_from("!I", b, q)[0]
            d.add("", q, 4, None, "Serial Number: %d", serial, parent=node)
        summary, info = "mname " + mname, "SOA " + mname
    elif rdlen:
        d.add("", r, rdlen, None, "Data: %s", b[r:rend].hex(), parent=node)
    if node is not None:
        node.text = "%s: type %s, class %s%s" % (rname, tname, DNS_CLASSES.get(cls, "0x%04x" % cls),
                                                 ", " + summary if summary else "")
    return rend, info


# ==================================================================== その他

def data(d, pos, end):
    n = end - pos
    if n <= 0:
        return
    d.layer("data", "Data (%d bytes)" % n, pos, n)
    if d.tree:
        raw = d.data[pos:end]
        d.add("", pos, n, None, "Data: %s", raw.hex() if n <= 32 else raw[:32].hex() + "…")
    d.add("data.len", None, None, n, "[Length: %d]", n)
