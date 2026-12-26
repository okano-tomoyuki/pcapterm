"""pcapとpcapngを読む(標準ライブラリだけ)。

Readerには、ファイルの中身を前から順にfeed()で渡し、packets()で読めた分のパケットを取り出す。書いている途中の
ファイルを追うときは、伸びた分を渡し足せばよい。最後のレコードが途中までしか無ければ、続きが届くまで待つ。
"""

import struct

# pcapngのブロックの種類
SHB = 0x0A0D0D0A        # Section Header Block
IDB = 1                 # Interface Description Block
OPB = 2                 # Packet Block(古い形)
SPB = 3                 # Simple Packet Block
EPB = 6                 # Enhanced Packet Block

MAX_BLOCK = 256 << 20   # これより大きなレコードは、壊れているとみなす


class FormatError(Exception):
    pass


class Packet:
    __slots__ = ("offset", "time", "caplen", "length", "linktype", "data")

    def __init__(self, offset, time, length, linktype, data):
        self.offset = offset        # ファイルの中で、パケットのバイト列が始まる位置
        self.time = time            # 1970年からのナノ秒
        self.caplen = len(data)
        self.length = length        # 回線の上での長さ(記録したのは先頭のcaplenバイトだけのこともある)
        self.linktype = linktype
        self.data = data


class Reader:
    def __init__(self):
        self._buf = bytearray()
        self._base = 0              # _bufの先頭の、ファイルの中での位置
        self._next = self._start
        self.format = None          # "pcap"か"pcapng"
        self.precision = 6          # 時刻の小数点以下の桁(マイクロ秒なら6、ナノ秒なら9)
        self._time = 0              # 時刻の無いパケット(pcapngのSPB)には、前のパケットの時刻を使う

    def feed(self, data):
        self._buf += data

    @property
    def pending(self):
        """まだパケットにならずに残っているバイト数。"""
        return len(self._buf)

    def packets(self):
        out = []
        buf = self._buf
        pos = 0
        while True:
            r = self._next(buf, pos)
            if r is None:
                break
            pos, packet = r
            if packet is not None:
                out.append(packet)
        if pos:
            del buf[:pos]
            self._base += pos
        return out

    # ---------------------------------------------------------------- ファイルの頭

    def _start(self, buf, pos):
        if len(buf) - pos < 4:
            return None
        magic = bytes(buf[pos:pos + 4])
        if magic == b"\x0a\x0d\x0d\x0a":
            self.format = "pcapng"
            self._next = self._block
            return pos, None
        for endian in "<>":
            m = struct.unpack(endian + "I", magic)[0]
            if m in (0xA1B2C3D4, 0xA1B23C4D):
                if len(buf) - pos < 24:
                    return None
                self.format = "pcap"
                self._endian = endian
                self._nano = m == 0xA1B23C4D
                self.precision = 9 if self._nano else 6
                self._linktype = struct.unpack_from(endian + "I", buf, pos + 20)[0] & 0xFFFF
                self._record = struct.Struct(endian + "IIII")
                self._next = self._pcap
                return pos + 24, None
        raise FormatError("not a pcap or pcapng file")

    # ---------------------------------------------------------------- pcap

    def _pcap(self, buf, pos):
        if len(buf) - pos < 16:
            return None
        sec, frac, caplen, length = self._record.unpack_from(buf, pos)
        if caplen > MAX_BLOCK:
            raise FormatError("a packet at %d is too large (%d bytes); the file may be damaged"
                              % (self._base + pos, caplen))
        end = pos + 16 + caplen
        if len(buf) < end:
            return None
        t = sec * 1000000000 + (frac if self._nano else frac * 1000)
        return end, Packet(self._base + pos + 16, t, length, self._linktype, bytes(buf[pos + 16:end]))

    # ---------------------------------------------------------------- pcapng

    def _block(self, buf, pos):
        if len(buf) - pos < 12:
            return None
        kind = struct.unpack_from("<I", buf, pos)[0]
        if kind == SHB:
            bom = bytes(buf[pos + 8:pos + 12])
            if bom == b"\x4d\x3c\x2b\x1a":
                self._endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                self._endian = ">"
            else:
                raise FormatError("a pcapng section at %d has an unknown byte order" % (self._base + pos))
            self._interfaces = []
        e = self._endian
        kind, size = struct.unpack_from(e + "II", buf, pos)
        if size < 12 or size % 4 or size > MAX_BLOCK:
            raise FormatError("a pcapng block at %d has a wrong length (%d); the file may be damaged"
                              % (self._base + pos, size))
        if len(buf) - pos < size:
            return None
        body = pos + 8
        end = pos + size - 4
        packet = None
        if kind == IDB:
            self._interface(buf, body, end)
        elif kind == EPB and end - body >= 20:
            iface, hi, lo, caplen, length = struct.unpack_from(e + "IIIII", buf, body)
            packet = self._packet(buf, body + 20, min(caplen, end - body - 20), length, iface, hi << 32 | lo)
        elif kind == OPB and end - body >= 20:
            iface, _, hi, lo, caplen, length = struct.unpack_from(e + "HHIIII", buf, body)
            packet = self._packet(buf, body + 20, min(caplen, end - body - 20), length, iface, hi << 32 | lo)
        elif kind == SPB and end - body >= 4:
            length = struct.unpack_from(e + "I", buf, body)[0]
            caplen = min(length, end - body - 4)
            if self._interfaces and self._interfaces[0][1]:
                caplen = min(caplen, self._interfaces[0][1])
            packet = self._packet(buf, body + 4, caplen, length, 0, None)
        return pos + size, packet

    def _interface(self, buf, pos, end):
        e = self._endian
        linktype, _, snaplen = struct.unpack_from(e + "HHI", buf, pos)
        resol, offset = 6, 0
        p = pos + 8
        while p + 4 <= end:
            code, n = struct.unpack_from(e + "HH", buf, p)
            if code == 0:
                break
            if code == 9 and n >= 1:            # if_tsresol
                resol = buf[p + 4]
            elif code == 14 and n >= 8:         # if_tsoffset
                offset = struct.unpack_from(e + "q", buf, p + 4)[0]
            p += 4 + (n + 3) // 4 * 4
        if resol & 0x80:
            def to_ns(t, n=resol & 0x7F):
                return (t * 1000000000) >> n
            digits = 9
        else:
            def to_ns(t, n=resol):
                return t * 10 ** (9 - n) if n <= 9 else t // 10 ** (n - 9)
            digits = min(resol, 9)
        self.precision = max(self.precision, digits)
        self._interfaces.append((linktype, snaplen, to_ns, offset * 1000000000))

    def _packet(self, buf, pos, caplen, length, iface, ts):
        if iface >= len(self._interfaces):
            raise FormatError("a packet at %d names interface %d, which is not described"
                              % (self._base + pos, iface))
        linktype, _, to_ns, offset = self._interfaces[iface]
        if ts is None:
            t = self._time
        else:
            t = self._time = to_ns(ts) + offset
        return Packet(self._base + pos, t, length, linktype, bytes(buf[pos:pos + caplen]))


def read(path):
    """ファイルのパケットを全て(試しやテスト用)。"""
    r = Reader()
    with open(path, "rb") as f:
        r.feed(f.read())
    return r.packets()
