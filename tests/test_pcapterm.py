"""pcaptermのテスト。

tsharkを使うものは、tsharkが無ければ飛ばす。内蔵の読み解きは、tsharkの出力と突き合わせる(tsharkがあるとき)。
画面のテストはtuitkinter.testing(画面を使わないheadless)で行う。tuitkinterは、
インストールされたものか、隣のtuitkのbuild/python(PCAPTERM_TUITK_PYTHONで変えられる)を使う。

    python3 -m unittest discover tests
"""
import os
import struct
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
TUITK = os.environ.get("PCAPTERM_TUITK_PYTHON", os.path.join(os.path.dirname(ROOT), "tuitk", "build", "python"))
if os.path.isdir(os.path.join(TUITK, "tuitkinter")):
    sys.path.append(TUITK)

import make_sample                       # noqa: E402
from pcapterm import __main__ as cli     # noqa: E402
from pcapterm import app as appmod       # noqa: E402
from pcapterm import builtin             # noqa: E402
from pcapterm import tshark as ts        # noqa: E402

TSHARK = ts.find()
try:
    from tuitkinter import testing
except ImportError:
    testing = None


def wait(cond, timeout=10):
    end = time.time() + timeout
    while not cond():
        if time.time() > end:
            raise AssertionError("timed out")
        time.sleep(0.02)


class Sample:
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.path = os.path.join(cls.dir.name, "sample.pcap")
        make_sample.write(cls.path)
        # 内蔵の読み解きを試す、ほかの形(pcapng、Linux cooked capture、VLAN、IPv6など)
        cls.files = {"sample.pcap": cls.path}
        for name, write in (
                ("other.pcapng", lambda p: make_sample.write_pcapng(p, make_sample.other_packets())),
                ("sll.pcap", lambda p: make_sample.write(p, make_sample.cooked(make_sample.packets(), 1), 113)),
                ("sll2.pcapng", lambda p: make_sample.write_pcapng(
                    p, make_sample.cooked(make_sample.other_packets(), 2), 276))):
            cls.files[name] = os.path.join(cls.dir.name, name)
            write(cls.files[name])

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()


class HexDump(unittest.TestCase):
    """tsharkを使わない部分"""

    def test_hexdump(self):
        text = appmod.hexdump(bytes(range(20)))
        self.assertEqual(text.splitlines(), [
            "0000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  ................",
            "0010  10 11 12 13                                       ....",
        ])

    def test_byte_ranges(self):
        # 6バイト目から12バイト(次の行にかかる)。16進と文字の両方
        line = appmod.hexdump(bytes(range(32))).splitlines()[0]
        ranges = appmod.byte_ranges(6, 12, 32)
        self.assertEqual(ranges[0][0], 1)
        self.assertEqual(line[ranges[0][1]:ranges[0][2]], "06 07  08 09 0a 0b 0c 0d 0e 0f")
        self.assertEqual(ranges[2], (2, appmod.HEX_START, appmod.HEX_START + 5))
        self.assertEqual(ranges[3], (2, appmod.ASCII_START, appmod.ASCII_START + 2))


@unittest.skipUnless(TSHARK, "tshark is not installed")
class Tshark(Sample, unittest.TestCase):
    def listing(self, *args, **kw):
        l = ts.Listing(TSHARK, self.path, *args, **kw)
        wait(lambda: l.done)
        return l, l.take()

    def test_list(self):
        l, rows = self.listing()
        self.assertIsNone(l.error)
        self.assertEqual(len(rows), 15)
        self.assertEqual(rows[2][:6], ["3", "0.010300", "192.168.0.10", "192.168.0.1", "DNS", "71"])
        self.assertEqual(rows[7][4], "HTTP")

    def test_filter(self):
        l, rows = self.listing("icmp.type == 8")
        self.assertEqual([r[0] for r in rows], ["10", "12", "14"])
        l, rows = self.listing("tcp.port ==")
        self.assertEqual(rows, [])
        self.assertIn("filter expression", l.error)

    def test_detail(self):
        tree, data = ts.detail(TSHARK, self.path, 8)
        self.assertEqual(len(data), 120)
        self.assertEqual([n.name for n in tree], ["frame", "eth", "ip", "tcp", "http"])
        ip = tree[2]
        src = next(n for n in ip.children if n.name == "ip.src")
        self.assertEqual((src.text, src.pos, src.size), ("Source Address: 192.168.0.10", 26, 4))
        self.assertEqual(data[26:30], bytes([192, 168, 0, 10]))

    def test_follow(self):
        follow(self, ts.Backend(TSHARK), os.path.join(self.dir.name, "growing.pcap"))


def follow(test, backend, path):
    """書いている途中のファイルを追う。後から足したパケットも一覧に届く。"""
    frames = make_sample.packets()

    def record(t, frame):
        return struct.pack("<IIII", int(t), 0, len(frame), len(frame)) + frame

    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, frame in frames[:3]:
            f.write(record(t, frame))
    l = backend.listing(path, follow=True, interval=0.05)
    try:
        got = []
        wait(lambda: got.extend(l.take()) or len(got) >= 3)
        with open(path, "ab") as f:
            for t, frame in frames[3:5]:
                f.write(record(t, frame))
            half = record(*frames[5])
            f.write(half[:20])            # 途中まで書いたパケット
            f.flush()
            time.sleep(0.2)
            f.write(half[20:])
        wait(lambda: got.extend(l.take()) or len(got) >= 6)
        test.assertEqual([r[0] for r in got], ["1", "2", "3", "4", "5", "6"])
        test.assertIsNone(l.error)
    finally:
        l.stop()


class Builtin(Sample, unittest.TestCase):
    """内蔵の読み解き(tsharkは要らない)"""

    def listing(self, path=None, display_filter=""):
        l = builtin.Listing(path or self.path, display_filter)
        wait(lambda: l.done)
        return l, l.take()

    def test_list(self):
        l, rows = self.listing()
        self.assertIsNone(l.error)
        self.assertEqual(len(rows), 15)
        self.assertEqual(rows[2], ["3", "0.010300", "192.168.0.10", "192.168.0.1", "DNS", "71",
                                   "Standard query 0x1234 A example.com"])
        self.assertEqual(rows[0][6], "Who has 192.168.0.1? Tell 192.168.0.10")
        self.assertEqual(rows[4][6], "50000 → 80 [SYN] Seq=1000 Win=64240 Len=0")
        self.assertEqual(rows[9][6], "Echo (ping) request  id=0x0007, seq=1/256, ttl=64")

    def test_other_formats(self):
        _, rows = self.listing(self.files["other.pcapng"])
        self.assertEqual([r[4] for r in rows], ["DNS", "DNS", "ICMPv6", "TCP", "UDP", "ICMP", "IPv4"])
        self.assertEqual(rows[1][:2], ["2", "0.000123456"])        # ナノ秒
        self.assertEqual(rows[1][2:4], ["2001:db8::1", "2001:db8::10"])
        self.assertEqual(rows[1][6], "Standard query response 0x5678 AAAA example.com AAAA 2001:db8::1")
        self.assertEqual(rows[2][6], "Neighbor Solicitation for 2001:db8::1 from 02:00:00:00:00:01")
        self.assertEqual(rows[3][6], "50443 → 443 [SYN] Seq=123456789 Win=65535 Len=0 MSS=1440 WS=128 SACK_PERM")
        self.assertEqual(rows[5][6], "Destination unreachable (Port unreachable)")
        self.assertTrue(rows[6][6].startswith("Fragmented IP protocol (proto=UDP 17, off=0, ID=4242)"))
        for name in ("sll.pcap", "sll2.pcapng"):
            _, rows = self.listing(self.files[name])
            self.assertEqual(rows[0][2:5], ["02:00:00:00:00:01", "", "ARP"] if name == "sll.pcap"
                             else ["192.168.0.10", "192.168.0.1", "DNS"])

    def test_detail(self):
        tree, data = builtin.detail(self.path, 8)
        self.assertEqual(len(data), 120)
        self.assertEqual([n.name for n in tree], ["frame", "eth", "ip", "tcp", "data"])
        src = next(n for n in tree[2].children if n.name == "ip.src")
        self.assertEqual((src.text, src.pos, src.size), ("Source Address: 192.168.0.10", 26, 4))
        # 一覧を読んだ後は、覚えた位置から読む
        l, _ = self.listing()
        tree2, data2 = builtin.detail(self.path, 8, l.index)
        self.assertEqual(data2, data)
        self.assertEqual([n.text for n in tree2], [n.text for n in tree])
        # ICMPのエラーには、元のパケットの頭が入る
        tree, _ = builtin.detail(self.files["other.pcapng"], 6)
        inner = [n.name for n in tree[3].children if n.name in ("ip", "udp")]
        self.assertEqual(inner, ["ip", "udp"])

    def test_filter(self):
        _, rows = self.listing(display_filter="icmp.type == 8")
        self.assertEqual([r[0] for r in rows], ["10", "12", "14"])
        _, rows = self.listing(display_filter="ip.addr == 203.0.113.0/24 and not icmp")
        self.assertEqual([r[0] for r in rows], ["5", "6", "7", "8", "9"])
        for bad, message in (("tcp.port ==", "expected a value"), ("foo", "neither a field nor a protocol"),
                             ("(tcp", "expected ')'"), ("ip.addr == 1.2.3", "not a valid IPv4 address")):
            l, rows = self.listing(display_filter=bad)
            self.assertEqual(rows, [])
            self.assertIn(message, l.error)

    def test_follow(self):
        follow(self, builtin.Backend(), os.path.join(self.dir.name, "growing-builtin.pcap"))

    def test_broken_files(self):
        path = os.path.join(self.dir.name, "broken.pcap")
        with open(self.path, "rb") as f:
            whole = f.read()
        with open(path, "wb") as f:
            f.write(whole[:-10])
        l, rows = self.listing(path)
        self.assertEqual(len(rows), 14)
        self.assertIn("cut short", l.error)
        with open(path, "wb") as f:
            f.write(b"this is not a capture file")
        l, rows = self.listing(path)
        self.assertIn("not a pcap or pcapng file", l.error)

    def test_backend_choice(self):
        self.assertEqual(cli.backend("builtin").name, "builtin")
        old = dict(os.environ)
        try:
            os.environ.pop("PCAPTERM_TSHARK", None)
            os.environ["PATH"] = self.dir.name          # tsharkの無いPATH
            if sys.platform != "win32":
                self.assertEqual(cli.backend("auto").name, "builtin")
                with self.assertRaises(SystemExit):
                    cli.backend("tshark")
            os.environ["PCAPTERM_TSHARK"] = "/somewhere/tshark"
            self.assertEqual(cli.backend("auto").name, "tshark")
        finally:
            os.environ.clear()
            os.environ.update(old)


# 内蔵の読み解きとtsharkで、同じ結果になるはずの絞り込み
FILTERS = [
    "tcp", "udp", "arp", "dns", "icmp", "ip", "ipv6", "icmpv6", "vlan", "sll", "not arp", "!tcp && !udp",
    "tcp.port == 80", "tcp.port eq 443", "udp.port == 53", "ip.addr == 192.168.0.1", "ip.addr != 192.168.0.1",
    "ip.src == 192.168.0.0/24", "ip.src != 192.168.0.0/24", "ip.dst == 203.0.113.0/24 and icmp",
    "ipv6.addr == 2001:db8::1", "ipv6.src == 2001:db8::/32", "eth.src == 02:00:00:00:00:01",
    "eth.dst == ff:ff:ff:ff:ff:ff", "eth.addr == 02-00-00-00-00-02", "frame.len > 100", "frame.len <= 54",
    "frame.number in {1, 3, 5..7}", "icmp.type == 8", "icmp.type == 3 && icmp.code == 3", "tcp.flags.syn == 1",
    "tcp.flags.syn == 1 and tcp.flags.ack == 0", "tcp.flags.ack == True", "tcp.len > 0",
    'dns.qry.name == "example.com"', 'dns.qry.name contains "example"', 'dns.qry.name matches "^EXAMPLE"',
    'dns.qry.name != "x"', "dns.flags.response == 1", "dns.qry.type == 28", "dns.a == 203.0.113.10",
    "dns.aaaa == 2001:db8::1", "arp.opcode == 1", "arp.src.proto_ipv4 == 192.168.0.1", "ip.ttl == 64",
    "ip.flags.mf == 1", "ip.flags.df == 1", "(udp or icmp) and not dns", "udp.length > 20 || arp",
    "ip.proto == 17", "ipv6.nxt == 58", "vlan.id == 100", "icmpv6.type == 135", "tcp.srcport >= 50000",
    "frame.time_relative > 0.5", "ip.addr in {192.168.0.1, 203.0.113.10}", "ip.id == 0x4242",
    "udp.port in {9999, 53}", "ip.addr == 192.168.0.10 and not ip.dst == 192.168.0.1",
]

# 位置を突き合わせる項目
POSITIONS = """eth.dst eth.src eth.type vlan.id vlan.etype sll.pkttype sll.etype sll.src.eth arp.opcode arp.src.hw_mac
arp.src.proto_ipv4 arp.dst.proto_ipv4 ip.version ip.hdr_len ip.len ip.id ip.flags ip.flags.df ip.frag_offset ip.ttl
ip.proto ip.checksum ip.src ip.dst ipv6.tclass ipv6.plen ipv6.nxt ipv6.hlim ipv6.src ipv6.dst icmp.type icmp.code
icmp.ident icmp.seq icmpv6.type icmpv6.nd.ns.target_address tcp.srcport tcp.dstport tcp.seq_raw tcp.ack_raw
tcp.hdr_len tcp.flags tcp.flags.syn tcp.flags.ack tcp.window_size_value tcp.checksum udp.srcport udp.dstport
udp.length udp.checksum dns dns.id dns.flags dns.count.queries dns.qry.name dns.qry.type dns.resp.name dns.resp.ttl
dns.a dns.aaaa""".split()


@unittest.skipUnless(TSHARK, "tshark is not installed")
class Compare(Sample, unittest.TestCase):
    """内蔵の読み解きを、tsharkと突き合わせる"""

    @staticmethod
    def rows(backend, path, display_filter=""):
        l = backend.listing(path, display_filter)
        wait(lambda: l.done)
        return l.error, l.take()

    def test_columns(self):
        for name, path in self.files.items():
            _, want = self.rows(ts.Backend(TSHARK), path)
            _, got = self.rows(builtin.Backend(), path)
            self.assertEqual(len(got), len(want), name)
            for w, g in zip(want, got):
                # TCPの上(HTTP)は読まない。TCPのSeqは生の値。ICMPの応答の"(request in N)"は無い
                proto = "TCP" if w[4] == "HTTP" else w[4]
                self.assertEqual(g[:6], w[:4] + [proto, w[5]], (name, w))
                if proto not in ("TCP",):
                    self.assertEqual(g[6], w[6].split(" (request in")[0], (name, w))

    def test_positions(self):
        def walk(nodes, out):
            for n in nodes:
                if n.name in POSITIONS:
                    out.setdefault(n.name, []).append((n.pos, n.size))
                walk(n.children, out)
            return out

        checked = set()
        for name, path in self.files.items():
            _, rows = self.rows(builtin.Backend(), path)
            for number in range(1, len(rows) + 1):
                want = walk(ts.detail(TSHARK, path, number)[0], {})
                got = walk(builtin.detail(path, number)[0], {})
                self.assertEqual(got, want, (name, number))
                checked.update(got)
        self.assertEqual(sorted(set(POSITIONS) - checked), [])

    def test_filters(self):
        for name, path in self.files.items():
            for f in FILTERS:
                want_error, want = self.rows(ts.Backend(TSHARK), path, f)
                got_error, got = self.rows(builtin.Backend(), path, f)
                self.assertIsNone(want_error, f)
                self.assertIsNone(got_error, f)
                self.assertEqual([r[0] for r in got], [r[0] for r in want], (name, f))


class ScreenTests(Sample):
    def start(self, **kw):
        import tuitkinter
        self.backend = self.make_backend()
        return appmod.App(tuitkinter, self.path, self.backend, **kw)

    def test_list_and_detail(self):
        with testing.Screen(120, 40) as screen:
            app = self.start()
            screen.wait_for("15 packets", timeout=10)
            self.assertIn("Standard query 0x1234 A example.com", screen.text())
            # 8番目(HTTPのGET)を選ぶと、項目の木とダンプが出る
            app.list.focus_set()
            app.go(7)
            screen.wait_for(self.top_layer, timeout=10)
            screen.wait_for("0030  fa f0 6f 08 00 00 47 45  54 20 2f 20 48 54 54 50", timeout=10)
            # 項目を開いて選ぶと、ダンプのそのバイトに色が付く
            ip = next(i for i, n in app.nodes.items() if n.name == "ip")
            src = next(i for i in app.tree.get_children(ip) if app.nodes[i].name == "ip.src")
            app.tree.item(ip, open=True)
            app.tree.selection_set(src)
            screen.update()
            ranges = app.hex.tag_ranges("field")
            self.assertEqual(app.hex.get(ranges[0], ranges[1]), "c0 a8 00 0a")
            self.assertEqual(app.hex.get(ranges[2], ranges[3]), "....")

    def test_filter(self):
        with testing.Screen(120, 40) as screen:
            app = self.start()
            screen.wait_for("15 packets", timeout=10)
            app.focus_filter()
            screen.type("dns\n")
            screen.wait_for("2 packets (filter: dns)", timeout=10)
            self.assertEqual(app.list.get_children(), ("3", "4"))
            app.focus_filter()
            screen.type("tcp.port ==\n")
            screen.wait_for("%s:" % self.backend.name, timeout=10)


@unittest.skipUnless(TSHARK and testing, "tshark or tuitkinter is not available")
class Screen(ScreenTests, unittest.TestCase):
    top_layer = "Hypertext Transfer Protocol"

    def make_backend(self):
        return ts.Backend(TSHARK)


@unittest.skipUnless(testing, "tuitkinter is not available")
class ScreenBuiltin(ScreenTests, unittest.TestCase):
    top_layer = "Data (66 bytes)"

    def make_backend(self):
        return builtin.Backend()


if __name__ == "__main__":
    unittest.main()
