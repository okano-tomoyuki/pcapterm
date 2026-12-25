"""pcaptermのテスト。

tsharkが無ければ飛ばす。画面のテストはtuitkinter.testing(画面を使わないheadless)で行う。tuitkinterは、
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
from pcapterm import app as appmod       # noqa: E402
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
        # 書いている途中のファイルを追う。後から足したパケットも一覧に届く
        path = os.path.join(self.dir.name, "growing.pcap")
        frames = make_sample.packets()
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, frame in frames[:3]:
                f.write(struct.pack("<IIII", int(t), 0, len(frame), len(frame)) + frame)
        l = ts.Listing(TSHARK, path, follow=True, interval=0.05)
        try:
            got = []
            wait(lambda: got.extend(l.take()) or len(got) >= 3)
            with open(path, "ab") as f:
                for t, frame in frames[3:6]:
                    f.write(struct.pack("<IIII", int(t), 0, len(frame), len(frame)) + frame)
            wait(lambda: got.extend(l.take()) or len(got) >= 6)
            self.assertEqual([r[0] for r in got], ["1", "2", "3", "4", "5", "6"])
        finally:
            l.stop()


@unittest.skipUnless(TSHARK and testing, "tshark or tuitkinter is not available")
class Screen(Sample, unittest.TestCase):
    def start(self, **kw):
        import tuitkinter
        return appmod.App(tuitkinter, self.path, TSHARK, **kw)

    def test_list_and_detail(self):
        with testing.Screen(120, 40) as screen:
            app = self.start()
            screen.wait_for("15 packets", timeout=10)
            self.assertIn("Standard query 0x1234 A example.com", screen.text())
            # 8番目(HTTPのGET)を選ぶと、項目の木とダンプが出る
            app.list.focus_set()
            app.go(7)
            screen.wait_for("Hypertext Transfer Protocol", timeout=10)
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
            screen.wait_for("tshark:", timeout=10)


if __name__ == "__main__":
    unittest.main()
