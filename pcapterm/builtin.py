"""内蔵の読み解き(tsharkの無いところ用)。tshark.pyと同じ形のListingとDetailを持つ。

ファイルは別のスレッドで読む。一覧を読みながら、各パケットのファイルの中の位置を覚えておき(Index)、
選んだパケットはその位置から読み直して、細かく読み解く。
"""

import queue
import threading
import time
from array import array

from . import dfilter
from . import dissect as ds
from . import pcapfile


class Index:
    """パケットの番号(1から) -> ファイルの中の位置など。"""

    def __init__(self):
        self.offset = array("q")
        self.caplen = array("I")
        self.length = array("I")
        self.time = array("q")
        self.linktype = array("H")
        self.first = None          # 最初のパケットの時刻
        self.precision = 6

    def add(self, p):
        if self.first is None:
            self.first = p.time
        self.offset.append(p.offset)
        self.caplen.append(p.caplen)
        self.length.append(p.length)
        self.time.append(p.time)
        self.linktype.append(p.linktype)

    def __len__(self):
        return len(self.offset)

    def read(self, f, number):
        i = number - 1
        f.seek(self.offset[i])
        data = f.read(self.caplen[i])
        if len(data) != self.caplen[i]:
            raise pcapfile.FormatError("packet %d could not be read again" % number)
        return pcapfile.Packet(self.offset[i], self.time[i], self.length[i], self.linktype[i], data)


def row(d, number, packet, first, precision):
    return [str(number), ds.time_text(packet.time - first, precision), d.src, d.dst, d.protocol,
            str(packet.length), d.info]


class Listing:
    """一覧を別のスレッドで読む。take()で、届いた分の行を取り出す。followが真なら、ファイルが伸びるのを追う。"""

    def __init__(self, path, display_filter="", follow=False, interval=0.2):
        self.path = path
        self.rows = queue.Queue()
        self.error = None
        self.done = False
        self.index = Index()
        self._stop = threading.Event()
        self._interval = interval
        try:
            self._match = dfilter.compile(display_filter)
        except dfilter.FilterError as e:
            self.error = "filter: %s" % e
            self.done = True
            return
        self._follow = follow
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            with open(self.path, "rb") as f:
                self._loop(f)
        except (OSError, pcapfile.FormatError) as e:
            self.error = str(e)
        self.done = True

    def _loop(self, f):
        reader = pcapfile.Reader()
        index = self.index
        match = self._match
        while not self._stop.is_set():
            chunk = f.read(1 << 16)
            if not chunk:
                if self._follow:
                    time.sleep(self._interval)
                    continue
                break
            reader.feed(chunk)
            for p in reader.packets():
                index.add(p)
                index.precision = reader.precision
                number = len(index)
                d = ds.dissect(p, number, index.first)
                if match(d):
                    self.rows.put(row(d, number, p, index.first, reader.precision))
        if self._stop.is_set():
            return
        if reader.format is None:
            raise pcapfile.FormatError("not a pcap or pcapng file" if reader.pending else "the file is empty")
        if reader.pending:
            raise pcapfile.FormatError("the file appears to have been cut short in the middle of a packet")

    def take(self, limit=2000):
        out = []
        try:
            while len(out) < limit:
                out.append(self.rows.get_nowait())
        except queue.Empty:
            pass
        return out

    def stop(self):
        self._stop.set()


def detail(path, number, index=None):
    """number番目のパケットの(項目の木, バイト列)。indexが無ければ、ファイルを頭から読む。"""
    with open(path, "rb") as f:
        if index is not None and number <= len(index):
            packet = index.read(f, number)
            first, precision = index.first, index.precision
        else:
            reader = pcapfile.Reader()
            packet = first = None
            seen = 0
            while packet is None:
                chunk = f.read(1 << 20)
                if not chunk:
                    raise pcapfile.FormatError("packet %d not found" % number)
                reader.feed(chunk)
                for p in reader.packets():
                    if first is None:
                        first = p.time
                    seen += 1
                    if seen == number:
                        packet = p
                        break
            precision = reader.precision
    d = ds.dissect(packet, number, first, precision, tree=True)
    return d.layers, packet.data


class Detail:
    """detail()を別のスレッドで動かす。終わればresultかerrorが入る。"""

    def __init__(self, path, number, index=None):
        self.number = number
        self.result = None
        self.error = None
        self.done = False
        threading.Thread(target=self._run, args=(path, number, index), daemon=True).start()

    def _run(self, path, number, index):
        try:
            self.result = detail(path, number, index)
        except (OSError, pcapfile.FormatError) as e:
            self.error = str(e)
        self.done = True


class Backend:
    name = "builtin"

    def __init__(self):
        self._listing = None

    def listing(self, path, display_filter="", follow=False, interval=0.2):
        self._listing = Listing(path, display_filter, follow, interval)
        return self._listing

    def detail(self, path, number):
        l = self._listing
        index = l.index if l is not None and l.path == path else None
        return Detail(path, number, index)
