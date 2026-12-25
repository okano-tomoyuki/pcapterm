"""tsharkに読み解きを任せる。

一覧はfieldsの形で1行ずつ、選んだパケットの項目の木はPDML、バイト列はJSON(-x)で受け取る。
tsharkは別のスレッドで動かし、画面の側は結果を取り出して足すだけにする(画面を止めない)。
"""

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

# 一覧の列: (見出し, tsharkの項目)。Wiresharkの既定の列と同じ
COLUMNS = [
    ("No.", "frame.number"),
    ("Time", "_ws.col.Time"),
    ("Source", "_ws.col.Source"),
    ("Destination", "_ws.col.Destination"),
    ("Protocol", "_ws.col.Protocol"),
    ("Length", "_ws.col.Length"),
    ("Info", "_ws.col.Info"),
]

_HIDE_CONSOLE = getattr(subprocess, "CREATE_NO_WINDOW", 0)   # Windowsで、tsharkのコンソールの窓を出さない


class TsharkError(Exception):
    pass


def find():
    """tsharkの場所。PCAPTERM_TSHARK、PATH、Windowsの既定の場所の順に探す。無ければNone。"""
    env = os.environ.get("PCAPTERM_TSHARK")
    if env:
        return env
    path = shutil.which("tshark")
    if path:
        return path
    if sys.platform == "win32":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
            if base and os.path.exists(os.path.join(base, "Wireshark", "tshark.exe")):
                return os.path.join(base, "Wireshark", "tshark.exe")
    return None


def _run(args, stdin=None):
    return subprocess.Popen(args, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            creationflags=_HIDE_CONSOLE)


def _message(stderr):
    """tsharkのエラーの文から、要るところだけを取り出す。"""
    lines = [l.strip() for l in stderr.decode("utf-8", "replace").splitlines() if l.strip()]
    # 管理者で動かしたときの注意などは、エラーではない
    lines = [l for l in lines if not l.startswith("Running as user")]
    return "\n".join(lines) or "tshark failed"


def version(tshark):
    out = subprocess.run([tshark, "--version"], capture_output=True, creationflags=_HIDE_CONSOLE).stdout
    first = out.decode("utf-8", "replace").splitlines()[0] if out else ""
    return first.split("(")[0].replace("TShark", "").strip() or first


class Listing:
    """一覧を別のスレッドで読む。take()で、届いた分の行を取り出す。

    followが真なら、ファイルが伸びるのを追い、足された分をtsharkの標準入力に流し続ける
    (別のプロセスがtcpdump -Uやdumpcapで書いているファイル)。
    """

    def __init__(self, tshark, path, display_filter="", follow=False, interval=0.2):
        self.rows = queue.Queue()
        self.error = None
        self.done = False
        self._stop = threading.Event()
        self._interval = interval
        args = [tshark, "-r", "-" if follow else path, "-n", "-T", "fields", "-E", "separator=/t",
                "-E", "occurrence=f"]
        if follow:
            args.append("-l")
        if display_filter:
            args += ["-Y", display_filter]
        for _, field in COLUMNS:
            args += ["-e", field]
        self._proc = _run(args, stdin=subprocess.PIPE if follow else subprocess.DEVNULL)
        threading.Thread(target=self._read, daemon=True).start()
        if follow:
            threading.Thread(target=self._feed, args=(path,), daemon=True).start()

    def _feed(self, path):
        try:
            with open(path, "rb") as f:
                while not self._stop.is_set():
                    chunk = f.read(65536)
                    if chunk:
                        self._proc.stdin.write(chunk)
                        self._proc.stdin.flush()
                    else:
                        time.sleep(self._interval)
        except (OSError, ValueError):
            pass                 # tsharkが終わった(パイプが閉じた)か、止めた
        finally:
            try:
                self._proc.stdin.close()
            except OSError:
                pass

    def _read(self):
        for line in self._proc.stdout:
            values = line.decode("utf-8", "replace").rstrip("\r\n").split("\t", len(COLUMNS) - 1)
            values += [""] * (len(COLUMNS) - len(values))
            self.rows.put(values)
        code = self._proc.wait()
        if code != 0 and not self._stop.is_set():
            self.error = _message(self._proc.stderr.read())
        self.done = True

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
        try:
            self._proc.kill()
        except OSError:
            pass


class Node:
    """項目の木の1つ。textはWiresharkの詳細の欄と同じ文。pos、sizeはパケットの中のバイトの位置"""

    def __init__(self, text, pos=None, size=None, name=""):
        self.text = text
        self.pos = pos
        self.size = size
        self.name = name
        self.children = []

    def __repr__(self):
        return "Node(%r, %r, %r, %d children)" % (self.text, self.pos, self.size, len(self.children))


def _int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _node(elem):
    text = elem.get("showname") or elem.get("show") or elem.get("name") or ""
    node = Node(text, _int(elem.get("pos")), _int(elem.get("size")), elem.get("name", ""))
    for child in elem:
        if child.tag in ("field", "proto") and child.get("hide") != "yes":
            node.children.append(_node(child))
    return node


def parse_pdml(data):
    """PDMLの最初のパケットを、項目の木(Nodeのリスト)にする。"""
    root = ET.fromstring(data)
    packet = root.find("packet")
    if packet is None:
        return []
    return [_node(p) for p in packet if p.tag == "proto" and p.get("name") != "geninfo" and p.get("hide") != "yes"]


def detail(tshark, path, number):
    """number番目のパケットの(項目の木, バイト列)。"""
    base = [tshark, "-r", path, "-n", "-c", str(number), "-Y", "frame.number==%d" % number]
    pdml = _run(base + ["-T", "pdml"])
    raw = _run(base + ["-T", "json", "-x"])
    out, err = pdml.communicate()
    rout, rerr = raw.communicate()
    if not out.strip():
        raise TsharkError(_message(err) if pdml.returncode else "packet %d not found" % number)
    tree = parse_pdml(out)
    data = b""
    try:
        packets = json.loads(rout.decode("utf-8", "replace"))
        data = bytes.fromhex(packets[0]["_source"]["layers"]["frame_raw"][0])
    except (ValueError, LookupError, TypeError):
        pass
    return tree, data


class Detail:
    """detail()を別のスレッドで動かす。終わればresultかerrorが入る。"""

    def __init__(self, tshark, path, number):
        self.number = number
        self.result = None
        self.error = None
        self.done = False
        threading.Thread(target=self._run, args=(tshark, path, number), daemon=True).start()

    def _run(self, tshark, path, number):
        try:
            self.result = detail(tshark, path, number)
        except (TsharkError, OSError, ET.ParseError) as e:
            self.error = str(e)
        self.done = True

