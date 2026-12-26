"""画面(tuitkinterか、標準のtkinter)。

上からパケットの一覧、選んだパケットの項目の木、16進のダンプの3段。読み解きはbackend(tshark.pyか
builtin.pyのBackend)に任せる。
"""

import importlib
import os

from .model import COLUMNS

# 一覧の行の色。Wiresharkの既定の色分けに近いもの(プロトコルの列で決める)
ROW_COLORS = {
    "TCP": "#e7e6ff", "HTTP": "#e4ffc7", "HTTP2": "#e4ffc7", "UDP": "#daeeff", "DNS": "#daeeff",
    "MDNS": "#daeeff", "DHCP": "#daeeff", "NTP": "#daeeff", "QUIC": "#daeeff", "ARP": "#faf0d7",
    "ICMP": "#fce0ff", "ICMPv6": "#fce0ff", "TLSv1.2": "#e7e6ff", "TLSv1.3": "#e7e6ff", "TLS": "#e7e6ff",
    "SSH": "#e7e6ff",
}

# 列の幅(文字数)。Infoは残りを使う
WIDTHS = {"No.": 6, "Time": 11, "Source": 18, "Destination": 18, "Protocol": 9, "Length": 7, "Info": 40}

HEX_START = 6                  # 16進のダンプで、最初のバイトの桁("0000  "の後)
ASCII_START = HEX_START + 16 * 3 + 2


def hexdump(data):
    """Wiresharkと同じ形の16進のダンプ。1行16バイト。"""
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexes = " ".join("%02x" % b for b in chunk[:8])
        if len(chunk) > 8:
            hexes += "  " + " ".join("%02x" % b for b in chunk[8:])
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append("%04x  %-49s %s" % (off, hexes, text))
    return "\n".join(lines)


def byte_ranges(pos, size, length):
    """パケットのpos..pos+sizeのバイトを、ダンプの中の(行, 桁の始め, 桁の終わり)にする。16進と文字の両方。"""
    out = []
    end = min(pos + size, length)
    i = pos
    while i < end:
        line = i // 16
        last = min(end, (line + 1) * 16)
        a, b = i % 16, (last - 1) % 16
        hx0 = HEX_START + a * 3 + (1 if a >= 8 else 0)
        hx1 = HEX_START + b * 3 + (1 if b >= 8 else 0) + 2
        out.append((line + 1, hx0, hx1))
        out.append((line + 1, ASCII_START + a, ASCII_START + b + 1))
        i = last
    return out


class App:
    def __init__(self, tk, path, backend, display_filter="", follow=False):
        self.tk = tk
        self.ttk = importlib.import_module(tk.__name__ + ".ttk")
        self.backend = backend
        self.path = None
        self.follow = follow
        self.listing = None
        self.pending = None          # 項目の木を取りに行っているもの(backendのDetail)
        self.wanted = None           # いま選んでいるパケットの番号
        self.nodes = {}              # 項目の木のitem -> Node
        self.data = b""
        self.count = 0
        self.root = root = tk.Tk()
        self.terminal = root.tk.call("tk", "windowingsystem") == "tui"
        self.unit = 1 if self.terminal else 8
        root.title("pcapterm")
        if self.terminal:
            root.state("zoomed")       # 端末いっぱいに出す
        else:
            root.geometry("1100x760")
        self.filter = tk.StringVar(value=display_filter)
        self.status = tk.StringVar()
        self._build()
        if path:
            self.open(path)
        else:
            self.status.set("Open a capture file with File > Open (Ctrl+O)")

    # ------------------------------------------------------------ 画面を作る

    def _build(self):
        tk, ttk, root, u = self.tk, self.ttk, self.root, self.unit
        menu = tk.Menu(root)
        file = tk.Menu(menu, tearoff=0)
        file.add_command(label="Open...", accelerator="Ctrl+O", command=self.ask_open)
        file.add_command(label="Reload", accelerator="F5", command=self.reload)
        file.add_checkbutton(label="Follow the file", command=self.toggle_follow)
        file.add_separator()
        file.add_command(label="Quit", accelerator="Ctrl+Q", command=root.destroy)
        menu.add_cascade(label="File", menu=file, underline=0)
        go = tk.Menu(menu, tearoff=0)
        go.add_command(label="First packet", accelerator="Home", command=lambda: self.go(0))
        go.add_command(label="Last packet", accelerator="End", command=lambda: self.go(-1))
        go.add_command(label="Filter", accelerator="/", command=self.focus_filter)
        menu.add_cascade(label="Go", menu=go, underline=0)
        root.configure(menu=menu)
        self.file_menu = file

        bar = ttk.Frame(root)
        bar.pack(side="top", fill="x")
        ttk.Label(bar, text="Filter:").pack(side="left")
        self.entry = ttk.Entry(bar, textvariable=self.filter)
        self.entry.pack(side="left", fill="x", expand=True, padx=u)
        ttk.Button(bar, text="Apply", command=self.apply_filter).pack(side="left")
        ttk.Button(bar, text="Clear", command=self.clear_filter).pack(side="left")
        self.entry.bind("<Return>", lambda e: self.apply_filter())
        self.entry.bind("<Escape>", lambda e: self.clear_filter())

        ttk.Label(root, textvariable=self.status, anchor="w").pack(side="bottom", fill="x")

        panes = ttk.Panedwindow(root, orient="vertical")
        panes.pack(fill="both", expand=True)
        self.panes = panes

        top = ttk.Frame(panes)
        names = COLUMNS
        self.list = ttk.Treeview(top, columns=names, show="headings", selectmode="browse")
        for name in names:
            self.list.heading(name, text=name, anchor="w")
            self.list.column(name, width=WIDTHS[name] * u, stretch=name == "Info", anchor="w")
        for proto, color in ROW_COLORS.items():
            self.list.tag_configure(proto, background=color, foreground="black")
        self._scrolled(top, self.list)
        self.list.bind("<<TreeviewSelect>>", self.selected)

        mid = ttk.Frame(panes)
        self.tree = ttk.Treeview(mid, show="tree", selectmode="browse")
        self._scrolled(mid, self.tree)
        self.tree.bind("<<TreeviewSelect>>", self.field_selected)

        low = ttk.Frame(panes)
        self.hex = tk.Text(low, height=8, wrap="none", font="TkFixedFont")
        self.hex.tag_configure("field", background="#4060a0", foreground="white")
        self._scrolled(low, self.hex)
        self.hex.configure(state="disabled")

        panes.add(top, weight=3)
        panes.add(mid, weight=2)
        panes.add(low, weight=1)

        root.bind("<Control-o>", lambda e: self.ask_open())
        root.bind("<Control-q>", lambda e: root.destroy())
        root.bind("<F5>", lambda e: self.reload())
        for w in (self.list, self.tree, self.hex):
            w.bind("<slash>", lambda e: self.focus_filter())
        self.list.bind("<Home>", lambda e: self.go(0))
        self.list.bind("<End>", lambda e: self.go(-1))
        self.list.focus_set()

    def _scrolled(self, frame, widget):
        bar = self.ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        widget.pack(side="left", fill="both", expand=True)

    def run(self):
        self.root.mainloop()

    # ------------------------------------------------------------ 開く、読む

    def ask_open(self):
        fd = importlib.import_module(self.tk.__name__ + ".filedialog")
        path = fd.askopenfilename(parent=self.root, title="Open a capture file",
                                  filetypes=[("Capture files", "*.pcap *.pcapng *.cap"), ("All files", "*")])
        if path:
            self.open(path)

    def open(self, path):
        self.path = path
        self.root.title("pcapterm - %s" % os.path.basename(path))
        self.reload()

    def reload(self):
        if not self.path:
            return
        if self.listing:
            self.listing.stop()
        self.list.delete(*self.list.get_children())
        self._clear_detail()
        self.count = 0
        self.wanted = None
        self.time_width = WIDTHS["Time"]
        self.list.column("Time", width=self.time_width * self.unit)
        self.listing = self.backend.listing(self.path, self.filter.get().strip(), follow=self.follow)
        self.status.set("Reading %s..." % self.path)
        self._pump(self.listing)

    def _pump(self, listing):
        if listing is not self.listing:
            return                   # 読み直した。古いものは捨てる
        rows = listing.take()
        if rows:
            at_end = self._at_end()
            for values in rows:
                self.list.insert("", "end", iid=values[0], values=values, tags=(values[4],))
            self.count += len(rows)
            self._fit_time(rows)
            if self.follow and at_end:
                self.list.see(self.list.get_children()[-1])
        if listing.error:
            self.status.set("%s: %s" % (self.backend.name, listing.error.splitlines()[-1]))
        elif listing.done and not rows:
            self._show_count("")
            return
        else:
            self._show_count("following" if self.follow else "reading")
        self.root.after(100 if self.follow and not rows else 20, self._pump, listing)

    def _fit_time(self, rows):
        """Timeの列を、時刻の文が収まる幅にする(ナノ秒のファイルや、長いキャプチャでは長くなる)。"""
        width = max(len(r[1]) for r in rows) + 1
        if width > self.time_width:
            self.time_width = width
            self.list.column("Time", width=width * self.unit)

    def _at_end(self):
        """一覧の最後の行が見えているか(追っているときは、そのとき最後へ送る)。"""
        try:
            return self.list.yview()[1] >= 0.999
        except self.tk.TclError:
            return True

    def _show_count(self, state):
        f = self.filter.get().strip()
        parts = ["%d packets%s" % (self.count, " (filter: %s)" % f if f else "")]
        if state:
            parts.append(state)
        parts.append("[%s]" % self.backend.name)       # どちらで読み解いているか
        parts.append(self.path)
        self.status.set("  ".join(parts))

    def toggle_follow(self):
        self.follow = not self.follow
        self.reload()

    def apply_filter(self):
        self.reload()
        self.list.focus_set()

    def clear_filter(self):
        self.filter.set("")
        self.apply_filter()

    def focus_filter(self):
        self.entry.focus_set()
        self.entry.select_range(0, "end")
        return "break"

    def go(self, index):
        items = self.list.get_children()
        if items:
            item = items[index]
            self.list.selection_set(item)
            self.list.focus(item)
            self.list.see(item)
        return "break"

    # ------------------------------------------------------------ 選んだパケット

    def selected(self, event=None):
        sel = self.list.selection()
        if not sel or not self.path:
            return
        number = int(sel[0])
        if number == self.wanted:
            return
        self.wanted = number
        if self.pending is None:
            self._fetch()

    def _fetch(self):
        self.pending = self.backend.detail(self.path, self.wanted)
        self._wait(self.pending)

    def _wait(self, job):
        if not job.done:
            self.root.after(20, self._wait, job)
            return
        self.pending = None
        if job.number != self.wanted:
            if self.wanted is not None:
                self._fetch()        # 待っている間に別のパケットを選んだ
            return
        if job.error:
            self._clear_detail()
            self.status.set("%s: %s" % (self.backend.name, job.error.splitlines()[-1]))
            return
        self._show_detail(*job.result)

    def _clear_detail(self):
        self.tree.delete(*self.tree.get_children())
        self.nodes = {}
        self.data = b""
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.configure(state="disabled")

    def _show_detail(self, tree, data):
        self._clear_detail()

        def add(parent, nodes):
            for n in nodes:
                item = self.tree.insert(parent, "end", text=n.text)
                self.nodes[item] = n
                add(item, n.children)

        add("", tree)
        self.data = data
        self.hex.configure(state="normal")
        self.hex.insert("1.0", hexdump(data))
        self.hex.configure(state="disabled")

    def field_selected(self, event=None):
        self.hex.tag_remove("field", "1.0", "end")
        sel = self.tree.selection()
        node = self.nodes.get(sel[0]) if sel else None
        if not node or node.pos is None or not node.size:
            return
        first = None
        for line, c0, c1 in byte_ranges(node.pos, node.size, len(self.data)):
            self.hex.tag_add("field", "%d.%d" % (line, c0), "%d.%d" % (line, c1))
            first = first or "%d.%d" % (line, c0)
        if first:
            self.hex.see(first)
