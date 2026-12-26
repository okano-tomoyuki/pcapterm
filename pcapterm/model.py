"""読み解きの方法(tshark、内蔵)によらない、一覧の列と項目の木。"""

# 一覧の列の見出し。Wiresharkの既定の列と同じ
COLUMNS = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"]


class Node:
    """項目の木の1つ。textはWiresharkの詳細の欄と同じ文。pos、sizeはパケットの中のバイトの位置"""

    __slots__ = ("text", "pos", "size", "name", "children")

    def __init__(self, text, pos=None, size=None, name=""):
        self.text = text
        self.pos = pos
        self.size = size
        self.name = name
        self.children = []

    def __repr__(self):
        return "Node(%r, %r, %r, %d children)" % (self.text, self.pos, self.size, len(self.children))
