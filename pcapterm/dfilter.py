"""Wiresharkの表示フィルターの、よく使うところだけ(内蔵の読み解き用)。

    tcp                          プロトコルがあるか
    tcp.port == 80               比べる(== != < > <= >=、eq ne lt gt le ge)
    ip.addr == 10.0.0.0/8        アドレスの範囲
    dns.qry.name contains "example"、dns.qry.name matches "^www\\."
    tcp.port in {80, 443, 8000..8080}
    not arp and (udp or icmp)    組み合わせ(and or not、&& || !)、かっこ

1つのパケットに同じ項目がいくつもある(ip.addrは送り元と宛先の2つ)ときは、どれかが合えば真。ただしa != bは、
aがあって、そのどれもがbでないときに真(tshark 4と同じ。aの無いパケットは合わない)。
"""

import ipaddress
import re

from .dissect import FIELDS


class FilterError(Exception):
    pass


_TOKEN = re.compile(r"""\s*(?:(==|!=|<=|>=|&&|\|\||[<>!(){},])|("(?:[^"\\]|\\.)*")|([^\s()!=<>&|"{},]+))""")
_WORDS = {"eq": "==", "ne": "!=", "lt": "<", "gt": ">", "le": "<=", "ge": ">=", "and": "&&", "or": "||",
          "not": "!"}
_COMPARE = {"==", "!=", "<", ">", "<=", ">=", "contains", "matches", "in"}


def _tokens(text):
    out = []
    pos = 0
    text = text.rstrip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterError("unexpected %r at %d" % (text[pos:pos + 10], pos))
        op, string, word = m.groups()
        if op:
            out.append(("op", op))
        elif string:
            out.append(("str", re.sub(r"\\(.)", r"\1", string[1:-1])))
        else:
            lower = word.lower()
            if lower in _WORDS:
                out.append(("op", _WORDS[lower]))
            elif lower in ("contains", "matches", "in"):
                out.append(("op", lower))
            else:
                out.append(("word", word))
        pos = m.end()
    return out


class _Parser:
    def __init__(self, text):
        self.tokens = _tokens(text)
        self.i = 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self):
        t = self.peek()
        self.i += 1
        return t

    def expect_op(self, op):
        kind, value = self.take()
        if (kind, value) != ("op", op):
            raise FilterError("expected %r%s" % (op, " but found %r" % value if value else ""))

    def parse(self):
        if not self.tokens:
            return lambda d: True
        f = self.or_()
        if self.i < len(self.tokens):
            raise FilterError("unexpected %r" % self.peek()[1])
        return f

    def or_(self):
        parts = [self.and_()]
        while self.peek() == ("op", "||"):
            self.take()
            parts.append(self.and_())
        if len(parts) == 1:
            return parts[0]
        return lambda d: any(p(d) for p in parts)

    def and_(self):
        parts = [self.not_()]
        while self.peek() == ("op", "&&"):
            self.take()
            parts.append(self.not_())
        if len(parts) == 1:
            return parts[0]
        return lambda d: all(p(d) for p in parts)

    def not_(self):
        if self.peek() == ("op", "!"):
            self.take()
            inner = self.not_()
            return lambda d: not inner(d)
        return self.primary()

    def primary(self):
        kind, value = self.take()
        if (kind, value) == ("op", "("):
            f = self.or_()
            self.expect_op(")")
            return f
        if kind != "word":
            raise FilterError("expected a field or a protocol" + (" but found %r" % value if value else ""))
        name = value
        ftype = FIELDS.get(name)
        if ftype is None:
            raise FilterError("\"%s\" is neither a field nor a protocol name" % name)
        kind, op = self.peek()
        if kind != "op" or op not in _COMPARE:
            return lambda d: name in d.fields
        self.take()
        if ftype == "proto":
            raise FilterError("\"%s\" is a protocol; it cannot be compared" % name)
        if op == "in":
            return self.members(name, ftype)
        kind, lit = self.take()
        if kind not in ("word", "str"):
            raise FilterError("expected a value after %s" % op)
        return _compare(name, ftype, op, lit)

    def members(self, name, ftype):
        self.expect_op("{")
        tests = []
        while True:
            kind, lit = self.take()
            if (kind, lit) == ("op", "}"):
                break
            if (kind, lit) == ("op", ","):
                continue
            if kind not in ("word", "str"):
                raise FilterError("expected a value or '}' in the set")
            if kind == "word" and ".." in lit and ftype in ("int", "float"):
                lo, hi = lit.split("..", 1)
                tests.append(_range(name, ftype, lo, hi))
            else:
                tests.append(_compare(name, ftype, "==", lit))
        if not tests:
            raise FilterError("the set is empty")
        return lambda d: any(t(d) for t in tests)


def _number(ftype, lit):
    try:
        if ftype == "float":
            return float(lit)
        if lit.lower() in ("true", "false"):
            return 1 if lit.lower() == "true" else 0
        try:
            return int(lit, 0)
        except ValueError:
            return int(lit, 10)
    except ValueError:
        raise FilterError("\"%s\" is not a valid number" % lit)


def _range(name, ftype, lo, hi):
    lo, hi = _number(ftype, lo), _number(ftype, hi)
    return lambda d: any(lo <= v <= hi for v in d.fields.get(name, ()))


def _mac(lit):
    hexdigits = re.sub(r"[:\-.]", "", lit.lower())
    if not re.fullmatch(r"[0-9a-f]{12}", hexdigits):
        raise FilterError("\"%s\" is not a valid Ethernet address" % lit)
    return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))


def _compare(name, ftype, op, lit):
    if op in ("contains", "matches"):
        if ftype != "str":
            raise FilterError("%s can only be used with text fields" % op)
        if op == "contains":
            return lambda d: any(lit in v for v in d.fields.get(name, ()))
        try:
            rx = re.compile(lit, re.IGNORECASE)
        except re.error as e:
            raise FilterError("bad regular expression: %s" % e)
        return lambda d: any(rx.search(v) for v in d.fields.get(name, ()))

    if ftype in ("int", "float"):
        value = _number(ftype, lit)
        key = None
    elif ftype in ("ipv4", "ipv6"):
        try:
            if "/" in lit:
                net = ipaddress.ip_network(lit, strict=False)
                if op not in ("==", "!="):
                    raise FilterError("an address range can only be compared with == or !=")
                def inside(v):
                    return ipaddress.ip_address(v) in net
                if op == "==":
                    return lambda d: any(inside(v) for v in d.fields.get(name, ()))
                return lambda d: bool(d.fields.get(name)) and not any(inside(v) for v in d.fields[name])
            addr = ipaddress.ip_address(lit)
        except ValueError:
            raise FilterError("\"%s\" is not a valid %s address" % (lit, "IPv4" if ftype == "ipv4" else "IPv6"))
        if (addr.version == 4) != (ftype == "ipv4"):
            raise FilterError("\"%s\" is not a valid %s address" % (lit, "IPv4" if ftype == "ipv4" else "IPv6"))
        if op in ("==", "!="):
            value, key = str(addr), None
        else:
            value, key = int(addr), lambda v: int(ipaddress.ip_address(v))
    elif ftype == "mac":
        value, key = _mac(lit), None
    else:
        value, key = lit, None

    if op == "!=":
        return lambda d: bool(d.fields.get(name)) and value not in _values(d, name, key)
    if op == "==":
        return lambda d: value in _values(d, name, key)
    cmp = {"<": lambda a: a < value, ">": lambda a: a > value, "<=": lambda a: a <= value,
           ">=": lambda a: a >= value}[op]
    return lambda d: any(cmp(v) for v in _values(d, name, key))


def _values(d, name, key):
    values = d.fields.get(name, ())
    return [key(v) for v in values] if key else values


def compile(text):
    """フィルターの文を、Dissectionを受けて真か偽かを返す関数にする。誤りはFilterError。"""
    return _Parser(text).parse()
