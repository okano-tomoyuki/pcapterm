"""pcapterm [FILE] で起動する。"""

import argparse
import os
import sys

from . import __version__
from . import tshark as ts


def main(argv=None):
    p = argparse.ArgumentParser(prog="pcapterm", description="View packet captures in the terminal, with tshark.")
    p.add_argument("file", nargs="?", help="a capture file (pcap or pcapng). Without it, open one from the File menu")
    p.add_argument("-Y", "--filter", default="", metavar="EXPR", help="a display filter, as in Wireshark")
    p.add_argument("-f", "--follow", action="store_true",
                   help="keep reading as the file grows (written by tcpdump -U -w or dumpcap -w)")
    p.add_argument("--tk", action="store_true", help="open a desktop window (the standard tkinter) instead")
    p.add_argument("--version", action="version", version="pcapterm %s" % __version__)
    args = p.parse_args(argv)

    tshark = ts.find()
    if not tshark:
        sys.exit("pcapterm: tshark was not found. Install Wireshark or tshark (for example `sudo apt install tshark`), "
                 "or set PCAPTERM_TSHARK to its path")
    if args.file and not os.path.exists(args.file):
        sys.exit("pcapterm: %s: no such file" % args.file)

    if args.tk:
        import tkinter as tk
    else:
        try:
            import tuitkinter as tk
        except ImportError:
            sys.exit("pcapterm: tuitkinter was not found. Install it with `pip install tuitkinter`, "
                     "or use --tk to open a desktop window")
    from .app import App
    App(tk, args.file, tshark, display_filter=args.filter, follow=args.follow).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
