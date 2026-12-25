# pcapterm

[日本語](README.ja.md)

View packet captures in the terminal, the way you would in Wireshark: a packet list, the fields of the selected packet, and its bytes.

```
┌─ pcapterm - sample.pcap ──────────────────────────────────────────────────────[_][v][x]┐
│ File  Go                                                                               │
│Filter: http                                                          [ Apply ][ Clear ]│
│┌─────────────────────────────────────────────────────────────────────────────────────┐││
││No.  │Time      │Source           │Destination      │Protocol│Length│Info            │││
││8     0.070600   192.168.0.10      203.0.113.10      HTTP     120    GET / HTTP/1.1  │││
││9     0.110600   203.0.113.10      192.168.0.10      HTTP     150    HTTP/1.1 200 OK │││
││                                                                                     │││
│└─────────────────────────────────────────────────────────────────────────────────────┘││
│────────────────────────────────────────────────────────────────────────────────────────│
│┌─────────────────────────────────────────────────────────────────────────────────────┐││
││    Type: IPv4 (0x0800)                                                              │││
││> Internet Protocol Version 4, Src: 192.168.0.10, Dst: 203.0.113.10                  │││
││> Transmission Control Protocol, Src Port: 50000, Dst Port: 80, Seq: 1, Ack: 1, Len: │ │
││> Hypertext Transfer Protocol                                                        │ │
│└─────────────────────────────────────────────────────────────────────────────────────┘ │
│────────────────────────────────────────────────────────────────────────────────────────│
│┌─────────────────────────────────────────────────────────────────────────────────────┐ │
││0000  02 00 00 00 00 02 02 00  00 00 00 01 08 00 45 00  ..............E.             │ │
││0010  00 6a 00 01 40 00 40 06  3d d0 c0 a8 00 0a cb 00  .j..@.@.=.......             │ │
││0020  71 0a c3 50 00 50 00 00  03 e9 00 00 13 89 50 18  q..P.P........P.             │ │
││0030  fa f0 6f 08 00 00 47 45  54 20 2f 20 48 54 54 50  ..o...GET / HTTP             │││
││0040  2f 31 2e 31 0d 0a 48 6f  73 74 3a 20 65 78 61 6d  /1.1..Host: exam             │││
│└─────────────────────────────────────────────────────────────────────────────────────┘││
│2 packets (filter: http)  sample.pcap                                                   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

pcapterm does not decode packets itself. [tshark](https://www.wireshark.org/docs/man-pages/tshark.html), the command-line part of Wireshark, does, so every protocol Wireshark knows is shown the same way, and the filter box takes Wireshark's display filters. The window is drawn by [tuitk](https://github.com/okano-tomoyuki/tuitk), which runs tkinter programs in a terminal; it works over SSH and on machines without a desktop.

## Install

You need tshark and Python 3.8 or later.

```sh
sudo apt install tshark        # Debian, Ubuntu (also: dnf install wireshark-cli, apk add tshark, brew install wireshark)
pip install pcapterm
```

On Windows, install Wireshark; pcapterm finds `tshark.exe` in its usual place. Anywhere else, set `PCAPTERM_TSHARK` to the path of tshark.

## Use

```sh
pcapterm capture.pcapng
pcapterm -Y "dns or http" capture.pcap     # start with a display filter
pcapterm --tk capture.pcap                 # a desktop window (the standard tkinter) instead
```

| Key | |
|---|---|
| Up, Down, Page Up, Page Down, Home, End | move in the packet list |
| Tab | move between the filter, the list, the fields and the bytes |
| `/` | type a display filter, then Enter (Escape clears it) |
| Right, Left | open and close a field; the selected field's bytes are highlighted |
| F5 | read the file again |
| Ctrl+O, Ctrl+Q | open a file, quit |

The mouse works too: click a row, drag the dividers between the panes, scroll with the wheel.

## Watch a capture as it is written

pcapterm does not capture. Let tcpdump or dumpcap write a file in the background, and follow it with `--follow` (or File > Follow the file):

```sh
sudo tcpdump -i eth0 -U -w /tmp/live.pcap &   # -U writes each packet at once
pcapterm --follow /tmp/live.pcap
```

New packets are added as they arrive. When the last row is in view, the list keeps scrolling to the newest one. This keeps root out of the viewer: only the capture needs the rights to read the network.

## Develop

```sh
python3 tools/make_sample.py sample.pcap      # a small capture made from scratch (ARP, DNS, TCP, HTTP, ICMP)
python3 -m unittest discover tests
```

The tests skip what needs tshark when it is not installed. They use tuitkinter's headless screen, so they need no terminal.

## License

MIT
