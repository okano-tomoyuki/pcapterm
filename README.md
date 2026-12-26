# pcapterm

[日本語](README.ja.md)

View packet captures in the terminal, the way you would in Wireshark: a packet list, the fields of the selected packet, and its bytes.

![pcapterm showing a capture in the terminal](https://raw.githubusercontent.com/okano-tomoyuki/pcapterm/master/docs/images/pcapterm.gif)

Above: open a capture, filter it with `http`, open the IPv4 header, and select the source address; its bytes light up in the dump below.

When [tshark](https://www.wireshark.org/docs/man-pages/tshark.html), the command-line part of Wireshark, is installed, pcapterm lets it decode the packets, so every protocol Wireshark knows is shown the same way, and the filter box takes Wireshark's display filters. Without tshark, pcapterm uses its own decoder, written in plain Python, for the common protocols; see [Without tshark](#without-tshark). The window is drawn by [tuitk](https://github.com/okano-tomoyuki/tuitk), which runs tkinter programs in a terminal; it works over SSH and on machines without a desktop.

## Install

You need Python 3.8 or later. tshark is optional, but recommended where you can install it.

```sh
pip install pcapterm
sudo apt install tshark        # optional. Debian, Ubuntu (also: dnf install wireshark-cli, apk add tshark, brew install wireshark)
```

On Windows, install Wireshark; pcapterm finds `tshark.exe` in its usual place. Anywhere else, set `PCAPTERM_TSHARK` to the path of tshark.

## Use

```sh
pcapterm capture.pcapng
pcapterm -Y "dns or http" capture.pcap     # start with a display filter
pcapterm --tk capture.pcap                 # a desktop window (the standard tkinter) instead
pcapterm --backend builtin capture.pcap    # use the built-in decoder even when tshark is installed
```

The status bar shows which one decodes the packets: `[tshark]` or `[builtin]`.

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

## Without tshark

On a small device (an embedded Linux board, a container, a router), tshark is often too big or not packaged. There pcapterm decodes the packets itself, with nothing but the Python standard library. It is used when tshark is not found, or with `--backend builtin`.

It reads:

- pcap (microsecond and nanosecond) and pcapng files
- Ethernet, 802.1Q VLAN, Linux cooked capture v1 and v2 (`tcpdump -i any`), Null/Loopback, raw IP
- ARP, IPv4, IPv6 (with its extension headers), ICMP, ICMPv6 (echo, neighbor discovery), TCP (with its options), UDP, DNS and mDNS

The filter box takes the commonly used part of Wireshark's display filters:

```
tcp                                   a protocol
tcp.port == 80                        == != < > <= >= (also eq ne lt gt le ge)
ip.addr == 192.168.0.0/16             an address range
dns.qry.name contains "example"       also matches "regex" (case is ignored)
udp.port in {53, 5353, 8000..8080}    a set
not arp and (udp or icmp)             and or not, && || !, parentheses
```

The fields are those of the protocols above, with Wireshark's names (`ip.src`, `ipv6.addr`, `eth.src`, `tcp.flags.syn`, `udp.length`, `dns.a`, `frame.len`, …). An unknown name is reported in the status bar.

What it does not do: reassemble TCP streams or IP fragments, so protocols above TCP and UDP (HTTP, TLS, QUIC, …) are shown as data; verify checksums; resolve names. TCP sequence numbers are the raw ones, not relative to the start of the stream.

## Develop

```sh
python3 tools/make_sample.py sample.pcap      # a small capture made from scratch (ARP, DNS, TCP, HTTP, ICMP)
python3 -m unittest discover tests
vhs docs/tapes/pcapterm.tape                 # record the GIF in this README again
```

The tests skip what needs tshark when it is not installed. When it is, they also check the built-in decoder against it: the columns, the byte positions of the fields, and the packets each of about 60 filters picks. They use tuitkinter's headless screen, so they need no terminal.

## License

MIT
