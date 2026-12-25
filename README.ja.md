# pcapterm

[English](README.md)

キャプチャしたパケットを、Wiresharkのように端末で見るためのビューワーです。パケットの一覧、選んだパケットの項目、そのバイト列の3段で表示します。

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

パケットの読み解きは自前では行わず、Wiresharkのコマンドライン版である[tshark](https://www.wireshark.org/docs/man-pages/tshark.html)に任せています。そのため、Wiresharkが対応しているプロトコルはすべて同じ形で表示され、フィルタの欄にはWiresharkの表示フィルタをそのまま書けます。画面は、tkinterのプログラムを端末で動かす[tuitk](https://github.com/okano-tomoyuki/tuitk)で描いています。SSH越しや、デスクトップのない機械でも使えます。

## インストール

tsharkと、Python 3.8以降が必要です。

```sh
sudo apt install tshark        # Debian、Ubuntu(ほかに dnf install wireshark-cli、apk add tshark、brew install wireshark)
pip install pcapterm
```

WindowsではWiresharkをインストールしてください。通常の場所にある`tshark.exe`を自動で見つけます。それ以外の場所に置いた場合は、`PCAPTERM_TSHARK`にtsharkのパスを設定します。

## 使い方

```sh
pcapterm capture.pcapng
pcapterm -Y "dns or http" capture.pcap     # 表示フィルタを指定して開く
pcapterm --tk capture.pcap                 # 端末ではなく、デスクトップの窓(標準のtkinter)で開く
```

| キー | |
|---|---|
| 上下、Page Up、Page Down、Home、End | 一覧の中を移動 |
| Tab | フィルタ、一覧、項目、バイト列の間を移動 |
| `/` | 表示フィルタを入力し、Enterで絞り込む(Escapeで解除) |
| 右、左 | 項目を開く、閉じる。選んだ項目のバイトに色が付く |
| F5 | ファイルを読み直す |
| Ctrl+O、Ctrl+Q | ファイルを開く、終了 |

マウスも使えます。行のクリック、区切りのドラッグ、ホイールでのスクロールができます。

## 書き込み中のキャプチャを見る

pcaptermはキャプチャを行いません。tcpdumpやdumpcapにバックグラウンドでファイルへ書き込ませ、`--follow`(またはFile > Follow the file)でそのファイルを追います。

```sh
sudo tcpdump -i eth0 -U -w /tmp/live.pcap &   # -Uで、パケットごとにすぐ書き込む
pcapterm --follow /tmp/live.pcap
```

新しいパケットは届いたそばから一覧に足されます。最後の行が見えているときは、最新の行まで自動でスクロールします。ネットワークを読む権限が要るのはキャプチャの側だけで、ビューワーをrootで動かす必要はありません。

## 開発

```sh
python3 tools/make_sample.py sample.pcap      # 小さなキャプチャを一から作る(ARP、DNS、TCP、HTTP、ICMP)
python3 -m unittest discover tests
```

tsharkが無い環境では、tsharkを使うテストは飛ばします。画面のテストはtuitkinterのheadlessの画面を使うので、端末は要りません。

## ライセンス

MIT
