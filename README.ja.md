# pcapterm

[English](README.md)

キャプチャしたパケットを、Wiresharkのように端末で見るためのビューワーです。パケットの一覧、選んだパケットの項目、そのバイト列の3段で表示します。

![pcaptermで、キャプチャを端末に表示している様子](https://raw.githubusercontent.com/okano-tomoyuki/pcapterm/master/docs/images/pcapterm.gif)

上の画面では、キャプチャを開き、`http`で絞り込み、IPv4のヘッダを開いて送信元のアドレスを選んでいます。そのバイトが、下のダンプで色付けされます。

Wiresharkのコマンドライン版である[tshark](https://www.wireshark.org/docs/man-pages/tshark.html)が入っていれば、パケットの読み解きはtsharkに任せます。そのため、Wiresharkが対応しているプロトコルはすべて同じ形で表示され、フィルタの欄にはWiresharkの表示フィルタをそのまま書けます。tsharkが無いときは、Pythonだけで書いた内蔵の読み解きで、よく使うプロトコルを表示します([tsharkの無い環境で](#tsharkの無い環境で)を参照)。画面は、tkinterのプログラムを端末で動かす[tuitk](https://github.com/okano-tomoyuki/tuitk)で描いています。SSH越しや、デスクトップのない機械でも使えます。

## インストール

Python 3.8以降が必要です。tsharkは必須ではありませんが、入れられる環境では入れることをおすすめします。

```sh
pip install pcapterm
sudo apt install tshark        # 任意。Debian、Ubuntu(ほかに dnf install wireshark-cli、apk add tshark、brew install wireshark)
```

WindowsではWiresharkをインストールしてください。通常の場所にある`tshark.exe`を自動で見つけます。それ以外の場所に置いた場合は、`PCAPTERM_TSHARK`にtsharkのパスを設定します。

## 使い方

```sh
pcapterm capture.pcapng
pcapterm -Y "dns or http" capture.pcap     # 表示フィルタを指定して開く
pcapterm --tk capture.pcap                 # 端末ではなく、デスクトップの窓(標準のtkinter)で開く
pcapterm --backend builtin capture.pcap    # tsharkが入っていても、内蔵の読み解きを使う
```

どちらで読み解いているかは、状態バーに`[tshark]`か`[builtin]`と出ます。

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

## tsharkの無い環境で

組み込みLinuxのボードやコンテナ、ルーターのような小さな機械では、tsharkが大きすぎたり、パッケージが無かったりします。そこでは、pcaptermがPythonの標準ライブラリだけでパケットを読み解きます。tsharkが見つからないとき、または`--backend builtin`を付けたときに使います。

読めるもの:

- pcap(マイクロ秒、ナノ秒)とpcapngのファイル
- Ethernet、802.1Q VLAN、Linux cooked capture v1とv2(`tcpdump -i any`)、Null/Loopback、raw IP
- ARP、IPv4、IPv6(拡張ヘッダも)、ICMP、ICMPv6(echo、近隣探索)、TCP(オプションも)、UDP、DNSとmDNS

フィルタの欄には、Wiresharkの表示フィルタのうち、よく使う部分を書けます。

```
tcp                                   プロトコル
tcp.port == 80                        == != < > <= >=(eq ne lt gt le geも)
ip.addr == 192.168.0.0/16             アドレスの範囲
dns.qry.name contains "example"       matches "正規表現"も(大文字小文字は区別しない)
udp.port in {53, 5353, 8000..8080}    集合
not arp and (udp or icmp)             and or not、&& || !、かっこ
```

項目は上のプロトコルのもので、名前はWiresharkと同じです(`ip.src`、`ipv6.addr`、`eth.src`、`tcp.flags.syn`、`udp.length`、`dns.a`、`frame.len`など)。知らない名前は状態バーに出します。

しないこと: TCPのストリームやIPの断片の組み立て(そのため、TCPやUDPの上のHTTP、TLS、QUICなどはデータとして表示します)、チェックサムの検証、名前解決。TCPのシーケンス番号は、ストリームの始めからの相対値ではなく、生の値です。

## 開発

```sh
python3 tools/make_sample.py sample.pcap      # 小さなキャプチャを一から作る(ARP、DNS、TCP、HTTP、ICMP)
python3 -m unittest discover tests
vhs docs/tapes/pcapterm.tape                 # このREADMEのGIFを撮り直す
```

tsharkが無い環境では、tsharkを使うテストは飛ばします。tsharkがあるときは、内蔵の読み解きをtsharkと突き合わせます(一覧の列、項目のバイトの位置、約60個のフィルタで選ばれるパケット)。画面のテストはtuitkinterのheadlessの画面を使うので、端末は要りません。

## ライセンス

MIT
