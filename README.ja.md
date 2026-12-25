# pcapterm

[English](README.md)

キャプチャしたパケットを、Wiresharkのように端末で見るためのビューワーです。パケットの一覧、選んだパケットの項目、そのバイト列の3段で表示します。

![pcaptermで、キャプチャを端末に表示している様子](https://raw.githubusercontent.com/okano-tomoyuki/pcapterm/master/docs/images/pcapterm.gif)

上の画面では、キャプチャを開き、`http`で絞り込み、IPv4のヘッダを開いて送信元のアドレスを選んでいます。そのバイトが、下のダンプで色付けされます。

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
vhs docs/tapes/pcapterm.tape                 # このREADMEのGIFを撮り直す
```

tsharkが無い環境では、tsharkを使うテストは飛ばします。画面のテストはtuitkinterのheadlessの画面を使うので、端末は要りません。

## ライセンス

MIT
