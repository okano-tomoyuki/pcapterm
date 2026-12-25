# Open a capture, filter it, and look at a field's bytes. Run from the repository root: vhs docs/tapes/pcapterm.tape
# tuitkinter is taken from the sibling ../tuitk/build/python when it is not installed.
Output docs/images/pcapterm.gif
Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 14
Set Width 1000
Set Height 720
Set Padding 16
Set Framerate 20
Set TypingSpeed 50ms

Hide
Type `export PYTHONPATH=$PWD:$PWD/../tuitk/build/python COLORTERM=truecolor && pcapterm() { python3 -m pcapterm "$@"; } && cd "$(mktemp -d)" && python3 $OLDPWD/tools/make_sample.py sample.pcap && clear`
Enter
Sleep 1s
Show

Type "pcapterm sample.pcap"
Sleep 300ms
Enter
Sleep 2s
Down@400ms 8
Sleep 1s
Type "/"
Sleep 300ms
Type "http"
Sleep 300ms
Enter
Sleep 1500ms
Down
Sleep 1500ms
Tab
Down@300ms 3
Sleep 300ms
Right
Sleep 1s
Down@250ms 12
Sleep 2500ms
Type "/"
Sleep 300ms
Type "icmp.type == 8"
Sleep 300ms
Enter
Sleep 2s
Escape
Sleep 300ms
Type "/"
Sleep 200ms
Escape
Sleep 2s
Ctrl+Q
Sleep 500ms
