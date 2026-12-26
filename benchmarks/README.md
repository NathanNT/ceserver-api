# Measured speed

See [agent](agent/README.md) for the other benchmark: investigations with known answers.

[`search_speed.py`](search_speed.py), run on 25 December 2026 against a real `ceserver` in WSL 2 on the same machine (Core i5-14600K, Windows 11, Python 3.14), over 1 GiB made of equal parts of integers, floats, zeros and pointers. One run of the final code. An earlier run was up to 40% faster on some lines, and one made while the computer was busy took twice as long: these are orders of magnitude. Over USB or a network, the link is usually the limit instead.

| Search | Time | Speed | Result |
| --- | --- | --- | --- |
| `int32` equal to a value | 2.17 s | 472 MiB/s | 67 matches |
| same, refined | 0.03 s | - | 67 matches |
| `int32` equal, any address | 2.17 s | 473 MiB/s | 127 matches |
| `int32`, unknown value | 2.36 s | 433 MiB/s | 268,435,456 kept, 768 MiB on disk |
| then `unchanged` | 2.26 s | 452 MiB/s | 268,435,456 matches |
| then `changed` | 1.90 s | 539 MiB/s | 0 matches |
| group of 3 values | 1.67 s | 614 MiB/s | 0 matches |
| bytes, by the server | 6.21 s | 165 MiB/s | 0 matches |
| bytes, by the client | 3.56 s | 288 MiB/s | 0 matches |
| snapshot | 10.22 s | 100 MiB/s | 624 MiB on disk |
| snapshot compared with memory | 5.95 s | 172 MiB/s | 0 changes |
