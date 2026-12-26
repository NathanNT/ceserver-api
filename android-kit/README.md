# Android test kit

[Français](README.fr.md)

ceserver-api has never been tried on a phone. This kit does it in one command, with a small program made for the purpose: it touches nothing else on the phone. **No result is known yet.** The same kit passes its 14 checks on an x86-64 computer standing in for the phone.

## What you need

- A 64-bit ARM phone, Android 8 or later, with [USB debugging](https://developer.android.com/studio/debug/dev-options) turned on, and a USB cable.
- On the computer: Python 3.10 or later, git, and `adb` from Android's [platform-tools](https://developer.android.com/tools/releases/platform-tools).

No Android NDK. `ziglang`, a compiler from the official Python registry, is needed instead; it is an executable of about 100 MB, and you choose whether to install it. The phone need not be rooted: `ceserver` and the test programs then run as the same ordinary user (`shell`). Some phones forbid even that; add `--root` on a rooted one.

## Steps

From the root of this repository:

```bash
pip install -e ".[tools]" ziglang
python android-kit/kit.py build
adb devices
python android-kit/kit.py run
```

`build` downloads the sources of Cheat Engine's `ceserver` and of zlib at fixed commits, applies [the detaching patch](../patches/README.md), and compiles them for ARM64 in `android-kit/build`. Nothing already compiled is downloaded, apart from the compiler itself, `ziglang`, from PyPI.

`adb devices` must show your phone as `device`. If it says `unauthorized`, accept the message on the phone's screen. With several phones, add `--serial` and the identifier shown.

`run` takes about a minute. It copies three files to `/data/local/tmp/ceserver-kit`, runs the checks, stops the programs and removes the files. `ceserver` only listens inside the phone, and is reached through USB. During that minute, any app of the phone could connect to it, since it has no password: with `--root`, it would then have full access. Close other apps first, and prefer to run without `--root`.

## Result

Each line says `ok` or `FAILED`, and everything is written to `android-kit/report.json`: the phone's model, the versions of Android and of the kernel, and the outcome of each check. Read it before sharing it.

| Check | What it shows |
| --- | --- |
| `identity`, `values`, `pointers`, `large_reads` | reading works, with ARM64 pointers |
| `patterns`, `searching` | searches, by the server and by the client |
| `writing`, `allocation` | changes, and that the program survives them |
| `signatures`, `paths`, `structures` | the analysis tools on real ARM64 code |
| `registers`, `breakpoints`, `watchpoints` | debugging, which some processors and kernels do not allow |

If everything fails from `values` on, the phone most likely forbids reading another process: try `--root`. A failure of `breakpoints` or `watchpoints` alone usually comes from the phone.

This build of `ceserver` lacks the extension library, so `free` and `change_protection` are not covered.
