# Security

[Français](../fr/security.md)

## ceserver is an open door

`ceserver` asks for no password and encrypts nothing. Whoever reaches its port can read and change the memory of every process it can access, run code in them, and read, write or delete files with its rights. As root on a phone, that is the whole phone.

It listens on all network interfaces: TCP port 52736 (another with `-p`), and UDP port 3296 for discovery. It has no option to change that.

- Never run it on a machine reachable from an open network. Use a firewall that blocks both ports.
- Run it as an ordinary user when you can. For your own programs, the same user is enough, subject to `ptrace_scope` (below).
- Stop it when you are done.

## Reaching it safely

From another machine, through SSH, with both ports blocked from outside:

```bash
ssh -L 52736:127.0.0.1:52736 user@machine
```

From a computer to an Android device, over USB:

```bash
adb forward tcp:52736 tcp:52736
```

In both cases, connect to `127.0.0.1:52736`. `adb forward` does not close the port on the phone's side: turn Wi-Fi and mobile data off, or block the port.

On Linux you can also restrict `ceserver` to the local machine without changing it, with the small library used by the tests:

```bash
gcc -shared -fPIC -o bind_local.so tests/real/bind_local.c -ldl
LD_PRELOAD=./bind_local.so ./ceserver
```

## Rights on Linux

With `kernel.yama.ptrace_scope` at 1, the default on Ubuntu, an ordinary user can only read the memory of its child processes. In your own programs, `prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` lifts this for that program alone, as `tests/real/target.c` does. That is better than changing the setting for the whole system.

## The MCP server

- Without options it cannot change anything. Give it `--allow-process` even for reading: memory holds passwords, keys and private messages, and what the assistant reads is sent to its provider.
- Each kind of change has its own option. Writing to a process amounts to controlling it: enable only what you need, for programs you can afford to crash.
- The `--workspace` folder and the `--audit-log` file hold contents of the program's memory. On Linux and macOS, the commands create their files so that only you can read them; the rights of a file or folder that already exists are left as they are. On Windows, new files follow the rights of their folder: choose one that others cannot read.
- It only connects to the hosts given at start-up, and warns about those that are not local.
- Names and text found in memory are data written by others. They may try to give orders to the assistant. Results that contain some carry a warning, and control or invisible characters are escaped. This lowers the risk without removing it: keep your client's confirmations on for tools that change something.

The [`ceserver` command](cli.md) follows the same rules.

## Intended use

Your own applications, offline games, and programs you are allowed to analyse. This project will not include features to hide from anti-cheat software or to bypass it.
