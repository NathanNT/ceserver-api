# Patches for ceserver

`ceserver-detach.patch` corrects `StopDebug` in `api.c`, at commit `ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37`. It has not been submitted upstream. `ceserver` remains under Cheat Engine's own licence.

**Cause.** To detach, the server stops each thread of its list, then waits with `waitpid`. For a thread that has ended, `waitpid` returns -1 and leaves `status` as it was: uninitialised, or holding what the previous thread reported. In the second case the loop takes it for a stop of another thread and starts again, forever. The threads after it stay traced, and a processor stays busy. The same wait never returns when a thread was already stopped by an event nobody continued.

**Correction.** Leave the loop when `waitpid` fails, and detach at once the threads that are already stopped.

```bash
bash tests/real/build_ceserver.sh /new/directory ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37 patches/ceserver-detach.patch
```

`tests/real/test_detach_patch.py` fails with the original server and passes with this one (`CESERVER_PATCHED_DIR`).
