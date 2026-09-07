# Live Frida detection — validation procedure

The native RASP detects Frida two ways ([`rasp.cpp`](src/main/cpp/rasp.cpp)):

- **`maps_contains_frida()`** scans `/proc/self/maps` for `frida`, `frida-agent`,
  `frida-gadget`, `gum-js-loop`, `gmain`, `linjector` — catches an injected
  `frida-server` **and** an embedded `frida-gadget`.
- **`frida_port_open()`** probes `127.0.0.1:27042` (default `frida-server` port).

`detect()` OR-s these into `FLAG_HOOK` (8). This document is the reproducible
procedure to confirm **positive** detection against a real injection — the piece
the README lists as pending, because it needs a device + `frida-server`.

## Prerequisites

- A rooted device/emulator on `adb` (`adb devices`).
- A `frida-server` binary matching the device ABI + your Frida version.
- A debug app that links `libdexshieldrasp.so` and logs `NativeRasp.detect()`
  (the RASP module's sample app, or any app processed with
  `protect-apk --rasp-native`).

## Steps

```bash
# 1. Baseline: no Frida running -> detect() must NOT set FLAG_HOOK (bit 8 = 0).
adb shell am start -n <pkg>/.MainActivity
adb logcat -d | grep "NativeRasp.detect"        # expect flags without bit 8

# 2. Push and start frida-server on the device.
adb push frida-server /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server &'"

# 3. Port-only detection (server up, not yet attached):
adb shell am force-stop <pkg>; adb shell am start -n <pkg>/.MainActivity
adb logcat -d | grep "NativeRasp.detect"        # expect FLAG_HOOK set (port 27042)

# 4. Maps detection (agent injected into the process):
frida -U -f <pkg> -l /dev/null --no-pause &     # forces frida-agent into the app
adb logcat -d | grep "NativeRasp.detect"        # expect FLAG_HOOK set (maps signature)

# 5. Gadget variant (no server): repackage with frida-gadget .so and repeat step 4's
#    check at startup; maps_contains_frida() should catch "frida-gadget".
```

## Logic validation on real ARM hardware (no root) — DONE

The two detection vectors were validated on a real `armeabi-v7a` device
(Verifone M450, unrooted) by compiling the exact `maps_contains_frida()` and
`frida_port_open()` logic into a standalone probe
([`test/frida_detect_probe.c`](test/frida_detect_probe.c), built with NDK
r26) and simulating the indicators without root or a real Frida:

```
[baseline]    maps=0 port=0  -> PASS (no false positive)
[port-open]   port=1         -> PASS (detected, listener on 127.0.0.1:27042)
[maps-gadget] maps=1         -> PASS (detected, libfrida-gadget.so mmap'd)
RESULT: ALL PASS
```

Build & run:

```bash
NDK=$ANDROID_SDK/ndk/26.3.11579264
"$NDK/toolchains/llvm/prebuilt/<host>/bin/armv7a-linux-androideabi21-clang" \
    -O2 -o rasp_probe rasp-native/test/frida_detect_probe.c
adb push rasp_probe /data/local/tmp/ && adb shell "chmod 755 /data/local/tmp/rasp_probe && /data/local/tmp/rasp_probe"
```

Note (learned the hard way): do **not** name the probe binary with "frida" in it —
its own path shows up in `/proc/self/maps` and the `"frida"` needle then matches
it, a self-inflicted false positive. Real apps' paths don't contain it.

This validates the **detection logic on real ARM silicon**. It does **not**
replace the full end-to-end test with a real `frida-server` injecting an agent,
which needs a rooted device — the procedure below.

## Pass criteria

| Scenario | Expected `detect()` FLAG_HOOK |
|---|:---:|
| No Frida | 0 |
| `frida-server` running (port 27042) | 1 |
| `frida` attached (agent in maps) | 1 |
| `frida-gadget` embedded | 1 |

Record the four `logcat` lines; that is the evidence. Until this is run on a
device, the README states anti-Frida as *verified at the `.so` level, live
positive detection pending* — do not claim otherwise.

---

## Live validation on an emulator (2026-09-07) — port vector ✅

Done on the Android **emulator** (AVD `Medium_Phone_API_35`, x86_64, API 35), so
no rooted hardware was needed for the network/port vector. A `com.dexshield.rasp.
NativeRasp` probe (native methods + a loop over `detect()`) was run via
`app_process`, loading a freshly-built x86_64 `libdexshieldrasp.so`.

| Scenario | `detect()` | `isFridaPresent()` |
|---|---|---|
| Baseline (no frida-server) | `2` (FLAG_EMULATOR) | `false` |
| **Real `frida-server` 17.17.0 running** (127.0.0.1:27042 LISTEN; host `frida` enumerated 137 processes) | **`10`** (FLAG_EMULATOR \| **FLAG_HOOK**) | **`true`** |

So the native RASP detects a **live, real `frida-server`** in real time via the
port vector (`frida_port_open`). This also live-validates the new **emulator**
detector (`detect()==2` at baseline).

Still pending: the **maps/injection** vector against a `frida-server` *injected
into the probe process* — that needs `ptrace` (root), which the Google-Play
emulator image blocks (`adbd cannot run as root in production builds`). Repeat on
a `google_apis` (non-Play) emulator or a rooted device to exercise the gadget-in-
`/proc/self/maps` path.
