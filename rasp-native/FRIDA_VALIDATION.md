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
