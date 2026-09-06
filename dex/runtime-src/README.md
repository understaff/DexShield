# String-decrypt runtime source (`dexrt.S`)

`dexrt/S.java` is the source of the string-decryption runtime that
`DexStringEncryptor` injects. It is compiled to `../src/main/resources/stringrt.dex`
(the committed resource). The key is **not** in the DEX: an 8-byte per-build seed
(`"DXSHSEED"` marker, patched per build) is baked in and the runtime derives
`K = SHA-256(seed ‖ "dexshield-dex-string-key")` at load — mirroring
`DexStringEncryptor.deriveKey`.

## Regenerate `stringrt.dex` after editing `S.java`

```bash
AJ="$ANDROID_SDK/platforms/android-35/android.jar"
BT="$ANDROID_SDK/build-tools/36.0.0"
JDK17=/path/to/jdk-17

"$JDK17/bin/javac" -source 8 -target 8 -cp "$AJ" -d out dexrt/S.java
"$BT/d8" --min-api 21 --output dexout out/dexrt/S.class
cp dexout/classes.dex ../src/main/resources/stringrt.dex
```

Keep the `"DXSHSEED"` marker exactly 8 bytes and the tag string in sync with
`DexStringEncryptor.KEY_TAG`, or decryption will break.
