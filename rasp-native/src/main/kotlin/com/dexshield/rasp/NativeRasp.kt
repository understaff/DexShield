package com.dexshield.rasp

/**
 * Fachada del RASP nativo (`libdexshieldrasp.so`).
 *
 * Las detecciones críticas (anti-debug, anti-Frida) viven en C++ porque el
 * equivalente en Java/Kotlin es trivial de neutralizar con el mismo Frida que
 * se pretende detectar. Este objeto solo hace de puente JNI; la lógica está en
 * `src/main/cpp/rasp.cpp`.
 *
 * Bitmask alineado con `com.dexshield.runtime.DetectionRuntime` (capa Java):
 * `FLAG_DEBUGGER = 4`, `FLAG_HOOK = 8`.
 *
 * Uso:
 * ```
 * NativeRasp.load()
 * val flags = NativeRasp.detect()
 * if (flags != 0) { /* reaccionar */ }
 * ```
 */
object NativeRasp {

    const val FLAG_ROOT = 1
    const val FLAG_EMULATOR = 2
    const val FLAG_DEBUGGER = 4
    const val FLAG_HOOK = 8

    @Volatile
    private var loaded = false

    /** Carga la librería nativa (idempotente). */
    @Synchronized
    fun load() {
        if (loaded) return
        System.loadLibrary("dexshieldrasp")
        loaded = true
    }

    /** Bitmask de amenazas detectadas (0 = entorno limpio). */
    external fun detect(): Int

    /** ¿Dispositivo con root? (binarios su/Magisk, `test-keys`). Nativo: más
     *  difícil de neutralizar que la comprobación equivalente en Java. */
    external fun isRooted(): Boolean

    /** ¿Corriendo en un emulador? (props QEMU/goldfish/ranchu, pipes de dispositivo). */
    external fun isEmulator(): Boolean

    /** ¿Hay un depurador/ptrace adjunto? (`TracerPid != 0`). */
    external fun isDebuggerAttached(): Boolean

    /** ¿Se detecta Frida / instrumentación dinámica? */
    external fun isFridaPresent(): Boolean

    /** Reto de atestación: respuesta keyed al [nonce] (verificable por la capa Java). */
    external fun challenge(nonce: Long): Long

    /** Cadena de versión del `.so` (smoke test de carga/JNI). */
    external fun version(): String
}
