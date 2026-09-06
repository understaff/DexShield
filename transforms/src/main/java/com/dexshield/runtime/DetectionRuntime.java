package com.dexshield.runtime;

import java.io.File;
import java.lang.management.ManagementFactory;

/**
 * Runtime de detección (RASP) inyectado en la app protegida.
 *
 * Java puro, sin dependencias, autoinyectado por el {@code RaspInjector}. Cada
 * método protegido recibe al inicio una llamada a {@link #detect()}; si el
 * resultado no es cero, se invoca el callback configurado (o {@link #onThreat}).
 *
 * Los detectores están orientados a Android; donde la comprobación completa
 * depende de APIs de Android (Build.*, Debug.*), se implementa el equivalente
 * ejecutable en JVM y se marca la parte pendiente con SPEC-PENDIENTE, para que
 * la variante Android se complete en el módulo `rasp` (fase 2, con el AAR y los
 * .so nativos).
 */
public final class DetectionRuntime {

    public static final int FLAG_ROOT = 1;
    public static final int FLAG_EMULATOR = 2;
    public static final int FLAG_DEBUGGER = 4;
    public static final int FLAG_HOOK = 8;

    /**
     * Propiedad de override para QA/tests: permite forzar el resultado de
     * {@link #detect()} sin necesidad de un dispositivo rooteado o emulado.
     * No tiene efecto en Android (allí no se leen system properties así).
     */
    private static final String OVERRIDE_PROPERTY = "dexshield.rasp.override";

    private DetectionRuntime() {
    }

    /** @return bitmask de amenazas detectadas (0 = entorno limpio). */
    public static int detect() {
        String override = System.getProperty(OVERRIDE_PROPERTY);
        if (override != null) {
            try {
                return Integer.parseInt(override);
            } catch (NumberFormatException ignored) {
                // cae al análisis real
            }
        }

        int flags = 0;
        if (isRooted()) flags |= FLAG_ROOT;
        if (isEmulator()) flags |= FLAG_EMULATOR;
        if (isDebuggerConnected()) flags |= FLAG_DEBUGGER;
        if (isHooked()) flags |= FLAG_HOOK;
        return flags;
    }

    public static boolean isRooted() {
        // SPEC-PENDIENTE (Android): además Build.TAGS "test-keys", paquetes de
        // Magisk/superuser, propiedades ro.debuggable, ro.secure.
        String[] suPaths = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/data/local/xbin/su"
        };
        for (String path : suPaths) {
            if (new File(path).exists()) return true;
        }
        return false;
    }

    public static boolean isEmulator() {
        // SPEC-PENDIENTE (Android): Build.FINGERPRINT.contains("generic"),
        // Build.MODEL contiene "Emulator"/"Android SDK", Build.HARDWARE
        // "goldfish"/"ranchu". No aplicable a la JVM de escritorio.
        return false;
    }

    public static boolean isDebuggerConnected() {
        // Android usa android.os.Debug.isDebuggerConnected(); aquí, la JVM:
        // detectar el agente JDWP en los argumentos de arranque.
        for (String arg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            if (arg.contains("-agentlib:jdwp") || arg.contains("-Xdebug")) return true;
        }
        return false;
    }

    public static boolean isHooked() {
        // SPEC-PENDIENTE (Android): detectar Frida (puerto 27042, mapas de
        // memoria frida-agent), Xposed (clases de.robv.android.xposed.*),
        // hooks inline en libc. Requiere el .so nativo del módulo `rasp`.
        return false;
    }

    /** Manejador por defecto cuando no hay callback configurado: fail-fast. */
    public static void onThreat(int flags) {
        throw new SecurityException("DexShield RASP: amenaza detectada (flags=" + flags + ")");
    }
}
