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
    public static final int FLAG_TAMPER = 16;

    /**
     * Propiedad de override para QA/tests: permite forzar el resultado de
     * {@link #detect()} sin necesidad de un dispositivo rooteado o emulado.
     * No tiene efecto en Android (allí no se leen system properties así).
     */
    private static final String OVERRIDE_PROPERTY = "dexshield.rasp.override";

    /**
     * SHA-256 (hex minúsculas) del certificado de firma esperado. Placeholder
     * que el {@code RaspInjector} reescribe en tiempo de protección con la
     * firma real de la app (config {@code rasp.signatureSha256}). Cadena vacía
     * = detección de tamper deshabilitada (no se hornó ninguna firma).
     *
     * NO es {@code final}: debe permanecer como LDC en el {@code <clinit>} para
     * que ASM pueda sustituir la constante sin que javac la haga inline.
     */
    public static String EXPECTED_SIGNATURE = "@@DEXSHIELD_EXPECTED_SIGNATURE@@";

    /**
     * Flag: si el certificado de firma no puede leerse (p. ej. no hay contexto
     * Android disponible), ¿se considera tamper? Por defecto {@code false} para
     * no romper la ejecución en JVM/tests; el injector lo pone a {@code true}
     * en modo agresivo (fail-closed).
     */
    public static boolean TAMPER_FAIL_CLOSED = false;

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
        if (isTampered()) flags |= FLAG_TAMPER;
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

    /**
     * Anti-tamper / anti-repackaging: compara el SHA-256 del certificado con
     * el que hornó DexShield ({@link #EXPECTED_SIGNATURE}). Si un atacante
     * desempaqueta el APK, lo modifica y lo vuelve a firmar con OTRA clave (no
     * tiene la privada original), el hash del certificado cambia y esto lo
     * detecta.
     *
     * Implementado 100% por reflexión sobre las APIs de Android para que el
     * runtime siga compilando/ejecutando en JVM pura (donde no hay contexto y
     * devuelve {@link #TAMPER_FAIL_CLOSED}).
     */
    public static boolean isTampered() {
        String expected = EXPECTED_SIGNATURE;
        // Sin firma horneada (placeholder intacto o vacío): detector inactivo.
        if (expected == null || expected.isEmpty() || expected.charAt(0) == '@') {
            return false;
        }
        try {
            Object context = currentApplicationContext();
            if (context == null) return TAMPER_FAIL_CLOSED;

            java.util.List<byte[]> certs = signingCertificates(context);
            if (certs == null || certs.isEmpty()) return TAMPER_FAIL_CLOSED;

            String want = expected.toLowerCase(java.util.Locale.ROOT);
            for (byte[] cert : certs) {
                if (sha256Hex(cert).equals(want)) {
                    return false; // coincide una firma esperada -> íntegro
                }
            }
            return true; // ninguna firma coincide -> repackaged
        } catch (Throwable t) {
            // Cualquier fallo de reflexión/entorno: política configurada.
            return TAMPER_FAIL_CLOSED;
        }
    }

    /** Obtiene el {@code Context} de la app vía {@code ActivityThread}, sin depender de Android en compile-time. */
    private static Object currentApplicationContext() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object app = at.getMethod("currentApplication").invoke(null);
        return app; // Application es un Context
    }

    /** Devuelve los certificados de firma (DER) del APK en ejecución, o {@code null} si no es Android. */
    private static java.util.List<byte[]> signingCertificates(Object context) throws Exception {
        Class<?> ctxClass = Class.forName("android.content.Context");
        Object pm = ctxClass.getMethod("getPackageManager").invoke(context);
        String pkg = (String) ctxClass.getMethod("getPackageName").invoke(context);

        Class<?> pmClass = pm.getClass();
        int sdk = sdkInt();

        java.util.List<byte[]> out = new java.util.ArrayList<byte[]>();

        if (sdk >= 28) {
            // API 28+: GET_SIGNING_CERTIFICATES = 0x08000000, respeta rotación de claves.
            Object pi = pmClass
                .getMethod("getPackageInfo", String.class, int.class)
                .invoke(pm, pkg, 0x08000000);
            Object signingInfo = pi.getClass().getField("signingInfo").get(pi);
            if (signingInfo != null) {
                Class<?> siClass = signingInfo.getClass();
                boolean rotated = (Boolean) siClass.getMethod("hasMultipleSigners").invoke(signingInfo)
                    == Boolean.FALSE
                    && (Boolean) siClass.getMethod("hasPastSigningCertificates").invoke(signingInfo);
                Object[] sigs = (Object[]) siClass
                    .getMethod(rotated ? "getSigningCertificateHistory" : "getApkContentsSigners")
                    .invoke(signingInfo);
                addSignatureBytes(out, sigs);
            }
        } else {
            // Legacy: GET_SIGNATURES = 0x40.
            Object pi = pmClass
                .getMethod("getPackageInfo", String.class, int.class)
                .invoke(pm, pkg, 0x40);
            Object[] sigs = (Object[]) pi.getClass().getField("signatures").get(pi);
            addSignatureBytes(out, sigs);
        }
        return out;
    }

    /** Extrae {@code Signature.toByteArray()} de cada firma por reflexión. */
    private static void addSignatureBytes(java.util.List<byte[]> out, Object[] sigs) throws Exception {
        if (sigs == null) return;
        for (Object sig : sigs) {
            byte[] der = (byte[]) sig.getClass().getMethod("toByteArray").invoke(sig);
            out.add(der);
        }
    }

    /** {@code Build.VERSION.SDK_INT} por reflexión; 0 si no es Android. */
    private static int sdkInt() {
        try {
            Class<?> version = Class.forName("android.os.Build$VERSION");
            return version.getField("SDK_INT").getInt(null);
        } catch (Throwable t) {
            return 0;
        }
    }

    private static String sha256Hex(byte[] data) throws java.security.NoSuchAlgorithmException {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(data);
        char[] hex = "0123456789abcdef".toCharArray();
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(hex[(b >> 4) & 0xF]).append(hex[b & 0xF]);
        }
        return sb.toString();
    }

    /** Manejador por defecto cuando no hay callback configurado: fail-fast. */
    public static void onThreat(int flags) {
        throw new SecurityException("DexShield RASP: amenaza detectada (flags=" + flags + ")");
    }
}
