package com.dexshield.runtime;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Runtime de descifrado de cadenas inyectado en la app protegida.
 *
 * Escrito en Java puro a propósito: no debe arrastrar la kotlin-stdlib al
 * artefacto de salida. Cada constante String cifrada por el
 * {@code StringEncryptor} en build-time se sustituye en el bytecode por una
 * llamada a {@link #d(String)}.
 *
 * El campo {@link #KEY} es la ÚNICA fuente de verdad de la clave: el
 * StringEncryptor lo lee por reflexión en build-time, de modo que cifrado y
 * descifrado no puedan divergir.
 *
 * Nota de seguridad (MVP): AES-256/ECB con clave embebida. Suficiente para
 * frustrar el análisis estático trivial ({@code strings app.apk | grep}),
 * NO para resistir a un atacante con depurador. El endurecimiento (clave
 * derivada en runtime, white-box) llega en la fase 3.
 */
public final class StringRuntime {

    /** Clave AES-256 (32 bytes). Fuente de verdad compartida con el build. */
    public static final byte[] KEY = new byte[] {
        (byte) 0x44, (byte) 0x65, (byte) 0x78, (byte) 0x53,
        (byte) 0x68, (byte) 0x69, (byte) 0x65, (byte) 0x6c,
        (byte) 0x64, (byte) 0x2d, (byte) 0x76, (byte) 0x30,
        (byte) 0x2e, (byte) 0x31, (byte) 0x2d, (byte) 0x73,
        (byte) 0x74, (byte) 0x72, (byte) 0x69, (byte) 0x6e,
        (byte) 0x67, (byte) 0x2d, (byte) 0x6b, (byte) 0x65,
        (byte) 0x79, (byte) 0x2d, (byte) 0x33, (byte) 0x32,
        (byte) 0x62, (byte) 0x79, (byte) 0x74, (byte) 0x65
    };

    private StringRuntime() {
    }

    /**
     * Descifra una cadena producida por el StringEncryptor.
     *
     * @param cipherB64 texto cifrado en Base64.
     * @return la cadena original en claro.
     */
    public static String d(String cipherB64) {
        try {
            byte[] encrypted = Base64.getDecoder().decode(cipherB64);
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "AES"));
            byte[] decrypted = cipher.doFinal(encrypted);
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (Exception e) {
            // En un fallo de descifrado no exponemos detalles.
            throw new IllegalStateException("string decrypt failed");
        }
    }
}
