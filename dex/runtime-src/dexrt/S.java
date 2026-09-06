package dexrt;

import android.util.Base64;

import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Runtime de descifrado de strings inyectado por DexShield (DEX backend).
 *
 * La clave AES-256 NO se almacena en el DEX. En su lugar se hornea un SEED de
 * 8 bytes (marcador "DXSHSEED", parcheado por build por DexStringEncryptor) y la
 * clave se DERIVA en tiempo de carga: K = SHA-256(seed || "dexshield-dex-string-key"),
 * espejo exacto de DexStringEncryptor.deriveKey(). Así un dump estático del DEX
 * (p.ej. `strings`) no revela la clave: hay que reimplementar la derivación.
 *
 * Recompilar tras editar:
 *   javac -source 8 -target 8 -cp <android.jar> -d out dexrt/S.java
 *   d8 --min-api 21 --output out out/dexrt/S.class   (classes.dex -> stringrt.dex)
 */
public class S {
    static final byte[] K;

    static {
        byte[] k;
        try {
            // Marcador de 8 bytes; DexStringEncryptor lo reemplaza por los 8
            // bytes little-endian del seed de build antes de inyectar el runtime.
            byte[] seed = {'D', 'X', 'S', 'H', 'S', 'E', 'E', 'D'};
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(seed);
            md.update("dexshield-dex-string-key".getBytes("US-ASCII"));
            k = md.digest();
        } catch (Exception e) {
            k = new byte[32];
        }
        K = k;
    }

    public static String d(String s) {
        try {
            byte[] ct = Base64.decode(s, 0);
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(K, "AES"));
            return new String(c.doFinal(ct), "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }
}
