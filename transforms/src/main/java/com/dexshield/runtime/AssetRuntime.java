package com.dexshield.runtime;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * Runtime de descifrado de recursos (assets) inyectado en la app protegida.
 *
 * Java puro, sin dependencias. El {@code AssetEncryptor} cifra los recursos que
 * coinciden con el patron configurado (anteponiendo {@link #MAGIC}) y reescribe
 * las llamadas {@code Class.getResourceAsStream}/{@code ClassLoader.getResourceAsStream}
 * para que pasen por {@link #get}. Aqui se lee el recurso y, si lleva el magic,
 * se descifra; si no, se devuelve intacto (asi conviven recursos cifrados y no).
 */
public final class AssetRuntime {

    /** Marca de recurso cifrado por DexShield. */
    private static final byte[] MAGIC = {(byte) 0xDE, (byte) 0x58, (byte) 0x53, (byte) 0x48};

    /** Clave AES-256 embebida (fuente de verdad, leida por el build via reflexion). */
    public static final byte[] KEY = new byte[] {
        (byte) 0x61, (byte) 0x73, (byte) 0x73, (byte) 0x65,
        (byte) 0x74, (byte) 0x2d, (byte) 0x64, (byte) 0x78,
        (byte) 0x73, (byte) 0x68, (byte) 0x2d, (byte) 0x61,
        (byte) 0x65, (byte) 0x73, (byte) 0x32, (byte) 0x35,
        (byte) 0x36, (byte) 0x2d, (byte) 0x72, (byte) 0x65,
        (byte) 0x73, (byte) 0x6f, (byte) 0x75, (byte) 0x72,
        (byte) 0x63, (byte) 0x65, (byte) 0x2d, (byte) 0x6b,
        (byte) 0x65, (byte) 0x79, (byte) 0x21, (byte) 0x21
    };

    private AssetRuntime() {
    }

    /** Reemplaza {@code clazz.getResourceAsStream(name)}. */
    public static InputStream get(Class<?> clazz, String name) {
        return decrypt(clazz.getResourceAsStream(name));
    }

    /** Reemplaza {@code loader.getResourceAsStream(name)}. */
    public static InputStream get(ClassLoader loader, String name) {
        return decrypt(loader.getResourceAsStream(name));
    }

    private static InputStream decrypt(InputStream in) {
        if (in == null) return null;
        try {
            byte[] data = readAll(in);
            if (!hasMagic(data)) {
                return new ByteArrayInputStream(data); // recurso no cifrado
            }
            byte[] encrypted = new byte[data.length - MAGIC.length];
            System.arraycopy(data, MAGIC.length, encrypted, 0, encrypted.length);
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "AES"));
            return new ByteArrayInputStream(cipher.doFinal(encrypted));
        } catch (Exception e) {
            throw new IllegalStateException("asset decrypt failed");
        }
    }

    private static boolean hasMagic(byte[] data) {
        if (data.length < MAGIC.length) return false;
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) return false;
        }
        return true;
    }

    private static byte[] readAll(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
        }
        in.close();
        return out.toByteArray();
    }
}
