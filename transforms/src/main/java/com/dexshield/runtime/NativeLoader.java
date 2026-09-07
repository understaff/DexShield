package com.dexshield.runtime;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Carga de librerías nativas cifradas por DexShield. En vez de
 * {@code System.loadLibrary("x")}, la app llama {@code NativeLoader.load("x")}:
 * lee el `.so` cifrado desde los assets, lo descifra a un archivo privado de la
 * app y hace {@code System.load(path)}. La clave se deriva de un seed de 8 bytes
 * horneado aquí (no viaja en claro).
 *
 * El Context se obtiene por reflexión ({@code ActivityThread.currentApplication})
 * para no cambiar la firma de las llamadas de carga.
 */
public final class NativeLoader {
    private NativeLoader() {}

    /** Marcador de 8 bytes del seed; DexShield lo reemplaza al proteger. */
    private static final byte[] SEED = new byte[]{'D','X','S','H','N','A','T','0'};
    private static final String ASSET_DIR = "dexshield-nat";

    /** Carga la librería [name] (sin 'lib' ni '.so'), descifrándola desde assets.
     *  Si no hay asset cifrado para ella (p. ej. una lib que no se cifró), cae a
     *  {@code System.loadLibrary}, de modo que reescribir TODAS las llamadas es seguro. */
    public static synchronized void load(String name) {
        try {
            Object ctx = currentApplication();
            String abi = primaryAbi();
            byte[] enc;
            try {
                enc = readAsset(ctx, ASSET_DIR + "/" + abi + "/" + name);
            } catch (Exception noAsset) {
                System.loadLibrary(name); // no cifrada: carga normal
                return;
            }
            byte[] so = decrypt(enc, deriveKey());
            File dir = new File(codeCacheDir(ctx), "dexshield-nat");
            dir.mkdirs();
            File out = new File(dir, "lib" + name + ".so");
            FileOutputStream fos = new FileOutputStream(out);
            fos.write(so); fos.close();
            System.load(out.getAbsolutePath());
        } catch (Throwable t) {
            throw new UnsatisfiedLinkError("NativeLoader: no se pudo cargar '" + name + "': " + t);
        }
    }

    private static byte[] deriveKey() throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(SEED);
        md.update("dexshield-native-key".getBytes("US-ASCII"));
        return md.digest();
    }

    static byte[] decrypt(byte[] blob, byte[] key) throws Exception {
        byte[] iv = new byte[16];
        System.arraycopy(blob, 0, iv, 0, 16);
        byte[] ct = new byte[blob.length - 16];
        System.arraycopy(blob, 16, ct, 0, ct.length);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(ct);
    }

    // ---- Puentes a Android por reflexión (sin depender del SDK en build) ----

    private static Object currentApplication() throws Exception {
        Class<?> at = Class.forName("android.app.ActivityThread");
        Method m = at.getMethod("currentApplication");
        return m.invoke(null);
    }

    private static String primaryAbi() throws Exception {
        Class<?> build = Class.forName("android.os.Build");
        String[] abis = (String[]) build.getField("SUPPORTED_ABIS").get(null);
        return (abis != null && abis.length > 0) ? abis[0] : "arm64-v8a";
    }

    private static File codeCacheDir(Object ctx) throws Exception {
        Method m = ctx.getClass().getMethod("getCodeCacheDir");
        return (File) m.invoke(ctx);
    }

    private static byte[] readAsset(Object ctx, String path) throws Exception {
        Object assets = ctx.getClass().getMethod("getAssets").invoke(ctx);
        InputStream in = (InputStream) assets.getClass().getMethod("open", String.class).invoke(assets, path);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        return bos.toByteArray();
    }
}
