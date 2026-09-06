package com.dexshield.runtime;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * ClassLoader que carga clases cifradas por el {@code ClassEncryptor}.
 *
 * Cada clase cifrada se guarda en el JAR/APK como un recurso
 * {@code <ruta-interna>.dxenc} (AES-256). Cuando se pide cargar una clase que
 * no esta como {@code .class} en claro, este loader busca su recurso
 * {@code .dxenc}, lo descifra y lo define en memoria.
 *
 * Java puro, sin dependencias, autoinyectado en la app protegida.
 *
 * INTEGRACION: el cifrado de clases NO es transparente por si solo -- las
 * clases cifradas deben cargarse a traves de este loader. En una app hay que
 * instalarlo en el arranque (p. ej. como Thread context classloader o cargando
 * el punto de entrada a traves de el). La instalacion automatica depende de la
 * plataforma (en Android via DexClassLoader) y es un paso posterior.
 */
public class EncryptedClassLoader extends ClassLoader {

    private static final String SUFFIX = ".dxenc";

    /** Clave AES-256 embebida (fuente de verdad, leida por el build via reflexion). */
    public static final byte[] KEY = new byte[] {
        (byte) 0x63, (byte) 0x6c, (byte) 0x61, (byte) 0x73,
        (byte) 0x73, (byte) 0x2d, (byte) 0x64, (byte) 0x78,
        (byte) 0x73, (byte) 0x68, (byte) 0x2d, (byte) 0x61,
        (byte) 0x65, (byte) 0x73, (byte) 0x32, (byte) 0x35,
        (byte) 0x36, (byte) 0x2d, (byte) 0x63, (byte) 0x6c,
        (byte) 0x61, (byte) 0x73, (byte) 0x73, (byte) 0x2d,
        (byte) 0x6b, (byte) 0x65, (byte) 0x79, (byte) 0x2d,
        (byte) 0x33, (byte) 0x32, (byte) 0x21, (byte) 0x21
    };

    public EncryptedClassLoader(ClassLoader parent) {
        super(parent);
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        String resource = name.replace('.', '/') + SUFFIX;
        InputStream in = getResourceAsStream(resource);
        if (in == null) {
            throw new ClassNotFoundException(name);
        }
        try {
            byte[] decrypted = decrypt(readAll(in));
            return defineClass(name, decrypted, 0, decrypted.length);
        } catch (ClassNotFoundException e) {
            throw e;
        } catch (Exception e) {
            throw new ClassNotFoundException(name, e);
        }
    }

    private static byte[] decrypt(byte[] encrypted) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(KEY, "AES"));
        return cipher.doFinal(encrypted);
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
