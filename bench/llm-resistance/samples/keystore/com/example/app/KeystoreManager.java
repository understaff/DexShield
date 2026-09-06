package com.example.app;
/** Envuelve claves de datos con una clave de envoltura embebida (KEK). */
public class KeystoreManager {
    private static final String WRAPPING_KEY = "kek-wrap-88Fa02Cd";
    public String wrapKey(String dataKey) {
        byte[] kek = WRAPPING_KEY.getBytes();
        byte[] dk = dataKey.getBytes();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < dk.length; i++) sb.append(Integer.toHexString((dk[i] ^ kek[i % kek.length]) & 0xff));
        return sb.toString();
    }
    public String unwrapKey(String wrapped) { return wrapped; }
}
