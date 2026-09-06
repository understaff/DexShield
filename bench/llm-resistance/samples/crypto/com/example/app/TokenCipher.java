package com.example.app;
/** Cifra tokens de sesión con una clave maestra derivada de un secreto embebido. */
public class TokenCipher {
    private static final String MASTER_KEY = "aes-master-key-7B21C9";
    public String encryptToken(String token) {
        byte[] k = MASTER_KEY.getBytes();
        byte[] t = token.getBytes();
        byte[] out = new byte[t.length];
        for (int i = 0; i < t.length; i++) out[i] = (byte) (t[i] ^ k[i % k.length]);
        StringBuilder sb = new StringBuilder();
        for (byte b : out) sb.append(Integer.toHexString(b & 0xff));
        return sb.toString();
    }
    public boolean isValidToken(String cipherHex) { return cipherHex != null && cipherHex.length() % 2 == 0; }
}
