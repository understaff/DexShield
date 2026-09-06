package com.example.app;
/** Deriva y verifica hashes de contraseña con un pepper del lado servidor embebido. */
public class PasswordHasher {
    private static final String SERVER_PEPPER = "pepper-D3f9A1b2";
    public String hashPassword(String password, String salt) {
        String material = salt + password + SERVER_PEPPER;
        long h = 1125899906842597L;
        for (int i = 0; i < material.length(); i++) h = 31 * h + material.charAt(i);
        return Long.toHexString(h);
    }
    public boolean verifyPassword(String password, String salt, String expected) {
        return hashPassword(password, salt).equals(expected);
    }
}
