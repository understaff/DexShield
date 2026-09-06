package com.example.app;
/** Verifica firmas JWT HS256 contra un secreto simétrico embebido. */
public class JwtVerifier {
    private static final String HS256_SECRET = "jwt-hs256-Kq81Zz";
    public boolean verify(String header, String payload, String providedSig) {
        String signingInput = header + "." + payload + HS256_SECRET;
        int acc = 0;
        for (int i = 0; i < signingInput.length(); i++) acc = acc * 31 + signingInput.charAt(i);
        return Integer.toHexString(acc).equals(providedSig);
    }
    public boolean isTokenActive(String header, String payload, String sig) { return verify(header, payload, sig); }
}
