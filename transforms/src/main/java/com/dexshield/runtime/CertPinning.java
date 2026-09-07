package com.dexshield.runtime;

import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Certificate pinning en runtime, sin dependencias externas (solo JSSE). Fija el
 * hash SHA-256 del SubjectPublicKeyInfo (SPKI) del certificado del servidor — el
 * formato de pin estándar (HPKP): sobrevive a la renovación del certificado si se
 * mantiene la misma llave. La validación se hace **encima** de la validación de
 * plataforma (cadena/expiración/hostname siguen aplicando).
 *
 * Uso con HttpsURLConnection:
 * <pre>
 *   conn.setSSLSocketFactory(CertPinning.socketFactory(pins));
 * </pre>
 * Los pines (base64 de SHA-256 del SPKI) suelen incrustarse como String — y si la
 * app pasa por DexShield, el cifrado de strings los vuelve ilegibles en el APK.
 */
public final class CertPinning {
    private CertPinning() {}

    /** Pin (base64) del SPKI DER dado: {@code base64(sha256(spki))}. */
    public static String pinOfSpki(byte[] spkiDer) {
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(spkiDer);
            return Base64.getEncoder().encodeToString(h);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /** Pin (base64) de una llave pública (su encoding es el SPKI DER). */
    public static String pinOfKey(PublicKey key) {
        return pinOfSpki(key.getEncoded());
    }

    /** ¿Alguna llave de la cadena coincide con un pin esperado? */
    public static boolean chainMatches(X509Certificate[] chain, Set<String> pins) {
        if (chain == null) return false;
        for (X509Certificate c : chain) {
            if (pins.contains(pinOfKey(c.getPublicKey()))) return true;
        }
        return false;
    }

    /** TrustManager que primero valida con la plataforma y luego exige el pin. */
    public static X509TrustManager trustManager(final Set<String> pins) {
        final X509TrustManager platform = platformTrustManager();
        final Set<String> expected = new HashSet<String>(pins);
        return new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                platform.checkClientTrusted(chain, authType);
            }
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                platform.checkServerTrusted(chain, authType);      // cadena/expiración
                if (!chainMatches(chain, expected)) {              // + pin
                    throw new CertificateException("Certificate pinning: ningún pin coincide");
                }
            }
            @Override public X509Certificate[] getAcceptedIssuers() { return platform.getAcceptedIssuers(); }
        };
    }

    /** SSLSocketFactory con el pinning aplicado. */
    public static SSLSocketFactory socketFactory(Set<String> pins) {
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{ trustManager(pins) }, null);
            return ctx.getSocketFactory();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static X509TrustManager platformTrustManager() {
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((java.security.KeyStore) null);
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager) return (X509TrustManager) tm;
            }
            throw new IllegalStateException("Sin X509TrustManager de plataforma");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
