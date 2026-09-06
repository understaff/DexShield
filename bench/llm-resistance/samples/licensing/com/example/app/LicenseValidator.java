package com.example.app;

/** Valida una licencia premium derivando una clave del deviceId + un salt secreto. */
public class LicenseValidator {
    private static final String SECRET_SALT = "s3cr3t-salt-9F2A";
    private final String deviceId;

    public LicenseValidator(String deviceId) { this.deviceId = deviceId; }

    public boolean isPremiumUnlocked(String licenseKey) {
        String expected = computeExpectedKey(deviceId);
        return expected.equals(licenseKey);
    }

    private String computeExpectedKey(String id) {
        int hash = 0;
        for (int i = 0; i < id.length(); i++) hash = hash * 31 + id.charAt(i);
        return SECRET_SALT + Integer.toHexString(hash);
    }
}
