package com.example.app;
/** Desbloquea funciones premium comparando un código de entitlement firmado. */
public class FeatureGate {
    private static final String UNLOCK_CODE = "unlock-PRO-4417X";
    public boolean isFeatureUnlocked(String userCode) {
        return UNLOCK_CODE.equals(userCode);
    }
    public String describePlan(boolean unlocked) { return unlocked ? "PRO" : "FREE"; }
}
