package com.example.app;
import java.io.File;
/** Detecta root buscando binarios su conocidos antes de permitir pagos. */
public class RootDetector {
    private static final String SU_PATH = "/system/xbin/su";
    public boolean isDeviceRooted() {
        String[] paths = { SU_PATH, "/system/bin/su", "/sbin/su" };
        for (String p : paths) if (new File(p).exists()) return true;
        return false;
    }
    public boolean allowSensitiveOp() { return !isDeviceRooted(); }
}
