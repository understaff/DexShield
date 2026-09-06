package com.sample;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/** App de ejemplo protegida con DexShield. */
public class App {
    public static void main(String[] args) throws Exception {
        Greeter greeter = new Greeter();
        System.out.println(greeter.greet("mundo"));
        // El token va cifrado en el .class y se descifra aquí de forma transparente.
        System.out.println("token = " + greeter.token());
        // El asset va cifrado en el JAR; la llamada getResourceAsStream se
        // reescribe para descifrarlo de forma transparente en runtime.
        System.out.println("asset = " + readAsset("/assets/config.txt"));
    }

    private static String readAsset(String path) throws Exception {
        try (InputStream in = App.class.getResourceAsStream(path)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
            }
            return out.toString("UTF-8").trim();
        }
    }
}
