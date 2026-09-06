package com.sample;

/** App de ejemplo protegida con DexShield. */
public class App {
    public static void main(String[] args) {
        Greeter greeter = new Greeter();
        System.out.println(greeter.greet("mundo"));
        // El token va cifrado en el .class y se descifra aquí de forma transparente.
        System.out.println("token = " + greeter.token());
    }
}
