package com.sample;

/**
 * Clase de ayuda. Su nombre NO está en `keep`, así que DexShield la renombra.
 *
 * Demuestra el alcance actual del cifrado de strings:
 *   - {@link #token()} devuelve un literal directo → SÍ se cifra (LDC).
 *   - {@link #greet(String)} concatena → el literal "Hola, " viaja en un
 *     invokedynamic y NO se cifra (limitación conocida del MVP).
 */
public class Greeter {

    public String greet(String name) {
        // Concatenación: javac usa invokedynamic; "Hola, " sobrevive sin cifrar.
        return "Hola, " + name + "!";
    }

    public String token() {
        // Literal directo: se cifra con AES y se descifra en runtime.
        return "SECRET_API_TOKEN_do_not_ship_in_clear";
    }
}
