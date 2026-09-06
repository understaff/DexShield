package com.dexshield.transforms.obfuscation

import java.io.File

/**
 * Escribe el `mapping.txt` compatible con el formato ProGuard/DexGuard, para
 * que la herramienta ReTrace pueda de-ofuscar stack traces.
 *
 * Formato de salida:
 * ```
 * com.example.Original -> com.example.a:
 *     void method() -> c
 *     int field -> b
 * ```
 *
 * Distingue clases de miembros por el valor ofuscado: una clase conserva su
 * paquete (`com.example.a`, con punto), mientras un miembro se ofusca a un
 * nombre simple (`c`, sin punto).
 */
class MappingWriter {

    /**
     * @param mapping mapa `original -> ofuscado` en notación con puntos, tal
     *   como lo produce [NameObfuscator.mapping]. Las claves de miembros vienen
     *   como `clase.miembro` o `clase.miembro(desc)`.
     */
    fun write(mapping: Map<String, String>, output: File) {
        val classes = mapping.filter { (_, obf) -> obf.contains('.') }
        val members = mapping.filter { (_, obf) -> !obf.contains('.') }

        // Agrupar miembros por su clase contenedora (prefijo antes del último
        // '.' que precede al nombre del miembro).
        val membersByClass = members.entries.groupBy { (key, _) ->
            memberOwner(key)
        }

        output.bufferedWriter().use { w ->
            w.write("# Generado por DexShield\n")
            classes.toSortedMap().forEach { (original, obfuscated) ->
                w.write("$original -> $obfuscated:\n")
                membersByClass[original]?.forEach { (memberKey, memberObf) ->
                    val memberName = memberKey.removePrefix("$original.")
                    w.write("    $memberName -> $memberObf\n")
                }
            }
        }
    }

    /** De `com.example.MyClass.doWork()V` extrae `com.example.MyClass`. */
    private fun memberOwner(memberKey: String): String {
        val beforeDesc = memberKey.substringBefore('(')
        return beforeDesc.substringBeforeLast('.', beforeDesc)
    }
}
