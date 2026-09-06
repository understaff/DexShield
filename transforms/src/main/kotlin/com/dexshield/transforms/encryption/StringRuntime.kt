package com.dexshield.transforms.encryption

/**
 * Metadatos y utilidades de acceso al runtime de descifrado
 * (`com.dexshield.runtime.StringRuntime`, escrito en Java).
 *
 * Centraliza los nombres internos JVM y la lectura del bytecode/clave del
 * runtime desde el classpath del build, para que el [StringEncryptor] no los
 * hardcodee dispersos.
 */
object StringRuntimeRef {

    const val INTERNAL_NAME = "com/dexshield/runtime/StringRuntime"
    const val DECRYPT_NAME = "d"
    const val DECRYPT_DESC = "(Ljava/lang/String;)Ljava/lang/String;"

    private const val CLASS_NAME = "com.dexshield.runtime.StringRuntime"

    /** Lee la clave AES del runtime por reflexión (única fuente de verdad). */
    fun loadKey(): ByteArray {
        val clazz = Class.forName(CLASS_NAME)
        val field = clazz.getField("KEY")
        return (field.get(null) as ByteArray).copyOf()
    }

    /** Bytecode compilado del runtime, para inyectarlo en el pool de salida. */
    fun loadBytecode(): ByteArray {
        val resource = "$INTERNAL_NAME.class"
        val stream = javaClass.classLoader.getResourceAsStream(resource)
            ?: error("No se encontró el bytecode del runtime en el classpath: $resource")
        return stream.use { it.readBytes() }
    }
}
