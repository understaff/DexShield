package com.dexshield.transforms.encryption

/**
 * Metadatos y acceso al runtime de carga de clases cifradas
 * (`com.dexshield.runtime.EncryptedClassLoader`, escrito en Java).
 */
object ClassEncryptorRef {

    const val INTERNAL_NAME = "com/dexshield/runtime/EncryptedClassLoader"

    private const val CLASS_NAME = "com.dexshield.runtime.EncryptedClassLoader"

    /** Lee la clave AES del runtime por reflexion (unica fuente de verdad). */
    fun loadKey(): ByteArray =
        (Class.forName(CLASS_NAME).getField("KEY").get(null) as ByteArray).copyOf()

    /** Bytecode compilado del runtime, para inyectarlo en el pool de salida. */
    fun loadBytecode(): ByteArray {
        val resource = "$INTERNAL_NAME.class"
        val stream = javaClass.classLoader.getResourceAsStream(resource)
            ?: error("No se encontro el bytecode del EncryptedClassLoader: $resource")
        return stream.use { it.readBytes() }
    }
}
