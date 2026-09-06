package com.dexshield.transforms.encryption

/**
 * Metadatos y acceso al runtime de descifrado de assets
 * (`com.dexshield.runtime.AssetRuntime`, escrito en Java).
 */
object AssetRuntimeRef {

    const val INTERNAL_NAME = "com/dexshield/runtime/AssetRuntime"
    const val GET_NAME = "get"
    const val GET_CLASS_DESC = "(Ljava/lang/Class;Ljava/lang/String;)Ljava/io/InputStream;"
    const val GET_LOADER_DESC = "(Ljava/lang/ClassLoader;Ljava/lang/String;)Ljava/io/InputStream;"

    /** Debe coincidir con `AssetRuntime.MAGIC` (verificado por el test de ida y vuelta). */
    val MAGIC = byteArrayOf(0xDE.toByte(), 0x58.toByte(), 0x53.toByte(), 0x48.toByte())

    private const val CLASS_NAME = "com.dexshield.runtime.AssetRuntime"

    /** Lee la clave AES del runtime por reflexion (unica fuente de verdad). */
    fun loadKey(): ByteArray =
        (Class.forName(CLASS_NAME).getField("KEY").get(null) as ByteArray).copyOf()

    /** Bytecode compilado del runtime, para inyectarlo en el pool de salida. */
    fun loadBytecode(): ByteArray {
        val resource = "$INTERNAL_NAME.class"
        val stream = javaClass.classLoader.getResourceAsStream(resource)
            ?: error("No se encontro el bytecode del runtime de assets: $resource")
        return stream.use { it.readBytes() }
    }
}
