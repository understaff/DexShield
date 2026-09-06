package com.dexshield.transforms.rasp

/**
 * Metadatos y acceso al runtime de detección
 * (`com.dexshield.runtime.DetectionRuntime`, escrito en Java).
 */
object DetectionRuntimeRef {

    const val INTERNAL_NAME = "com/dexshield/runtime/DetectionRuntime"
    const val DETECT_NAME = "detect"
    const val DETECT_DESC = "()I"
    const val ON_THREAT_NAME = "onThreat"
    const val ON_THREAT_DESC = "(I)V"

    /** Bytecode compilado del runtime, para inyectarlo en el pool de salida. */
    fun loadBytecode(): ByteArray {
        val resource = "$INTERNAL_NAME.class"
        val stream = javaClass.classLoader.getResourceAsStream(resource)
            ?: error("No se encontró el bytecode del runtime RASP en el classpath: $resource")
        return stream.use { it.readBytes() }
    }
}
