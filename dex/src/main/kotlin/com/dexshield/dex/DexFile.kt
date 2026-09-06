package com.dexshield.dex

/**
 * Modelo de solo lectura de un fichero `.dex` (Dalvik Executable).
 *
 * Parser autocontenido, sin dependencias, orientado a **análisis** del DEX
 * final de un APK (post-D8/R8): inventario de clases, métodos y strings, y
 * heurísticas de ofuscación. La reescritura de bytecode Dalvik (mutación) no
 * entra aquí: requiere un ensamblador Dalvik (dexlib2/R8) y llegará como una
 * capa aparte.
 *
 * @see DexAnalysis para el resumen de alto nivel.
 */
class DexFile private constructor(
    /** Versión del formato, p. ej. "035", "039". */
    val version: String,
    /** Todas las cadenas del string pool, en orden de índice. */
    val strings: List<String>,
    /** Descriptores de tipo (`Lcom/foo/Bar;`) en orden de type_id. */
    val typeDescriptors: List<String>,
    /** Definiciones de clase declaradas en este DEX. */
    val classes: List<DexClass>,
    /** Nº total de referencias a método (header.method_ids_size). */
    val methodRefCount: Int,
    /** Nº total de referencias a campo (header.field_ids_size). */
    val fieldRefCount: Int
) {

    companion object {

        private val MAGIC = byteArrayOf(0x64, 0x65, 0x78, 0x0A) // "dex\n"
        const val HEADER_SIZE = 0x70

        /** Parsea un `.dex` completo desde su contenido en bytes. */
        fun parse(bytes: ByteArray): DexFile {
            require(bytes.size >= HEADER_SIZE) { "DEX truncado: ${bytes.size} bytes" }
            val b = DexBytes(bytes)

            // --- magic + versión ---
            for (i in MAGIC.indices) {
                require(bytes[i] == MAGIC[i]) { "Magic DEX inválido en el offset $i" }
            }
            val version = String(bytes, 4, 3, Charsets.US_ASCII) // "035".."0XY"

            // --- header ---
            b.seek(8)
            b.u4()                       // checksum (Adler-32) — no verificado aquí
            b.seek(b.pos + 20)           // signature[20] (SHA-1)
            b.u4()                       // file_size
            val headerSize = b.u4()
            require(headerSize == HEADER_SIZE) { "header_size inesperado: $headerSize" }
            val endian = b.u4()
            require(endian == 0x12345678) { "endian_tag no soportado: ${Integer.toHexString(endian)}" }
            b.u4(); b.u4()               // link_size, link_off
            b.u4()                       // map_off
            val stringIdsSize = b.u4()
            val stringIdsOff = b.u4()
            val typeIdsSize = b.u4()
            val typeIdsOff = b.u4()
            b.u4(); b.u4()               // proto_ids_size, proto_ids_off
            val fieldIdsSize = b.u4()
            b.u4()                       // field_ids_off
            val methodIdsSize = b.u4()
            b.u4()                       // method_ids_off
            val classDefsSize = b.u4()
            val classDefsOff = b.u4()

            // --- string pool ---
            val strings = ArrayList<String>(stringIdsSize)
            for (i in 0 until stringIdsSize) {
                b.seek(stringIdsOff + i * 4)
                val dataOff = b.u4()
                b.seek(dataOff)
                val utf16Units = b.uleb128()           // longitud lógica (unidades UTF-16)
                // El campo byteLen real no se conoce sin escanear; leemos hasta NUL
                // usando utf16Units como cota superior segura del nº de caracteres.
                strings.add(readMutf8Terminated(b, utf16Units))
            }

            // --- type ids (índice -> string) ---
            val typeDescriptors = ArrayList<String>(typeIdsSize)
            for (i in 0 until typeIdsSize) {
                b.seek(typeIdsOff + i * 4)
                val stringIdx = b.u4()
                typeDescriptors.add(strings.getOrElse(stringIdx) { "?" })
            }

            // --- class defs ---
            val classes = ArrayList<DexClass>(classDefsSize)
            for (i in 0 until classDefsSize) {
                b.seek(classDefsOff + i * 32)
                val classIdx = b.u4()
                val accessFlags = b.u4()
                val superclassIdx = b.u4()
                b.u4()                    // interfaces_off
                val sourceFileIdx = b.u4()
                b.u4(); b.u4(); b.u4()    // annotations_off, class_data_off, static_values_off

                val descriptor = typeDescriptors.getOrElse(classIdx) { "?" }
                val superDescriptor =
                    if (superclassIdx == -1 /* NO_INDEX */) null
                    else typeDescriptors.getOrElse(superclassIdx) { null }
                val sourceFile =
                    if (sourceFileIdx == -1) null else strings.getOrElse(sourceFileIdx) { null }

                classes.add(
                    DexClass(
                        descriptor = descriptor,
                        superDescriptor = superDescriptor,
                        accessFlags = accessFlags,
                        sourceFile = sourceFile
                    )
                )
            }

            return DexFile(
                version = version,
                strings = strings,
                typeDescriptors = typeDescriptors,
                classes = classes,
                methodRefCount = methodIdsSize,
                fieldRefCount = fieldIdsSize
            )
        }

        /**
         * Lee una cadena MUTF-8 terminada en NUL. [utf16Units] es la longitud
         * lógica declarada; escaneamos byte a byte hasta el `0x00` terminador,
         * respetando la codificación de NUL embebido (`0xC0 0x80`).
         */
        private fun readMutf8Terminated(b: DexBytes, utf16Units: Int): String {
            val start = b.pos
            var p = b.pos
            val data = b.data
            // Localiza el NUL terminador (byte 0x00 crudo; el NUL embebido es 0xC0 0x80).
            while (p < data.size && data[p].toInt() != 0) p++
            val byteLen = p - start
            val s = b.mutf8(byteLen)
            // Truncado defensivo a la longitud lógica declarada.
            return if (s.length > utf16Units) s.substring(0, utf16Units) else s
        }
    }

    /** Convierte un descriptor de tipo (`Lcom/foo/Bar;`) a nombre binario `com.foo.Bar`. */
    fun descriptorToBinaryName(descriptor: String): String = descriptorToName(descriptor)
}

/** Una clase declarada en el DEX. */
data class DexClass(
    val descriptor: String,
    val superDescriptor: String?,
    val accessFlags: Int,
    val sourceFile: String?
) {
    /** Nombre binario: `com.foo.Bar`. */
    val binaryName: String get() = descriptorToName(descriptor)

    val isPublic: Boolean get() = accessFlags and 0x0001 != 0
    val isInterface: Boolean get() = accessFlags and 0x0200 != 0
    val isEnum: Boolean get() = accessFlags and 0x4000 != 0
}

/** `Lcom/foo/Bar;` -> `com.foo.Bar`; arrays y primitivos se dejan legibles. */
internal fun descriptorToName(descriptor: String): String {
    if (descriptor.isEmpty()) return descriptor
    return when (descriptor[0]) {
        'L' -> descriptor.substring(1, descriptor.length - 1).replace('/', '.')
        '[' -> descriptorToName(descriptor.substring(1)) + "[]"
        else -> descriptor
    }
}
