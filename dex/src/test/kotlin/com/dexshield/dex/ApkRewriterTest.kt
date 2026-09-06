package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

private fun res(name: String): ByteArray =
    ApkRewriterTest::class.java.getResourceAsStream(name)!!.use { it.readBytes() }

/** Construye un "APK" mínimo (zip) con un classes.dex y un par de entradas más. */
private fun buildApk(dir: File): File {
    val apk = File(dir, "in.apk")
    ZipOutputStream(apk.outputStream()).use { zip ->
        zip.putNextEntry(ZipEntry("classes.dex")); zip.write(res("/fixture-debug.dex")); zip.closeEntry()
        zip.putNextEntry(ZipEntry("AndroidManifest.xml")); zip.write(byteArrayOf(3, 0, 8)); zip.closeEntry()
        zip.putNextEntry(ZipEntry("META-INF/CERT.RSA")); zip.write(byteArrayOf(1, 2, 3)); zip.closeEntry()
        zip.putNextEntry(ZipEntry("META-INF/MANIFEST.MF")); zip.write("Manifest-Version: 1.0".toByteArray()); zip.closeEntry()
    }
    return apk
}

class ApkRewriterTest : StringSpec({

    "strip-debug reescribe el DEX, copia el resto y elimina la firma v1" {
        val tmp = File(System.getProperty("java.io.tmpdir"), "dxtest-" + System.nanoTime()).apply { mkdirs() }
        try {
            val apk = buildApk(tmp)
            val out = File(tmp, "out.apk")

            val result = ApkRewriter.stripDebugInfo(apk, out)

            result.dexRewritten shouldBe 1
            result.signatureRemoved.shouldBeTrue()

            ZipFile(out).use { zip ->
                val names = zip.entries().asSequence().map { it.name }.toSet()
                // Firma v1 fuera, manifest de recursos dentro.
                names.contains("META-INF/CERT.RSA") shouldBe false
                names.contains("META-INF/MANIFEST.MF") shouldBe false
                names.contains("AndroidManifest.xml") shouldBe true
                names.contains("classes.dex") shouldBe true

                // El DEX de salida no tiene debug y sigue siendo válido.
                val dexBytes = zip.getInputStream(zip.getEntry("classes.dex")).use { it.readBytes() }
                DexFile.parse(dexBytes).classes.size shouldBe 2
            }
        } finally {
            tmp.deleteRecursively()
        }
    }
})
