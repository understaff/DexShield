package com.dexshield.dex

import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.shouldBe
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

private fun res(name: String): ByteArray =
    ApkProtectorTest::class.java.getResourceAsStream(name)!!.use { it.readBytes() }

private fun buildApk(dir: File, dexResource: String): File {
    val apk = File(dir, "in.apk")
    ZipOutputStream(apk.outputStream()).use { zip ->
        zip.putNextEntry(ZipEntry("classes.dex")); zip.write(res(dexResource)); zip.closeEntry()
        zip.putNextEntry(ZipEntry("META-INF/CERT.RSA")); zip.write(byteArrayOf(1)); zip.closeEntry()
    }
    return apk
}

class ApkProtectorTest : StringSpec({

    "el pipeline completo aplica todas las transformaciones y produce un DEX válido" {
        val tmp = File(System.getProperty("java.io.tmpdir"), "dxprot-" + System.nanoTime()).apply { mkdirs() }
        try {
            val apk = buildApk(tmp, "/fixture-hierarchy.dex")
            val out = File(tmp, "out.apk")

            val result = ApkProtector.protect(apk, out, ApkProtector.Options(keep = listOf("Main")))

            // Se aplicó al menos rename de clases, virtuales y strings.
            result.stats.classesRenamed shouldBeGreaterThan 0
            result.stats.virtualsRenamed shouldBeGreaterThan 0
            result.apk.signatureRemoved.shouldBeTrue()

            // El DEX resultante sigue siendo parseable y sin debug.
            ZipFile(out).use { zip ->
                val dexBytes = zip.getInputStream(zip.getEntry("classes.dex")).use { it.readBytes() }
                val parsed = DexFile.parse(dexBytes)
                parsed.version shouldBe "035"
                // runtime de strings inyectado, con nombre diversificado por
                // build (ya no la firma fija dexrt.S): paquete de 1 letra + 6
                // letras, p.ej. b.pwlrsu.
                parsed.classes.none { it.binaryName == "dexrt.S" }.shouldBeTrue()
                parsed.classes.any { Regex("^[a-z]\\.[a-z]{6}$").matches(it.binaryName) }.shouldBeTrue()
            }
        } finally {
            tmp.deleteRecursively()
        }
    }

    "preserva el paquete original al renombrar (no rompe acceso package-private)" {
        val result = DexRenamer().rename(res("/fixture.dex"))
        // com.example.demo.Greeter -> com.example.demo.<algo>
        result.mapping.forEach { (old, new) ->
            old.substringBeforeLast('.') shouldBe new.substringBeforeLast('.')
        }
    }
})
