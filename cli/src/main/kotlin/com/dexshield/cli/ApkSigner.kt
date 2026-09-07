package com.dexshield.cli

import java.io.File

/**
 * Re-firma opt-in del APK protegido. DexShield **no** maneja material de llave:
 * solo orquesta las herramientas oficiales del Android SDK (`zipalign` +
 * `apksigner`) con el keystore y credenciales que aporta el usuario. La contraseña
 * se pasa a `apksigner` con su propio esquema (`pass:` / `env:` / `file:` / `stdin`),
 * de modo que se puede evitar exponerla en la línea de comandos.
 *
 * Localización de las herramientas (en orden): `--build-tools`, luego
 * `ANDROID_HOME`/`ANDROID_SDK_ROOT`/`ANDROID_SDK`/`build-tools/<más reciente>`, y
 * por último el `PATH`.
 */
object ApkSigner {

    class SignException(msg: String) : RuntimeException(msg)

    /** Firma [apk] in situ (zipalign a un temporal + apksigner --out [apk]). */
    fun sign(
        apk: File,
        keystore: File,
        storePass: String?,
        keyAlias: String?,
        keyPass: String?,
        buildTools: File?,
        log: (String) -> Unit
    ) {
        require(apk.isFile) { "APK no encontrado: ${apk.path}" }
        require(keystore.isFile) { "Keystore no encontrado: ${keystore.path}" }
        val zipalign = tool("zipalign", buildTools) ?: throw SignException(
            "No se encontró 'zipalign'. Pasa --build-tools <ruta a build-tools/<ver>> o configura ANDROID_HOME."
        )
        val apksigner = tool("apksigner", buildTools) ?: throw SignException(
            "No se encontró 'apksigner'. Pasa --build-tools <ruta a build-tools/<ver>> o configura ANDROID_HOME."
        )

        val aligned = File.createTempFile("dexshield-aligned-", ".apk").also { it.deleteOnExit() }
        run(listOf(zipalign.path, "-p", "-f", "4", apk.path, aligned.path))
        log("  zipalign ✓")

        val cmd = ArrayList<String>()
        cmd += apksigner.path; cmd += "sign"; cmd += "--ks"; cmd += keystore.path
        if (storePass != null) { cmd += "--ks-pass"; cmd += scheme(storePass) }
        if (keyAlias != null) { cmd += "--ks-key-alias"; cmd += keyAlias }
        if (keyPass != null) { cmd += "--key-pass"; cmd += scheme(keyPass) }
        cmd += "--out"; cmd += apk.path
        cmd += aligned.path
        run(cmd)
        aligned.delete()
        log("  apksigner ✓  →  ${apk.name} firmado")
    }

    /** Si el valor ya trae esquema (`pass:`/`env:`/`file:`/`stdin`), se respeta; si
     *  no, se envuelve como `pass:` (literal). Preferir `env:`/`file:` en CI. */
    private fun scheme(v: String): String =
        if (v.startsWith("pass:") || v.startsWith("env:") || v.startsWith("file:") || v == "stdin") v
        else "pass:$v"

    private fun tool(name: String, buildTools: File?): File? {
        val exe = if (isWindows()) "$name.bat" else name
        val exeAlt = "$name.exe"
        // 1) --build-tools explícito
        buildTools?.let { bt ->
            for (n in listOf(exe, exeAlt, name)) File(bt, n).let { if (it.isFile) return it }
        }
        // 2) Android SDK
        sdkBuildToolsLatest()?.let { bt ->
            for (n in listOf(exe, exeAlt, name)) File(bt, n).let { if (it.isFile) return it }
        }
        // 3) PATH
        return onPath(name) ?: onPath(exe) ?: onPath(exeAlt)
    }

    private fun sdkBuildToolsLatest(): File? {
        val sdk = listOf("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK")
            .mapNotNull { System.getenv(it) }.map { File(it) }.firstOrNull { it.isDirectory } ?: return null
        val bt = File(sdk, "build-tools")
        if (!bt.isDirectory) return null
        // "más reciente" por orden de versión semántica simple.
        return bt.listFiles { f -> f.isDirectory }?.maxByOrNull { versionKey(it.name) }
    }

    private fun versionKey(v: String): Long {
        val parts = v.split('.', '-').mapNotNull { it.toIntOrNull() }
        var k = 0L
        for (i in 0 until 3) k = k * 1000 + (parts.getOrElse(i) { 0 }).toLong()
        return k
    }

    private fun onPath(name: String): File? {
        val path = System.getenv("PATH") ?: return null
        val sep = if (isWindows()) ";" else ":"
        for (dir in path.split(sep)) {
            val f = File(dir, name)
            if (f.isFile && f.canExecute()) return f
        }
        return null
    }

    private fun isWindows() = System.getProperty("os.name").startsWith("Windows", ignoreCase = true)

    private fun run(cmd: List<String>) {
        val p = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        val code = p.waitFor()
        if (code != 0) throw SignException("Falló '${cmd.first().substringAfterLast(File.separatorChar)}' (código $code):\n$out")
    }
}
