// RASP nativo de DexShield.
//
// Detección de amenazas desde código nativo (mucho más difícil de hookear o
// parchear que el equivalente en Java/Kotlin, que un atacante desactiva con el
// mismo Frida que se pretende detectar). Expuesto por JNI a
// `com.dexshield.rasp.NativeRasp`.
//
// Flags (bitmask, alineado con DetectionRuntime de la capa Java):
//   FLAG_ROOT     = 1   binarios su/Magisk, test-keys
//   FLAG_EMULATOR = 2   props QEMU/goldfish/ranchu, pipes de dispositivo
//   FLAG_DEBUGGER = 4   ptrace/TracerPid
//   FLAG_HOOK     = 8   Frida / instrumentación dinámica
//   FLAG_TAMPER   = 16  firma no coincide (re-empaquetado)
//
// Sin dependencias fuera de la libc de Android y el JNI.

#include <jni.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>

namespace {

constexpr int FLAG_ROOT = 1;
constexpr int FLAG_EMULATOR = 2;
constexpr int FLAG_DEBUGGER = 4;
constexpr int FLAG_HOOK = 8;
constexpr int FLAG_TAMPER = 16;

// SHA-256 (hex minúsculas) del certificado de firma esperado. Placeholder que
// DexShield reescribe en el .so en tiempo de protección (rasp.signature). Vacío
// tras el marcador '@' => verificación de firma inactiva.
volatile char EXPECTED_SIG[80] =
    "@@DEXSHIELD_SIG_PLACEHOLDER_0000000000000000000000000000000000000000@@";

// ------------------------- SHA-256 (dominio público, compacto) -------------------------
struct Sha256 {
    uint32_t s[8];
    uint64_t len;
    uint8_t buf[64];
    uint32_t n;
};
static inline uint32_t ror(uint32_t x, int r) { return (x >> r) | (x << (32 - r)); }
static void sha_init(Sha256* c) {
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->s, iv, sizeof(iv)); c->len = 0; c->n = 0;
}
static void sha_block(Sha256* c, const uint8_t* p) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=c->s[0],b=c->s[1],cc=c->s[2],d=c->s[3],e=c->s[4],f=c->s[5],g=c->s[6],h=c->s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25), ch=(e&f)^(~e&g), t1=h+S1+ch+k[i]+w[i];
        uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22), mj=(a&b)^(a&cc)^(b&cc), t2=S0+mj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->s[0]+=a;c->s[1]+=b;c->s[2]+=cc;c->s[3]+=d;c->s[4]+=e;c->s[5]+=f;c->s[6]+=g;c->s[7]+=h;
}
static void sha_update(Sha256* c, const uint8_t* p, size_t n) {
    c->len += n;
    while (n) {
        size_t take = 64 - c->n; if (take > n) take = n;
        memcpy(c->buf + c->n, p, take); c->n += take; p += take; n -= take;
        if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
    }
}
static void sha_final(Sha256* c, uint8_t out[32]) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80;
    sha_update(c, &pad, 1);
    uint8_t z = 0; while (c->n != 56) sha_update(c, &z, 1);
    uint8_t lb[8]; for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - i*8));
    sha_update(c, lb, 8);
    for (int i = 0; i < 8; i++) { out[i*4]=c->s[i]>>24; out[i*4+1]=c->s[i]>>16; out[i*4+2]=c->s[i]>>8; out[i*4+3]=c->s[i]; }
}
static void sha256_raw(const uint8_t* data, size_t n, uint8_t out[32]) {
    Sha256 c; sha_init(&c); sha_update(&c, data, n); sha_final(&c, out);
}
static void sha256_hex(const uint8_t* data, size_t n, char hex[65]) {
    uint8_t d[32]; sha256_raw(data, n, d);
    static const char* H = "0123456789abcdef";
    for (int i = 0; i < 32; i++) { hex[i*2] = H[d[i]>>4]; hex[i*2+1] = H[d[i]&0xF]; }
    hex[64] = '\0';
}

// Secreto compartido con la capa Java (RaspBoot.ATTEST_K) para la atestación
// mutua reto-respuesta. Un hook/reemplazo genérico del .so (p.ej. Frida
// forzando detect()=0) no puede responder correctamente a un nonce aleatorio
// sin conocer esta clave y el algoritmo.
static const uint8_t ATTEST_K[16] = {
    0x9e, 0x3f, 0x77, 0xc1, 0x24, 0xab, 0x58, 0x06,
    0xd2, 0x1b, 0x4f, 0x90, 0x83, 0x6c, 0xe5, 0x11
};

// respuesta = primeros 8 bytes (LE) de SHA-256(ATTEST_K || nonce_LE).
static int64_t attest_response(int64_t nonce) {
    uint8_t buf[24];
    for (int i = 0; i < 16; i++) buf[i] = ATTEST_K[i];
    for (int i = 0; i < 8; i++) buf[16 + i] = (uint8_t)((uint64_t) nonce >> (i * 8));
    uint8_t d[32]; sha256_raw(buf, 24, d);
    int64_t r = 0;
    for (int i = 0; i < 8; i++) r |= ((int64_t)(d[i] & 0xFF)) << (i * 8);
    return r;
}

// ------------------------- lectura del certificado de firma v2 -------------------------
static inline uint32_t rd32(const uint8_t* p) { return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24); }
static inline uint64_t rd64(const uint8_t* p) { uint64_t v=0; for (int i=7;i>=0;i--) v=(v<<8)|p[i]; return v; }

// Localiza la ruta del base.apk mapeado en /proc/self/maps.
// /proc/self/maps de una app puede ser de cientos de KB: se lee LÍNEA a línea
// por bloques (con acarreo de la línea parcial) hasta encontrar "/base.apk".
static bool self_apk_path(char* out, size_t cap) {
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return false;
    char line[1024]; size_t ln = 0;
    char chunk[8192]; ssize_t n;
    bool found = false;
    while (!found && (n = read(fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char ch = chunk[i];
            if (ch == '\n' || ln == sizeof(line) - 1) {
                line[ln] = '\0';
                char* p = strstr(line, "/base.apk");
                if (p) {
                    char* start = p; while (start > line && *(start-1) != ' ') start--;
                    char* end = p + strlen("/base.apk");
                    size_t len = end - start;
                    if (len < cap) { memcpy(out, start, len); out[len] = '\0'; found = true; }
                }
                ln = 0;
            } else {
                line[ln++] = ch;
            }
        }
    }
    close(fd);
    return found;
}

// Extrae el 1er certificado DER del bloque de firma v2 del APK y lo hashea.
static bool apk_signing_cert_sha256(const char* path, char hexOut[65]) {
    int fd = open(path, O_RDONLY); if (fd < 0) return false;
    struct stat st; if (fstat(fd, &st) != 0 || st.st_size < 64) { close(fd); return false; }
    size_t size = (size_t) st.st_size;
    uint8_t* m = (uint8_t*) mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED) return false;
    bool ok = false;
    do {
        // localizar EOCD (0x06054b50) en los últimos ~64KB
        size_t scan = size < 65557 ? size : 65557;
        long eocd = -1;
        for (long i = (long)size - 22; i >= (long)(size - scan) && i >= 0; i--) {
            if (rd32(m + i) == 0x06054b50) { eocd = i; break; }
        }
        if (eocd < 0) break;
        uint32_t cdOffset = rd32(m + eocd + 16);
        if (cdOffset < 24 || cdOffset > size) break;
        // APK Signing Block: magic "APK Sig Block 42" en cdOffset-16
        if (memcmp(m + cdOffset - 16, "APK Sig Block 42", 16) != 0) break;
        uint64_t blockSize = rd64(m + cdOffset - 24);
        if (blockSize + 8 > cdOffset) break;
        size_t blockStart = cdOffset - (blockSize + 8);
        size_t p = blockStart + 8; // tras el 1er u64 size
        size_t pairsEnd = cdOffset - 24;
        while (p + 12 <= pairsEnd) {
            uint64_t pairLen = rd64(m + p);
            uint32_t id = rd32(m + p + 8);
            const uint8_t* val = m + p + 12;
            uint64_t valLen = pairLen - 4;
            if (id == 0x7109871a) { // APK Signature Scheme v2 Block
                // val: u32 signersLen | signer(u32 len){ signedData(u32 len){ digests(u32 len).. certs(u32 len){ cert(u32 len) DER } } }
                const uint8_t* q = val;
                uint32_t signersLen = rd32(q); q += 4;
                if (signersLen < 4) break;
                uint32_t signerLen = rd32(q); q += 4;      // 1er signer
                const uint8_t* sd = q;
                uint32_t sdLen = rd32(sd); sd += 4;         // signed data
                uint32_t digLen = rd32(sd); sd += 4 + digLen; // saltar digests
                uint32_t certsLen = rd32(sd); sd += 4;      // certificates
                uint32_t certLen = rd32(sd); sd += 4;       // 1er cert
                if (certLen > 0 && sd + certLen <= m + size) {
                    sha256_hex(sd, certLen, hexOut);
                    ok = true;
                }
                (void) signerLen; (void) sdLen; (void) certsLen; (void) valLen;
                break;
            }
            p += 8 + pairLen;
        }
    } while (false);
    munmap(m, size);
    return ok;
}

static bool is_repackaged() {
    // placeholder intacto (empieza por '@') o vacío => inactivo
    if (EXPECTED_SIG[0] == '@' || EXPECTED_SIG[0] == '\0') return false;
    char path[512];
    if (!self_apk_path(path, sizeof(path))) return false; // sin apk visible: no marcar
    char hex[65];
    if (!apk_signing_cert_sha256(path, hex)) return false;
    // comparar con el esperado (copiar de volatile a local)
    char expected[80]; for (int i = 0; i < 79; i++) expected[i] = EXPECTED_SIG[i]; expected[79] = '\0';
    return strncmp(hex, expected, 64) != 0;
}

// Lee /proc/self/status y devuelve el valor de TracerPid (0 = sin depurador).
int tracer_pid() {
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char* p = strstr(buf, "TracerPid:");
    if (!p) return 0;
    p += strlen("TracerPid:");
    return (int) strtol(p, nullptr, 10);
}

bool is_debugger_attached() {
    return tracer_pid() != 0;
}

// Escanea /proc/self/maps buscando firmas de Frida / instrumentación dinámica.
bool maps_contains_frida() {
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return false;
    static const char* needles[] = {
        "frida", "gum-js-loop", "gmain", "linjector", "frida-agent", "frida-gadget"
    };
    char buf[8192];
    ssize_t n;
    bool found = false;
    // Lectura por bloques; las líneas de maps son cortas, con solape para no
    // partir una firma entre bloques.
    char carry[64] = {0};
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        for (const char* needle : needles) {
            if (strstr(buf, needle) || (carry[0] && strstr(carry, needle))) { found = true; break; }
        }
        if (found) break;
        // guarda la cola por si una firma queda a caballo entre lecturas
        size_t keep = (size_t) n < sizeof(carry) - 1 ? (size_t) n : sizeof(carry) - 1;
        memcpy(carry, buf + n - keep, keep);
        carry[keep] = '\0';
    }
    close(fd);
    return found;
}

// El frida-server por defecto escucha en 127.0.0.1:27042.
bool frida_port_open() {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(27042);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    bool open = connect(sock, (sockaddr*) &addr, sizeof(addr)) == 0;
    close(sock);
    return open;
}

bool is_frida_present() {
    return maps_contains_frida() || frida_port_open();
}

// ---- Root (nativo: más difícil de neutralizar que la variante Java) ----
static bool path_exists(const char* p) {
    return access(p, F_OK) == 0;
}

static bool get_prop(const char* name, char* out, size_t cap) {
    char buf[PROP_VALUE_MAX];
    int n = __system_property_get(name, buf);
    if (n <= 0) { if (cap) out[0] = 0; return false; }
    size_t len = (size_t) n < cap - 1 ? (size_t) n : cap - 1;
    memcpy(out, buf, len); out[len] = 0;
    return true;
}

static bool prop_contains(const char* name, const char* needle) {
    char v[PROP_VALUE_MAX];
    if (!get_prop(name, v, sizeof(v))) return false;
    return strstr(v, needle) != nullptr;
}

bool is_rooted() {
    static const char* kSu[] = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/xbin/daemonsu", "/system/bin/.ext/.su", "/system/app/Superuser.apk",
        "/system/xbin/busybox", "/data/adb/magisk", "/sbin/.magisk", "/data/adb/su"
    };
    for (const char* p : kSu) if (path_exists(p)) return true;
    // Imagen de ingeniería: firmada con test-keys.
    if (prop_contains("ro.build.tags", "test-keys")) return true;
    // Magisk suele exponer ro.magisk.* / servicio.
    char v[PROP_VALUE_MAX];
    if (get_prop("ro.magisk.version", v, sizeof(v))) return true;
    return false;
}

// ---- Emulador (props QEMU/goldfish/ranchu + pipes de dispositivo) ----
bool is_emulator() {
    if (prop_contains("ro.kernel.qemu", "1")) return true;
    if (prop_contains("ro.hardware", "goldfish") || prop_contains("ro.hardware", "ranchu") ||
        prop_contains("ro.hardware", "vbox86")) return true;
    if (prop_contains("ro.product.model", "sdk") || prop_contains("ro.product.model", "Emulator") ||
        prop_contains("ro.product.model", "Android SDK built for")) return true;
    if (prop_contains("ro.build.fingerprint", "generic") || prop_contains("ro.product.device", "generic") ||
        prop_contains("ro.product.name", "sdk_")) return true;
    if (prop_contains("ro.bootloader", "unknown") && prop_contains("ro.hardware", "goldfish")) return true;
    if (path_exists("/dev/qemu_pipe") || path_exists("/dev/socket/qemud") ||
        path_exists("/dev/goldfish_pipe")) return true;
    return false;
}

int detect_flags() {
    int flags = 0;
    if (is_rooted()) flags |= FLAG_ROOT;
    if (is_emulator()) flags |= FLAG_EMULATOR;
    if (is_debugger_attached()) flags |= FLAG_DEBUGGER;
    if (is_frida_present()) flags |= FLAG_HOOK;
    if (is_repackaged()) flags |= FLAG_TAMPER;
    return flags;
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_dexshield_rasp_NativeRasp_detect(JNIEnv*, jclass) {
    return detect_flags();
}

JNIEXPORT jboolean JNICALL
Java_com_dexshield_rasp_NativeRasp_isRooted(JNIEnv*, jclass) {
    return is_rooted() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_dexshield_rasp_NativeRasp_isEmulator(JNIEnv*, jclass) {
    return is_emulator() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_dexshield_rasp_NativeRasp_isDebuggerAttached(JNIEnv*, jclass) {
    return is_debugger_attached() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_dexshield_rasp_NativeRasp_isFridaPresent(JNIEnv*, jclass) {
    return is_frida_present() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_dexshield_rasp_NativeRasp_isRepackaged(JNIEnv*, jclass) {
    return is_repackaged() ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_com_dexshield_rasp_NativeRasp_challenge(JNIEnv*, jclass, jlong nonce) {
    return (jlong) attest_response(nonce);
}

JNIEXPORT jstring JNICALL
Java_com_dexshield_rasp_NativeRasp_version(JNIEnv* env, jclass) {
    return env->NewStringUTF("dexshield-rasp-native/0.1.0");
}

}  // extern "C"
