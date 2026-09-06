// Probe de validación de la LÓGICA de detección de Frida del RASP nativo,
// ejecutable en un device armeabi-v7a SIN root ni Frida real. Reproduce
// exactamente maps_contains_frida() y frida_port_open() de rasp.cpp y las
// ejercita en tres escenarios: baseline, puerto 27042 abierto, y una lib
// "frida-gadget" mapeada en el propio proceso. Imprime PASS/FAIL.
//
// Compilar con el NDK (armeabi-v7a) y ejecutar en /data/local/tmp.
#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

// --- copiado 1:1 de rasp.cpp ---
static int maps_contains_frida(void) {
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return 0;
    static const char* needles[] = {
        "frida", "gum-js-loop", "gmain", "linjector", "frida-agent", "frida-gadget"
    };
    char buf[8192];
    ssize_t n;
    int found = 0;
    char carry[64] = {0};
    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        for (unsigned i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
            if (strstr(buf, needles[i]) || (carry[0] && strstr(carry, needles[i]))) { found = 1; break; }
        }
        if (found) break;
        size_t keep = (size_t) n < sizeof(carry) - 1 ? (size_t) n : sizeof(carry) - 1;
        memcpy(carry, buf + n - keep, keep);
        carry[keep] = '\0';
    }
    close(fd);
    return found;
}

static int frida_port_open(void) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(27042);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    int is_open = connect(sock, (struct sockaddr*) &addr, sizeof(addr)) == 0;
    close(sock);
    return is_open;
}
// --- fin copia ---

static void* listener_thread(void* _) {
    (void) _;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(27042);
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(s, (struct sockaddr*) &a, sizeof(a)) == 0 && listen(s, 1) == 0) {
        for (;;) sleep(1);
    }
    return 0;
}

int main(void) {
    int fails = 0;

    // 1) Baseline: sin Frida, ambos detectores deben dar 0 (sin falsos positivos).
    int base_maps = maps_contains_frida();
    int base_port = frida_port_open();
    printf("[baseline] maps=%d port=%d  -> %s\n", base_maps, base_port,
           (!base_maps && !base_port) ? "PASS (no false positive)" : "FAIL");
    if (base_maps || base_port) fails++;

    // 2) Puerto 27042 abierto (simula frida-server escuchando) -> port debe dar 1.
    pthread_t th;
    pthread_create(&th, 0, listener_thread, 0);
    usleep(200000);
    int port_now = frida_port_open();
    printf("[port-open] port=%d  -> %s\n", port_now, port_now ? "PASS (detected)" : "FAIL");
    if (!port_now) fails++;

    // 3) Lib "frida-gadget" mapeada en el proceso -> maps debe dar 1.
    const char* path = "/data/local/tmp/libfrida-gadget.so";
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd >= 0) {
        if (ftruncate(fd, 4096) == 0) {
            void* m = mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            int maps_now = maps_contains_frida();
            printf("[maps-gadget] maps=%d  -> %s\n", maps_now, maps_now ? "PASS (detected)" : "FAIL");
            if (!maps_now) fails++;
            if (m != MAP_FAILED) munmap(m, 4096);
        }
        close(fd);
        unlink(path);
    } else {
        printf("[maps-gadget] SKIP (no pude crear %s)\n", path);
    }

    printf("RESULT: %s\n", fails == 0 ? "ALL PASS" : "SOME FAIL");
    return fails;
}
