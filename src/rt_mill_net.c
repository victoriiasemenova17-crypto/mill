#define _GNU_SOURCE
#include "protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_EVENTS_LOG   1024
#define RING_HISTORY_CAP 4096
#define LIMIT_US         200.0

typedef struct {
    int      host_id;
    int      expected_hosts;
    bool     wait_peers;

    char     iface_name[IFNAMSIZ];
    char     iface_ip[INET_ADDRSTRLEN];
    char     mcast_mac[32];
    uint16_t eth_type_data;
    uint16_t eth_type_beacon;

    size_t   payload_bytes;
    size_t   chunk_bytes;

    int      period_us;
    int      total_cycles;
    int      rx_timeout_us;
    int      beacon_ms;
    int      peer_drop_ms;

    int      rt_cpu;
    int      rt_prio;
    bool     pin_ram;

    char     csv_path[256];
} AppSettings;

static volatile sig_atomic_t g_terminate = 0;

static void on_sig(int sig) {
    (void)sig;
    g_terminate = 1;
}

static inline int64_t get_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static inline struct timespec to_timespec(int64_t ns) {
    struct timespec ts;
    if (ns < 0) ns = 0;
    ts.tv_sec  = (time_t)(ns / 1000000000LL);
    ts.tv_nsec = (long)(ns % 1000000000LL);
    return ts;
}

static void init_default_settings(AppSettings *s) {
    memset(s, 0, sizeof(*s));
    s->host_id         = 1;
    s->expected_hosts  = 3;
    s->wait_peers      = true;

    snprintf(s->iface_name, sizeof(s->iface_name), "%s", "enp1s0f0");
    snprintf(s->iface_ip, sizeof(s->iface_ip), "%s", "");
    snprintf(s->mcast_mac, sizeof(s->mcast_mac), "%s", "03:00:00:00:00:01");
    s->eth_type_data   = 0x88B5;
    s->eth_type_beacon = 0x88B6;

    s->payload_bytes   = DEFAULT_PAYLOAD_LEN;
    s->chunk_bytes     = DEFAULT_CHUNK_LEN;

    s->period_us       = 500;
    s->total_cycles    = 100000;
    s->rx_timeout_us   = 185;
    s->beacon_ms       = 250;
    s->peer_drop_ms    = 1500;

    s->rt_cpu          = 1;
    s->rt_prio         = 80;
    s->pin_ram         = true;
    s->csv_path[0]     = '\0';
}

static bool str_to_bool(const char *s, bool *out) {
    if (strcmp(s, "1") == 0 || strcmp(s, "true") == 0 || strcmp(s, "yes") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(s, "0") == 0 || strcmp(s, "false") == 0 || strcmp(s, "no") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool str_to_int(const char *s, int *out) {
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return false;
    *out = (int)v;
    return true;
}

static bool str_to_size(const char *s, size_t *out) {
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return false;
    *out = (size_t)v;
    return true;
}

static bool str_to_u16(const char *s, uint16_t *out) {
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v == 0 || v > 0xFFFFu) return false;
    *out = (uint16_t)v;
    return true;
}

static void show_help(const char *prog) {
    printf(
        "Usage: %s [options]\n"
        "  --host-id <1..3>         ID компьютера (1->узлы 1,4,7,10; 2->2,5,8,11; 3->3,6,9,12)\n"
        "  --expected-hosts <1..3>  Сколько всего ПК участвует (по умолчанию: 3)\n"
        "  --wait-peers <0|1>       Ждать подключения остальных ПК перед стартом (по умолчанию: 1)\n"
        "  --iface <name>           Сетевой интерфейс (например: enp1s0f0, eth0)\n"
        "  --ip <ipv4>              Поиск интерфейса по IP (если --iface auto)\n"
        "  --dest-mac <xx:..:xx>    L2 multicast/broadcast MAC (по умолчанию: 03:00:00:00:00:01)\n"
        "  --data-eth <hex>         EtherType данных (по умолчанию: 0x88B5)\n"
        "  --beacon-eth <hex>       EtherType discovery (по умолчанию: 0x88B6)\n"
        "  --payload <bytes>        Полезная нагрузка узла (по умолчанию: 1400)\n"
        "  --chunk <bytes>          Макс. размер фрагмента (по умолчанию: 1400)\n"
        "  --period-us <us>         Период цикла в мкс (по умолчанию: 500)\n"
        "  --cycles <N>             Число циклов, 0 = бесконечно (по умолчанию: 100000)\n"
        "  --timeout-us <us>        Таймаут ожидания ответов в мкс (по умолчанию: 185)\n"
        "  --cpu <idx|-1>           Ядро CPU для RT-потока (ПК1: 2, ПК2/ПК3: 1)\n"
        "  --rt-prio <0..99>        Приоритет SCHED_FIFO (по умолчанию: 80)\n"
        "  --lock-mem <0|1>         Блокировка RAM через mlockall (по умолчанию: 1)\n"
        "  --csv <path>             Путь к выходному CSV (по умолчанию: results_host<N>.csv)\n"
        "  -h, --help               Показать справку\n",
        prog
    );
}

static bool validate_settings(AppSettings *s) {
    if (s->host_id < 1 || s->host_id > MAX_HOSTS) {
        fprintf(stderr, "Ошибка: --host-id должен быть 1, 2 или 3\n");
        return false;
    }
    if (s->expected_hosts < 1 || s->expected_hosts > MAX_HOSTS) {
        fprintf(stderr, "Ошибка: --expected-hosts должен быть 1..3\n");
        return false;
    }
    if (s->payload_bytes < 64 || s->payload_bytes > 65536) {
        fprintf(stderr, "Ошибка: --payload должен быть 64..65536\n");
        return false;
    }
    if (s->chunk_bytes < 64 || s->chunk_bytes > 1460) {
        fprintf(stderr, "Ошибка: --chunk должен быть 64..1460 (MTU Ethernet)\n");
        return false;
    }
    if (s->eth_type_data == s->eth_type_beacon) {
        fprintf(stderr, "Ошибка: EtherType данных и discovery должны различаться\n");
        return false;
    }
    if (s->rt_cpu < -1) {
        fprintf(stderr, "Ошибка: некорректный номер ядра --cpu\n");
        return false;
    }
    if (s->rt_prio < 0 || s->rt_prio > 99) {
        fprintf(stderr, "Ошибка: --rt-prio должен быть 0..99\n");
        return false;
    }
    if (s->total_cycles < 0 || s->period_us < 0 || s->rx_timeout_us < 0) {
        fprintf(stderr, "Ошибка: циклы, период и таймаут должны быть >= 0\n");
        return false;
    }
    if (s->csv_path[0] == '\0') {
        snprintf(s->csv_path, sizeof(s->csv_path), "results_host%d.csv", s->host_id);
    }
    return true;
}

static bool parse_cli(AppSettings *s, int argc, char **argv) {
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            show_help(argv[0]);
            exit(0);
        }

        const char *val = NULL;
        char kbuf[64];
        const char *eq = strchr(arg, '=');
        if (eq) {
            size_t kl = (size_t)(eq - arg);
            if (kl >= sizeof(kbuf)) {
                fprintf(stderr, "Ошибка: неизвестный параметр %s\n", arg);
                return false;
            }
            memcpy(kbuf, arg, kl);
            kbuf[kl] = '\0';
            arg = kbuf;
            val = eq + 1;
        } else {
            if (i + 1 >= argc) {
                fprintf(stderr, "Ошибка: не указано значение для %s\n", arg);
                return false;
            }
            val = argv[++i];
        }

        bool ok = true;
        if (strcmp(arg, "--host-id") == 0) ok = str_to_int(val, &s->host_id);
        else if (strcmp(arg, "--expected-hosts") == 0) ok = str_to_int(val, &s->expected_hosts);
        else if (strcmp(arg, "--wait-peers") == 0) ok = str_to_bool(val, &s->wait_peers);
        else if (strcmp(arg, "--iface") == 0) snprintf(s->iface_name, sizeof(s->iface_name), "%s", val);
        else if (strcmp(arg, "--ip") == 0) snprintf(s->iface_ip, sizeof(s->iface_ip), "%s", val);
        else if (strcmp(arg, "--dest-mac") == 0) snprintf(s->mcast_mac, sizeof(s->mcast_mac), "%s", val);
        else if (strcmp(arg, "--data-eth") == 0) ok = str_to_u16(val, &s->eth_type_data);
        else if (strcmp(arg, "--beacon-eth") == 0) ok = str_to_u16(val, &s->eth_type_beacon);
        else if (strcmp(arg, "--payload") == 0) ok = str_to_size(val, &s->payload_bytes);
        else if (strcmp(arg, "--chunk") == 0) ok = str_to_size(val, &s->chunk_bytes);
        else if (strcmp(arg, "--period-us") == 0) ok = str_to_int(val, &s->period_us);
        else if (strcmp(arg, "--cycles") == 0) ok = str_to_int(val, &s->total_cycles);
        else if (strcmp(arg, "--timeout-us") == 0) ok = str_to_int(val, &s->rx_timeout_us);
        else if (strcmp(arg, "--cpu") == 0) ok = str_to_int(val, &s->rt_cpu);
        else if (strcmp(arg, "--rt-prio") == 0) ok = str_to_int(val, &s->rt_prio);
        else if (strcmp(arg, "--lock-mem") == 0) ok = str_to_bool(val, &s->pin_ram);
        else if (strcmp(arg, "--csv") == 0) snprintf(s->csv_path, sizeof(s->csv_path), "%s", val);
        else {
            fprintf(stderr, "Ошибка: неизвестный параметр %s\n", arg);
            return false;
        }

        if (!ok) {
            fprintf(stderr, "Ошибка: некорректное значение %s для %s\n", val, arg);
            return false;
        }
    }
    return validate_settings(s);
}

static bool parse_mac_str(const char *txt, uint8_t mac[ETH_ALEN]) {
    unsigned int b[6] = {0};
    if (sscanf(txt, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        fprintf(stderr, "Ошибка: неверный формат MAC: %s\n", txt);
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        if (b[i] > 0xFFu) return false;
        mac[i] = (uint8_t)b[i];
    }
    return true;
}

static void mac_to_str(const uint8_t mac[ETH_ALEN], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool find_iface(const AppSettings *s, char out_if[IFNAMSIZ]) {
    if (s->iface_name[0] != '\0' && strcmp(s->iface_name, "auto") != 0) {
        snprintf(out_if, IFNAMSIZ, "%s", s->iface_name);
        return true;
    }
    if (s->iface_ip[0] == '\0') {
        fprintf(stderr, "Ошибка: задайте --iface <имя> или --ip <адрес>\n");
        return false;
    }

    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) {
        fprintf(stderr, "Ошибка getifaddrs: %s\n", strerror(errno));
        return false;
    }

    bool found = false;
    for (struct ifaddrs *p = list; p != NULL; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        char ip[INET_ADDRSTRLEN] = {0};
        const struct sockaddr_in *sin = (const struct sockaddr_in *)p->ifa_addr;
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) && strcmp(ip, s->iface_ip) == 0) {
            snprintf(out_if, IFNAMSIZ, "%s", p->ifa_name);
            found = true;
            break;
        }
    }
    freeifaddrs(list);

    if (!found) {
        fprintf(stderr, "Ошибка: интерфейс с IP %s не найден\n", s->iface_ip);
        return false;
    }
    return true;
}

static int create_raw_socket(const char *ifname,
                             uint16_t eth_type,
                             const uint8_t dst_mac[ETH_ALEN],
                             int rcvbuf,
                             bool nonblock,
                             int *out_ifidx,
                             uint8_t out_mac[ETH_ALEN],
                             const char *label) {
    int sock_type = SOCK_RAW | (nonblock ? SOCK_NONBLOCK : 0);
    int fd = socket(AF_PACKET, sock_type, htons(eth_type));
    if (fd < 0) {
        fprintf(stderr, "Ошибка: raw socket (%s) требует root/CAP_NET_RAW: %s\n",
                label, strerror(errno));
        return -1;
    }

    if (rcvbuf > 0) {
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    }

    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        fprintf(stderr, "Ошибка: интерфейс %s не найден\n", ifname);
        close(fd);
        return -1;
    }
    *out_ifidx = (int)idx;

    struct ifreq req;
    memset(&req, 0, sizeof(req));
    snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", ifname);
    if (ioctl(fd, SIOCGIFHWADDR, &req) < 0) {
        fprintf(stderr, "Ошибка SIOCGIFHWADDR на %s: %s\n", ifname, strerror(errno));
        close(fd);
        return -1;
    }
    memcpy(out_mac, req.ifr_hwaddr.sa_data, ETH_ALEN);

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(eth_type);
    sll.sll_ifindex  = *out_ifidx;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        fprintf(stderr, "Ошибка bind (%s) на %s: %s\n", label, ifname, strerror(errno));
        close(fd);
        return -1;
    }

    static const uint8_t bcast[ETH_ALEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    bool is_mcast = (dst_mac[0] & 0x01u) != 0;
    bool is_bcast = (memcmp(dst_mac, bcast, ETH_ALEN) == 0);
    if (is_mcast && !is_bcast) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = *out_ifidx;
        mreq.mr_type    = PACKET_MR_MULTICAST;
        mreq.mr_alen    = ETH_ALEN;
        memcpy(mreq.mr_address, dst_mac, ETH_ALEN);
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
            fprintf(stderr, "Ошибка PACKET_ADD_MEMBERSHIP (%s): %s\n", label, strerror(errno));
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* ---------- Транспортный канал данных ---------- */
typedef struct {
    int                fd;
    int                ifidx;
    uint16_t           eth_type;
    uint8_t            src_mac[ETH_ALEN];
    uint8_t            dst_mac[ETH_ALEN];
    struct sockaddr_ll tx_addr;
    size_t             chunk_len;
    uint8_t            tx_buf[FRAME_BUF_SIZE];
    uint8_t            rx_buf[FRAME_BUF_SIZE];
} MillTransport;

static bool transport_open(MillTransport *tr, const AppSettings *s,
                           const char *ifname, const uint8_t dst_mac[ETH_ALEN]) {
    memset(tr, 0, sizeof(*tr));
    tr->fd        = -1;
    tr->eth_type  = s->eth_type_data;
    tr->chunk_len = s->chunk_bytes;
    memcpy(tr->dst_mac, dst_mac, ETH_ALEN);

    tr->fd = create_raw_socket(ifname, tr->eth_type, tr->dst_mac,
                               4 * 1024 * 1024, true,
                               &tr->ifidx, tr->src_mac, "data");
    if (tr->fd < 0) return false;

    tr->tx_addr.sll_family   = AF_PACKET;
    tr->tx_addr.sll_protocol = htons(tr->eth_type);
    tr->tx_addr.sll_ifindex  = tr->ifidx;
    tr->tx_addr.sll_halen    = ETH_ALEN;
    memcpy(tr->tx_addr.sll_addr, tr->dst_mac, ETH_ALEN);

    L2Header l2;
    memcpy(l2.dst_mac, tr->dst_mac, ETH_ALEN);
    memcpy(l2.src_mac, tr->src_mac, ETH_ALEN);
    l2.eth_type = htons(tr->eth_type);
    memcpy(tr->tx_buf, &l2, sizeof(l2));
    return true;
}

static void transport_close(MillTransport *tr) {
    if (tr->fd >= 0) {
        close(tr->fd);
        tr->fd = -1;
    }
}

static void transport_send_plc(MillTransport *tr, uint16_t host_id, uint32_t plc_id,
                               uint64_t cycle_id, const uint8_t *payload, size_t payload_len) {
    const size_t cmax = tr->chunk_len;
    const uint16_t ftotal = (uint16_t)((payload_len + cmax - 1) / cmax);

    for (uint16_t i = 0; i < ftotal; ++i) {
        const size_t off = (size_t)i * cmax;
        size_t flen = payload_len - off;
        if (flen > cmax) flen = cmax;

        MillDataHdr hdr;
        hdr.magic      = htonl(MILL_DATA_MAGIC);
        hdr.proto_ver  = htons(MILL_PROTO_VER);
        hdr.host_id    = htons(host_id);
        hdr.plc_id     = htonl(plc_id);
        hdr.cycle_id   = mill_htonll(cycle_id);
        hdr.total_len  = htonl((uint32_t)payload_len);
        hdr.frag_idx   = htons(i);
        hdr.frag_total = htons(ftotal);
        hdr.frag_len   = htons((uint16_t)flen);

        memcpy(tr->tx_buf + sizeof(L2Header), &hdr, sizeof(hdr));
        memcpy(tr->tx_buf + sizeof(L2Header) + sizeof(MillDataHdr), payload + off, flen);

        const size_t frame_sz = sizeof(L2Header) + sizeof(MillDataHdr) + flen;
        (void)sendto(tr->fd, tr->tx_buf, frame_sz, 0,
                     (const struct sockaddr *)&tr->tx_addr, sizeof(tr->tx_addr));
    }
}

/* ---------- Поток обнаружения соседних ПК (Discovery) ---------- */
typedef struct {
    bool     online;
    uint32_t node_mask;
    char     mac[18];
} HostPeer;

typedef struct {
    int             fd;
    int             ifidx;
    uint16_t        eth_type;
    uint8_t         src_mac[ETH_ALEN];
    uint8_t         dst_mac[ETH_ALEN];
    uint16_t        local_host_id;
    uint32_t        local_node_mask;
    int             beacon_ms;
    int             drop_ms;

    atomic_bool     quit;
    atomic_uint     rev;
    pthread_t       tid;
    bool            running;
    pthread_mutex_t lock;
    HostPeer        hosts[MAX_HOSTS + 1];
} PeerMonitor;

static void *peer_monitor_loop(void *arg) {
    PeerMonitor *pm = (PeerMonitor *)arg;
    int64_t last_rx[MAX_HOSTS + 1];
    bool    active[MAX_HOSTS + 1];
    memset(last_rx, 0, sizeof(last_rx));
    memset(active, 0, sizeof(active));

    struct sockaddr_ll dst;
    memset(&dst, 0, sizeof(dst));
    dst.sll_family   = AF_PACKET;
    dst.sll_protocol = htons(pm->eth_type);
    dst.sll_ifindex  = pm->ifidx;
    dst.sll_halen    = ETH_ALEN;
    memcpy(dst.sll_addr, pm->dst_mac, ETH_ALEN);

    uint8_t tx_pkt[sizeof(L2Header) + sizeof(MillBeaconHdr)];
    L2Header l2;
    memcpy(l2.dst_mac, pm->dst_mac, ETH_ALEN);
    memcpy(l2.src_mac, pm->src_mac, ETH_ALEN);
    l2.eth_type = htons(pm->eth_type);
    memcpy(tx_pkt, &l2, sizeof(l2));

    uint8_t rx_pkt[256];
    const int64_t hb_ns   = (int64_t)pm->beacon_ms * 1000000LL;
    const int64_t drop_ns = (int64_t)pm->drop_ms * 1000000LL;

    while (!atomic_load_explicit(&pm->quit, memory_order_relaxed)) {
        MillBeaconHdr b;
        b.magic     = htonl(MILL_BEACON_MAGIC);
        b.proto_ver = htons(MILL_PROTO_VER);
        b.host_id   = htons(pm->local_host_id);
        b.node_mask = htonl(pm->local_node_mask);
        memcpy(tx_pkt + sizeof(L2Header), &b, sizeof(b));
        (void)sendto(pm->fd, tx_pkt, sizeof(tx_pkt), 0,
                     (const struct sockaddr *)&dst, sizeof(dst));

        const int64_t next_tx = get_mono_ns() + hb_ns;
        while (!atomic_load_explicit(&pm->quit, memory_order_relaxed)) {
            int64_t now = get_mono_ns();
            if (now >= next_tx) break;

            int wait_ms = (int)((next_tx - now) / 1000000LL);
            if (wait_ms < 1) wait_ms = 1;
            if (wait_ms > 50) wait_ms = 50;

            struct pollfd pfd = { pm->fd, POLLIN, 0 };
            if (poll(&pfd, 1, wait_ms) <= 0) continue;

            struct sockaddr_ll from;
            socklen_t from_len = sizeof(from);
            ssize_t n = recvfrom(pm->fd, rx_pkt, sizeof(rx_pkt), 0,
                                 (struct sockaddr *)&from, &from_len);
            if (n <= 0 || from.sll_pkttype == PACKET_OUTGOING) continue;

            uint16_t hid = 0;
            uint32_t mask = 0;
            uint8_t src_mac[ETH_ALEN];
            if (!parse_mill_beacon_frame(rx_pkt, (size_t)n, pm->eth_type,
                                         pm->src_mac, &hid, &mask, src_mac)) {
                continue;
            }
            if (hid == pm->local_host_id) continue;

            char mac_txt[18];
            mac_to_str(src_mac, mac_txt);
            last_rx[hid] = get_mono_ns();
            bool added = !active[hid];
            active[hid] = true;

            pthread_mutex_lock(&pm->lock);
            bool changed = (!pm->hosts[hid].online ||
                            strcmp(pm->hosts[hid].mac, mac_txt) != 0);
            pm->hosts[hid].online    = true;
            pm->hosts[hid].node_mask = mask;
            memcpy(pm->hosts[hid].mac, mac_txt, sizeof(mac_txt));
            pthread_mutex_unlock(&pm->lock);

            if (added || changed) {
                atomic_fetch_add_explicit(&pm->rev, 1u, memory_order_release);
            }
        }

        int64_t now = get_mono_ns();
        for (int h = 1; h <= MAX_HOSTS; ++h) {
            if (active[h] && (now - last_rx[h] > drop_ns)) {
                active[h] = false;
                pthread_mutex_lock(&pm->lock);
                pm->hosts[h].online = false;
                pm->hosts[h].mac[0] = '\0';
                pthread_mutex_unlock(&pm->lock);
                atomic_fetch_add_explicit(&pm->rev, 1u, memory_order_release);
            }
        }
    }
    return NULL;
}

static bool peer_monitor_start(PeerMonitor *pm, const AppSettings *s,
                               const char *ifname, const uint8_t dst_mac[ETH_ALEN],
                               uint32_t local_mask) {
    memset(pm, 0, sizeof(*pm));
    pm->fd              = -1;
    pm->eth_type        = s->eth_type_beacon;
    pm->local_host_id   = (uint16_t)s->host_id;
    pm->local_node_mask = local_mask;
    pm->beacon_ms       = s->beacon_ms;
    pm->drop_ms         = s->peer_drop_ms;
    memcpy(pm->dst_mac, dst_mac, ETH_ALEN);
    atomic_init(&pm->quit, false);
    atomic_init(&pm->rev, 0u);
    pthread_mutex_init(&pm->lock, NULL);

    pm->fd = create_raw_socket(ifname, pm->eth_type, pm->dst_mac, 0, false,
                               &pm->ifidx, pm->src_mac, "discovery");
    if (pm->fd < 0) {
        pthread_mutex_destroy(&pm->lock);
        return false;
    }

    if (pthread_create(&pm->tid, NULL, peer_monitor_loop, pm) != 0) {
        fprintf(stderr, "Ошибка запуска потока discovery: %s\n", strerror(errno));
        close(pm->fd);
        pm->fd = -1;
        pthread_mutex_destroy(&pm->lock);
        return false;
    }
    pm->running = true;
    return true;
}

static void peer_monitor_stop(PeerMonitor *pm) {
    if (pm->running) {
        atomic_store_explicit(&pm->quit, true, memory_order_relaxed);
        pthread_join(pm->tid, NULL);
        pm->running = false;
    }
    if (pm->fd >= 0) {
        close(pm->fd);
        pm->fd = -1;
    }
    pthread_mutex_destroy(&pm->lock);
}

static int peer_monitor_copy(PeerMonitor *pm, HostPeer out[MAX_HOSTS + 1]) {
    int online_cnt = 0;
    pthread_mutex_lock(&pm->lock);
    memcpy(out, pm->hosts, sizeof(HostPeer) * (MAX_HOSTS + 1));
    for (int h = 1; h <= MAX_HOSTS; ++h) {
        if (out[h].online) ++online_cnt;
    }
    pthread_mutex_unlock(&pm->lock);
    return online_cnt;
}

static void configure_rt_thread(const AppSettings *s) {
    if (s->rt_cpu >= 0) {
        cpu_set_t mask;
        CPU_ZERO(&mask);
        CPU_SET(s->rt_cpu, &mask);
        int rc = pthread_setaffinity_np(pthread_self(), sizeof(mask), &mask);
        if (rc != 0) {
            fprintf(stderr, "Предупреждение: привязка к CPU %d не удалась: %s\n",
                    s->rt_cpu, strerror(rc));
        }
    }
    if (s->pin_ram) {
        if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) {
            fprintf(stderr, "Предупреждение: mlockall не удался: %s\n", strerror(errno));
        }
    }
    if (s->rt_prio > 0) {
        struct sched_param sp;
        memset(&sp, 0, sizeof(sp));
        sp.sched_priority = s->rt_prio;
        int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
        if (rc != 0) {
            fprintf(stderr, "Предупреждение: SCHED_FIFO (%d) не задан: %s\n",
                    s->rt_prio, strerror(rc));
        }
    }
}

typedef struct {
    uint8_t *buf;
    uint8_t *frag_seen;
    uint64_t cycle_id;
    uint16_t frag_total;
    uint16_t frag_got;
    bool     done;
} PlcSlot;

typedef struct {
    double   latency_us;
    uint16_t rx_nodes;
} CycleMetric;

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static bool export_csv(const char *path, const CycleMetric *metrics,
                       size_t count, int expected_remote_nodes) {
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "Ошибка создания CSV %s: %s\n", path, strerror(errno));
        return false;
    }
    fprintf(f, "cycle,latency_us,under_200us,rx_remote_nodes,expected_remote_nodes\n");
    for (size_t i = 0; i < count; ++i) {
        int under = (metrics[i].latency_us < LIMIT_US) ? 1 : 0;
        fprintf(f, "%zu,%.2f,%d,%u,%d\n",
                i + 1,
                metrics[i].latency_us,
                under,
                (unsigned)metrics[i].rx_nodes,
                expected_remote_nodes);
    }
    fclose(f);
    return true;
}

static void print_summary(const AppSettings *s,
                          const char *ifname,
                          const int local_nodes[NODES_PER_HOST],
                          const CycleMetric *metrics,
                          size_t count,
                          int expected_remote_nodes,
                          const HostPeer peers[MAX_HOSTS + 1],
                          bool csv_ok) {
    size_t under_200 = 0;
    size_t full_cycles = 0;
    double sum = 0.0;
    double *sorted = (double *)malloc(count * sizeof(double));

    for (size_t i = 0; i < count; ++i) {
        double v = metrics[i].latency_us;
        sum += v;
        if (v < LIMIT_US) ++under_200;
        if ((int)metrics[i].rx_nodes >= expected_remote_nodes) ++full_cycles;
        if (sorted) sorted[i] = v;
    }

    double avg = (count > 0) ? (sum / (double)count) : 0.0;
    double pct_under = (count > 0) ? (100.0 * (double)under_200 / (double)count) : 0.0;
    double pct_full  = (count > 0) ? (100.0 * (double)full_cycles / (double)count) : 0.0;

    double v_min = 0.0, v_p50 = 0.0, v_p95 = 0.0, v_p99 = 0.0, v_max = 0.0;
    if (sorted && count > 0) {
        qsort(sorted, count, sizeof(double), cmp_double);
        v_min = sorted[0];
        v_p50 = sorted[count / 2];
        v_p95 = sorted[(size_t)((double)(count - 1) * 0.95)];
        v_p99 = sorted[(size_t)((double)(count - 1) * 0.99)];
        v_max = sorted[count - 1];
    }
    free(sorted);

    printf("\n================================================================\n");
    printf("ИТОГИ ОБМЕНА | ПК %d (узлы %d, %d, %d, %d) | интерфейс: %s\n",
           s->host_id, local_nodes[0], local_nodes[1], local_nodes[2], local_nodes[3], ifname);
    printf("================================================================\n");
    printf("Циклов меньше 200 мкс:       %zu из %zu (%.2f%%)\n", under_200, count, pct_under);
    printf("Циклов >= 200 мкс:           %zu из %zu (%.2f%%)\n",
           count - under_200, count, 100.0 - pct_under);
    printf("Полных циклов (все %d узл.): %zu из %zu (%.2f%%)\n",
           expected_remote_nodes, full_cycles, count, pct_full);
    printf("Задержка (мкс):              мин=%.1f | сред=%.1f | P50=%.1f | P95=%.1f | P99=%.1f | макс=%.1f\n",
           v_min, avg, v_p50, v_p95, v_p99, v_max);

    printf("Активные соседние ПК:        ");
    int pcnt = 0;
    for (int h = 1; h <= MAX_HOSTS; ++h) {
        if (peers[h].online) {
            if (pcnt > 0) printf(", ");
            printf("ПК %d (%s)", h, peers[h].mac);
            ++pcnt;
        }
    }
    if (pcnt == 0) printf("нет");
    printf("\n");

    if (csv_ok) {
        printf("Файл результатов (CSV):      %s\n", s->csv_path);
    }
    printf("================================================================\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    AppSettings cfg;
    init_default_settings(&cfg);
    if (!parse_cli(&cfg, argc, argv)) {
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    char ifname[IFNAMSIZ] = {0};
    if (!find_iface(&cfg, ifname)) return 1;

    uint8_t dst_mac[ETH_ALEN] = {0};
    if (!parse_mac_str(cfg.mcast_mac, dst_mac)) return 1;

    /* Распределение 12 узлов по 3 ПК:
       ПК 1 -> 1, 4, 7, 10
       ПК 2 -> 2, 5, 8, 11
       ПК 3 -> 3, 6, 9, 12 */
    int local_nodes[NODES_PER_HOST];
    bool is_local_node[MAX_PLC_NODES];
    memset(is_local_node, 0, sizeof(is_local_node));
    uint32_t local_mask = 0;

    for (int k = 0; k < NODES_PER_HOST; ++k) {
        int nid = cfg.host_id + k * MAX_HOSTS;
        local_nodes[k] = nid;
        is_local_node[nid] = true;
        local_mask |= (1u << nid);
    }

    printf("[START] ПК %d | локальные узлы: %d,%d,%d,%d | iface=%s | payload=%zu Б | buf=%d Б | CPU=%d\n",
           cfg.host_id,
           local_nodes[0], local_nodes[1], local_nodes[2], local_nodes[3],
           ifname, cfg.payload_bytes, FRAME_BUF_SIZE, cfg.rt_cpu);
    fflush(stdout);

    MillTransport tr;
    if (!transport_open(&tr, &cfg, ifname, dst_mac)) {
        return 1;
    }

    PeerMonitor pm;
    if (!peer_monitor_start(&pm, &cfg, ifname, dst_mac, local_mask)) {
        transport_close(&tr);
        return 1;
    }

    configure_rt_thread(&cfg);

    const size_t frags_per_node = (cfg.payload_bytes + cfg.chunk_bytes - 1) / cfg.chunk_bytes;
    uint8_t *tx_payloads = (uint8_t *)malloc(NODES_PER_HOST * cfg.payload_bytes);
    uint8_t *rx_pool     = (uint8_t *)calloc(MAX_PLC_NODES, cfg.payload_bytes);
    uint8_t *seen_pool   = (uint8_t *)calloc(MAX_PLC_NODES, frags_per_node);
    const size_t cap     = (cfg.total_cycles > 0) ? (size_t)cfg.total_cycles : RING_HISTORY_CAP;
    CycleMetric *metrics = (CycleMetric *)calloc(cap, sizeof(CycleMetric));

    if (!tx_payloads || !rx_pool || !seen_pool || !metrics) {
        fprintf(stderr, "Ошибка: недостаточно памяти\n");
        free(tx_payloads);
        free(rx_pool);
        free(seen_pool);
        free(metrics);
        peer_monitor_stop(&pm);
        transport_close(&tr);
        return 1;
    }

    for (int k = 0; k < NODES_PER_HOST; ++k) {
        uint32_t seed = (uint32_t)local_nodes[k] * 2654435761u + 7u;
        uint8_t *dst = tx_payloads + (size_t)k * cfg.payload_bytes;
        for (size_t i = 0; i < cfg.payload_bytes; ++i) {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            dst[i] = (uint8_t)(seed & 0xFFu);
        }
    }

    PlcSlot slots[MAX_PLC_NODES];
    memset(slots, 0, sizeof(slots));
    for (int i = 0; i < MAX_PLC_NODES; ++i) {
        slots[i].buf       = rx_pool + (size_t)i * cfg.payload_bytes;
        slots[i].frag_seen = seen_pool + (size_t)i * frags_per_node;
    }

    const int remote_hosts_needed = cfg.expected_hosts - 1;
    const int remote_nodes_needed = remote_hosts_needed * NODES_PER_HOST;

    HostPeer peers_snap[MAX_HOSTS + 1];
    memset(peers_snap, 0, sizeof(peers_snap));

    if (cfg.wait_peers && remote_hosts_needed > 0) {
        printf("[WAIT] Ожидание подключения %d соседних ПК...\n", remote_hosts_needed);
        fflush(stdout);
        while (!g_terminate && peer_monitor_copy(&pm, peers_snap) < remote_hosts_needed) {
            struct timespec slp = { 0, 100000000L };
            nanosleep(&slp, NULL);
        }
        if (!g_terminate) {
            printf("[READY] Все ПК в сети. Запуск цикла обмена (%d циклов)...\n", cfg.total_cycles);
            fflush(stdout);
        }
    } else {
        peer_monitor_copy(&pm, peers_snap);
    }

    const int64_t rx_timeout_ns = (int64_t)cfg.rx_timeout_us * 1000LL;
    const int64_t period_ns     = (int64_t)cfg.period_us * 1000LL;

    uint64_t cycle = 0;
    size_t m_count = 0;
    size_t m_pos   = 0;

    while (!g_terminate) {
        if (cfg.total_cycles > 0 && cycle >= (uint64_t)cfg.total_cycles) break;
        ++cycle;

        const int64_t t_start = get_mono_ns();

        /* 1. Отправка кадров всех 4 локальных узлов ПЛК данного ПК */
        for (int k = 0; k < NODES_PER_HOST; ++k) {
            transport_send_plc(&tr,
                               (uint16_t)cfg.host_id,
                               (uint32_t)local_nodes[k],
                               cycle,
                               tx_payloads + (size_t)k * cfg.payload_bytes,
                               cfg.payload_bytes);
        }

        /* 2. Приём кадров от удалённых узлов (до получения всех или таймаута) */
        const int64_t t_deadline = t_start + rx_timeout_ns;
        int done_remote = 0;

        while (!g_terminate && done_remote < remote_nodes_needed) {
            int64_t now = get_mono_ns();
            if (now >= t_deadline) break;

            struct pollfd pfd = { tr.fd, POLLIN, 0 };
            struct timespec rem = to_timespec(t_deadline - now);
            int pr = ppoll(&pfd, 1, &rem, NULL);
            if (pr <= 0) break;

            for (;;) {
                struct sockaddr_ll sender;
                socklen_t slen = sizeof(sender);
                ssize_t n = recvfrom(tr.fd, tr.rx_buf, FRAME_BUF_SIZE, MSG_DONTWAIT,
                                     (struct sockaddr *)&sender, &slen);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    break;
                }
                if (sender.sll_pkttype == PACKET_OUTGOING) continue;

                ParsedFrame pf;
                if (!parse_mill_data_frame(tr.rx_buf, (size_t)n, tr.eth_type, tr.src_mac, &pf)) {
                    continue;
                }
                if (is_local_node[pf.plc_id] || pf.cycle_id != cycle ||
                    pf.total_len != cfg.payload_bytes || pf.frag_total != frags_per_node) {
                    continue;
                }

                PlcSlot *slot = &slots[pf.plc_id];
                if (slot->cycle_id != cycle) {
                    slot->cycle_id   = cycle;
                    slot->frag_total = pf.frag_total;
                    slot->frag_got   = 0;
                    slot->done       = false;
                    memset(slot->frag_seen, 0, frags_per_node);
                }
                if (slot->done) continue;

                size_t off = (size_t)pf.frag_idx * cfg.chunk_bytes;
                if (off + pf.frag_len > cfg.payload_bytes) continue;

                memcpy(slot->buf + off, pf.payload_ptr, pf.frag_len);
                if (!slot->frag_seen[pf.frag_idx]) {
                    slot->frag_seen[pf.frag_idx] = 1;
                    slot->frag_got++;
                }
                if (slot->frag_got == slot->frag_total) {
                    slot->done = true;
                    done_remote++;
                    if (done_remote >= remote_nodes_needed) break;
                }
            }
        }

        const int64_t t_end = get_mono_ns();
        const double elapsed_us = (double)(t_end - t_start) / 1000.0;

        if (cfg.total_cycles > 0) {
            if (m_count < cap) {
                metrics[m_count].latency_us = elapsed_us;
                metrics[m_count].rx_nodes   = (uint16_t)done_remote;
                m_count++;
            }
        } else {
            metrics[m_pos].latency_us = elapsed_us;
            metrics[m_pos].rx_nodes   = (uint16_t)done_remote;
            m_pos = (m_pos + 1) % RING_HISTORY_CAP;
            if (m_count < RING_HISTORY_CAP) m_count++;
        }

        if (period_ns > 0) {
            int64_t t_next = t_start + period_ns;
            if (get_mono_ns() < t_next) {
                struct timespec next_ts = to_timespec(t_next);
                while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_ts, NULL) == EINTR) {
                    if (g_terminate) break;
                }
            }
        }
    }

    if (m_count > 0) {
        peer_monitor_copy(&pm, peers_snap);
        bool csv_ok = export_csv(cfg.csv_path, metrics, m_count, remote_nodes_needed);
        print_summary(&cfg, ifname, local_nodes, metrics, m_count,
                      remote_nodes_needed, peers_snap, csv_ok);
    }

    peer_monitor_stop(&pm);
    transport_close(&tr);
    free(tx_payloads);
    free(rx_pool);
    free(seen_pool);
    free(metrics);
    return 0;
}
