#include "../src/protocol.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fuzz_one_input(const uint8_t *data, size_t len) {
    static const uint8_t local_mac[ETH_ALEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t reassembly_buf[DEFAULT_PAYLOAD_LEN];

    ParsedFrame pf;
    if (parse_mill_data_frame(data, len, 0x88B5, local_mac, &pf)) {
        size_t off = (size_t)pf.frag_idx * DEFAULT_CHUNK_LEN;
        if (off + pf.frag_len <= sizeof(reassembly_buf)) {
            memcpy(reassembly_buf + off, pf.payload_ptr, pf.frag_len);
        }
    }

    uint16_t hid = 0;
    uint32_t mask = 0;
    uint8_t src_mac[ETH_ALEN];
    (void)parse_mill_beacon_frame(data, len, 0x88B6, local_mac, &hid, &mask, src_mac);
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int run_standalone(size_t iterations) {
    uint8_t buf[FRAME_BUF_SIZE + 64];
    uint64_t rng = 0xDEADBEEFCAFE1234ULL;

    for (size_t it = 0; it < iterations; ++it) {
        size_t len = (size_t)(xorshift64(&rng) % sizeof(buf));
        for (size_t i = 0; i < len; ++i) {
            buf[i] = (uint8_t)(xorshift64(&rng) & 0xFFu);
        }

        /* В половине итераций подставляем валидные заголовки для глубокого покрытия веток */
        if ((it & 1u) == 0 && len >= sizeof(L2Header) + sizeof(MillDataHdr)) {
            L2Header l2;
            memset(&l2, 0, sizeof(l2));
            l2.eth_type = htons((it % 4 == 0) ? 0x88B5 : 0x88B6);
            memcpy(buf, &l2, sizeof(l2));

            if (it % 4 == 0) {
                MillDataHdr h;
                memcpy(&h, buf + sizeof(L2Header), sizeof(h));
                h.magic     = htonl(MILL_DATA_MAGIC);
                h.proto_ver = htons(MILL_PROTO_VER);
                memcpy(buf + sizeof(L2Header), &h, sizeof(h));
            } else {
                MillBeaconHdr b;
                memcpy(&b, buf + sizeof(L2Header), sizeof(b));
                b.magic     = htonl(MILL_BEACON_MAGIC);
                b.proto_ver = htons(MILL_PROTO_VER);
                memcpy(buf + sizeof(L2Header), &b, sizeof(b));
            }
        }

        fuzz_one_input(buf, len);
    }

    printf("[FUZZ] Автономный фаззинг завершён успешно: %zu итераций, сбоев: 0\n", iterations);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--standalone") == 0) {
        size_t iters = (argc >= 3) ? (size_t)strtoull(argv[2], NULL, 10) : 100000;
        return run_standalone(iters);
    }

    FILE *fp = stdin;
    if (argc >= 2) {
        fp = fopen(argv[1], "rb");
        if (!fp) {
            perror("fopen");
            return 1;
        }
    }

    uint8_t buf[FRAME_BUF_SIZE + 64];
    size_t n = fread(buf, 1, sizeof(buf), fp);
    if (fp != stdin) fclose(fp);

    fuzz_one_input(buf, n);
    return 0;
}
