#include "../src/protocol.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t plc_id;
    uint64_t last_cycle;
    uint8_t *rx_buffer;
} VulnerableSlot;

__attribute__((noinline))
static void process_incoming_plc_frame(VulnerableSlot *slot, const ParsedFrame *pf) {
    printf("[CRASH-TEST] Обработка кадра: host=%u plc=%u cycle=%llu len=%u\n",
           pf->host_id, pf->plc_id, (unsigned long long)pf->cycle_id, pf->frag_len);
    fflush(stdout);

    /* Намеренная ошибка для генерации core dump:
       разыменование неинициализированного указателя rx_buffer == NULL */
    slot->last_cycle = pf->cycle_id;
    memcpy(slot->rx_buffer, pf->payload_ptr, pf->frag_len);
}

int main(void) {
    uint8_t raw_frame[FRAME_BUF_SIZE];
    memset(raw_frame, 0, sizeof(raw_frame));

    L2Header l2;
    memset(&l2, 0, sizeof(l2));
    l2.dst_mac[0] = 0x03;
    l2.dst_mac[5] = 0x01;
    l2.src_mac[0] = 0xAA;
    l2.src_mac[5] = 0x02;
    l2.eth_type   = htons(0x88B5);
    memcpy(raw_frame, &l2, sizeof(l2));

    MillDataHdr hdr;
    hdr.magic      = htonl(MILL_DATA_MAGIC);
    hdr.proto_ver  = htons(MILL_PROTO_VER);
    hdr.host_id    = htons(2);
    hdr.plc_id     = htonl(5);
    hdr.cycle_id   = mill_htonll(42);
    hdr.total_len  = htonl(DEFAULT_PAYLOAD_LEN);
    hdr.frag_idx   = htons(0);
    hdr.frag_total = htons(1);
    hdr.frag_len   = htons(DEFAULT_PAYLOAD_LEN);
    memcpy(raw_frame + sizeof(L2Header), &hdr, sizeof(hdr));
    memset(raw_frame + sizeof(L2Header) + sizeof(MillDataHdr), 0x5A, DEFAULT_PAYLOAD_LEN);

    const uint8_t local_mac[ETH_ALEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    ParsedFrame pf;
    if (!parse_mill_data_frame(raw_frame,
                               sizeof(L2Header) + sizeof(MillDataHdr) + DEFAULT_PAYLOAD_LEN,
                               0x88B5, local_mac, &pf)) {
        fprintf(stderr, "Не удалось разобрать тестовый кадр\n");
        return 1;
    }

    VulnerableSlot broken_slot;
    broken_slot.plc_id     = pf.plc_id;
    broken_slot.last_cycle = 0;
    broken_slot.rx_buffer  = NULL;

    printf("[CRASH-TEST] Вызов аварийного обработчика (ожидается SIGSEGV + core dump)...\n");
    fflush(stdout);
    process_incoming_plc_frame(&broken_slot, &pf);
    return 0;
}
