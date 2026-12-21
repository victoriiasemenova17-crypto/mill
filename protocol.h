#ifndef RT_MILL_PROTOCOL_H
#define RT_MILL_PROTOCOL_H

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MILL_DATA_MAGIC     0x4D494C44u
#define MILL_BEACON_MAGIC   0x4D494C42u
#define MILL_PROTO_VER      1u

#define MAX_PLC_NODES       16
#define NODES_PER_HOST      4
#define MAX_HOSTS           3
#define FRAME_BUF_SIZE      2048
#define DEFAULT_PAYLOAD_LEN 1400
#define DEFAULT_CHUNK_LEN   1400

#pragma pack(push, 1)
typedef struct {
    uint8_t  dst_mac[ETH_ALEN];
    uint8_t  src_mac[ETH_ALEN];
    uint16_t eth_type;
} L2Header;

typedef struct {
    uint32_t magic;
    uint16_t proto_ver;
    uint16_t host_id;
    uint32_t plc_id;
    uint64_t cycle_id;
    uint32_t total_len;
    uint16_t frag_idx;
    uint16_t frag_total;
    uint16_t frag_len;
} MillDataHdr;

typedef struct {
    uint32_t magic;
    uint16_t proto_ver;
    uint16_t host_id;
    uint32_t node_mask;
} MillBeaconHdr;
#pragma pack(pop)

typedef struct {
    uint16_t host_id;
    uint32_t plc_id;
    uint64_t cycle_id;
    uint32_t total_len;
    uint16_t frag_idx;
    uint16_t frag_total;
    uint16_t frag_len;
    const uint8_t *payload_ptr;
} ParsedFrame;

static inline uint64_t mill_htonll(uint64_t val) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((uint64_t)htonl((uint32_t)(val & 0xFFFFFFFFu)) << 32) |
           (uint64_t)htonl((uint32_t)(val >> 32));
#else
    return val;
#endif
}

static inline uint64_t mill_ntohll(uint64_t val) {
    return mill_htonll(val);
}

static inline bool parse_mill_data_frame(const uint8_t *raw_buf,
                                         size_t raw_len,
                                         uint16_t expected_ethertype,
                                         const uint8_t local_mac[ETH_ALEN],
                                         ParsedFrame *out) {
    const size_t min_len = sizeof(L2Header) + sizeof(MillDataHdr);
    if (!raw_buf || !out || raw_len < min_len || raw_len > FRAME_BUF_SIZE) {
        return false;
    }

    L2Header l2;
    memcpy(&l2, raw_buf, sizeof(l2));
    if (ntohs(l2.eth_type) != expected_ethertype) {
        return false;
    }
    if (local_mac && memcmp(l2.src_mac, local_mac, ETH_ALEN) == 0) {
        return false;
    }

    MillDataHdr hdr;
    memcpy(&hdr, raw_buf + sizeof(L2Header), sizeof(hdr));
    if (ntohl(hdr.magic) != MILL_DATA_MAGIC || ntohs(hdr.proto_ver) != MILL_PROTO_VER) {
        return false;
    }

    uint16_t flen = ntohs(hdr.frag_len);
    uint16_t fidx = ntohs(hdr.frag_idx);
    uint16_t ftot = ntohs(hdr.frag_total);
    uint32_t pid  = ntohl(hdr.plc_id);
    uint32_t tlen = ntohl(hdr.total_len);

    if (ftot == 0 || fidx >= ftot) {
        return false;
    }
    if (pid == 0 || pid >= MAX_PLC_NODES) {
        return false;
    }
    if (tlen == 0 || tlen > 65536u) {
        return false;
    }
    if (min_len + (size_t)flen > raw_len) {
        return false;
    }

    out->host_id     = ntohs(hdr.host_id);
    out->plc_id      = pid;
    out->cycle_id    = mill_ntohll(hdr.cycle_id);
    out->total_len   = tlen;
    out->frag_idx    = fidx;
    out->frag_total  = ftot;
    out->frag_len    = flen;
    out->payload_ptr = raw_buf + min_len;
    return true;
}

static inline bool parse_mill_beacon_frame(const uint8_t *raw_buf,
                                           size_t raw_len,
                                           uint16_t expected_ethertype,
                                           const uint8_t local_mac[ETH_ALEN],
                                           uint16_t *out_host_id,
                                           uint32_t *out_node_mask,
                                           uint8_t out_src_mac[ETH_ALEN]) {
    const size_t min_len = sizeof(L2Header) + sizeof(MillBeaconHdr);
    if (!raw_buf || raw_len < min_len || raw_len > FRAME_BUF_SIZE) {
        return false;
    }

    L2Header l2;
    memcpy(&l2, raw_buf, sizeof(l2));
    if (ntohs(l2.eth_type) != expected_ethertype) {
        return false;
    }
    if (local_mac && memcmp(l2.src_mac, local_mac, ETH_ALEN) == 0) {
        return false;
    }

    MillBeaconHdr b;
    memcpy(&b, raw_buf + sizeof(L2Header), sizeof(b));
    if (ntohl(b.magic) != MILL_BEACON_MAGIC || ntohs(b.proto_ver) != MILL_PROTO_VER) {
        return false;
    }

    uint16_t hid = ntohs(b.host_id);
    if (hid == 0 || hid > MAX_HOSTS) {
        return false;
    }

    if (out_host_id)   *out_host_id = hid;
    if (out_node_mask) *out_node_mask = ntohl(b.node_mask);
    if (out_src_mac)   memcpy(out_src_mac, l2.src_mac, ETH_ALEN);
    return true;
}

#endif
