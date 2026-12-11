#include "protocol.h"
#include <string.h>

int tcppunch_header_encode(uint8_t* out_buf, size_t buf_len, const tcppunch_header_t* header) {
    if (!out_buf || buf_len < TCPPUNCH_HEADER_SIZE || !header) {
        return -1;
    }
    out_buf[0] = header->version;
    out_buf[1] = header->type;
    out_buf[2] = header->selector;
    out_buf[3] = header->reserved1;
    out_buf[4] = (uint8_t)((header->length >> 24) & 0xFF);
    out_buf[5] = (uint8_t)((header->length >> 16) & 0xFF);
    out_buf[6] = (uint8_t)((header->length >> 8) & 0xFF);
    out_buf[7] = (uint8_t)(header->length & 0xFF);
    return 0;
}

int tcppunch_header_decode(tcppunch_header_t* out_header, const uint8_t* in_buf, size_t buf_len) {
    if (!out_header || !in_buf || buf_len < TCPPUNCH_HEADER_SIZE) {
        return -1;
    }
    out_header->version = in_buf[0];
    out_header->type = in_buf[1];
    out_header->selector = in_buf[2];
    out_header->reserved1 = in_buf[3];
    out_header->length = ((uint32_t)in_buf[4] << 24) |
                         ((uint32_t)in_buf[5] << 16) |
                         ((uint32_t)in_buf[6] << 8) |
                         (uint32_t)in_buf[7];
    return 0;
}

static void encode_endpoint(uint8_t** ptr, const tcppunch_endpoint_t* ep) {
    **ptr = (uint8_t)ep->family;
    (*ptr)++;
    size_t ip_len = strlen(ep->ip);
    if (ip_len > 63) ip_len = 63;
    **ptr = (uint8_t)ip_len;
    (*ptr)++;
    memcpy(*ptr, ep->ip, ip_len);
    *ptr += ip_len;
    **ptr = (uint8_t)((ep->port >> 8) & 0xFF);
    (*ptr)++;
    **ptr = (uint8_t)(ep->port & 0xFF);
    (*ptr)++;
}

static bool decode_endpoint(const uint8_t** ptr, const uint8_t* end, tcppunch_endpoint_t* ep) {
    if (*ptr + 4 > end) return false;
    ep->family = (tcppunch_af_t)(**ptr);
    (*ptr)++;
    uint8_t ip_len = **ptr;
    (*ptr)++;
    if (*ptr + ip_len + 2 > end || ip_len >= sizeof(ep->ip)) return false;
    memcpy(ep->ip, *ptr, ip_len);
    ep->ip[ip_len] = '\0';
    *ptr += ip_len;
    ep->port = ((uint16_t)(*ptr)[0] << 8) | (uint16_t)(*ptr)[1];
    *ptr += 2;
    return true;
}

int tcppunch_candidate_plan_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                  const tcppunch_candidate_plan_t* plan) {
    if (!out_buf || !out_len || !plan) return -1;

    uint8_t* p = out_buf;
    uint8_t* end = out_buf + buf_len;

    /* 1. attempt_id (16B) */
    if (p + TCPPUNCH_ATTEMPT_ID_SIZE > end) return -1;
    memcpy(p, plan->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    /* 2. peer_id (1B len + str) */
    size_t id_len = strlen(plan->peer_id);
    if (id_len > TCPPUNCH_MAX_PEER_ID_LEN) id_len = TCPPUNCH_MAX_PEER_ID_LEN;
    if (p + 1 + id_len > end) return -1;
    *p++ = (uint8_t)id_len;
    memcpy(p, plan->peer_id, id_len);
    p += id_len;

    /* 3. nat_class (1B) */
    if (p + 1 > end) return -1;
    *p++ = (uint8_t)plan->nat_class;

    /* 4. observed_public */
    if (p + 70 > end) return -1;
    encode_endpoint(&p, &plan->observed_public);

    /* 5. upnp_count (1B) + upnp_mappings[] */
    uint8_t upnp_cnt = plan->upnp_count;
    if (upnp_cnt > TCPPUNCH_MAX_UPNP_MAPPINGS) upnp_cnt = TCPPUNCH_MAX_UPNP_MAPPINGS;
    if (p + 1 > end) return -1;
    *p++ = upnp_cnt;
    for (uint8_t i = 0; i < upnp_cnt; ++i) {
        if (p + 140 > end) return -1;
        encode_endpoint(&p, &plan->upnp_mappings[i].local_endpoint);
        encode_endpoint(&p, &plan->upnp_mappings[i].public_endpoint);
    }

    /* 6. local_count (1B) + local_candidates[] */
    uint8_t loc_cnt = plan->local_count;
    if (loc_cnt > TCPPUNCH_MAX_LOCAL_CANDIDATES) loc_cnt = TCPPUNCH_MAX_LOCAL_CANDIDATES;
    if (p + 1 > end) return -1;
    *p++ = loc_cnt;
    for (uint8_t i = 0; i < loc_cnt; ++i) {
        if (p + 70 > end) return -1;
        encode_endpoint(&p, &plan->local_candidates[i]);
    }

    *out_len = (size_t)(p - out_buf);
    return 0;
}

int tcppunch_candidate_plan_decode(tcppunch_candidate_plan_t* out_plan,
                                  const uint8_t* in_buf, size_t in_len) {
    if (!out_plan || !in_buf || in_len < TCPPUNCH_ATTEMPT_ID_SIZE + 3) return -1;

    memset(out_plan, 0, sizeof(*out_plan));
    const uint8_t* p = in_buf;
    const uint8_t* end = in_buf + in_len;

    /* 1. attempt_id */
    memcpy(out_plan->attempt_id, p, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    /* 2. peer_id */
    if (p >= end) return -1;
    uint8_t id_len = *p++;
    if (p + id_len > end || id_len > TCPPUNCH_MAX_PEER_ID_LEN) return -1;
    memcpy(out_plan->peer_id, p, id_len);
    out_plan->peer_id[id_len] = '\0';
    p += id_len;

    /* 3. nat_class */
    if (p >= end) return -1;
    out_plan->nat_class = (tcppunch_nat_class_t)(*p++);

    /* 4. observed_public */
    if (!decode_endpoint(&p, end, &out_plan->observed_public)) return -1;

    /* 5. upnp_mappings */
    if (p >= end) return -1;
    uint8_t upnp_cnt = *p++;
    if (upnp_cnt > TCPPUNCH_MAX_UPNP_MAPPINGS) return -1;
    out_plan->upnp_count = upnp_cnt;
    for (uint8_t i = 0; i < upnp_cnt; ++i) {
        if (!decode_endpoint(&p, end, &out_plan->upnp_mappings[i].local_endpoint)) return -1;
        if (!decode_endpoint(&p, end, &out_plan->upnp_mappings[i].public_endpoint)) return -1;
    }

    /* 6. local_candidates */
    if (p >= end) return -1;
    uint8_t loc_cnt = *p++;
    if (loc_cnt > TCPPUNCH_MAX_LOCAL_CANDIDATES) return -1;
    out_plan->local_count = loc_cnt;
    for (uint8_t i = 0; i < loc_cnt; ++i) {
        if (!decode_endpoint(&p, end, &out_plan->local_candidates[i])) return -1;
    }

    return 0;
}

int tcppunch_p2p_handshake_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                 const tcppunch_p2p_handshake_t* hs) {
    if (!out_buf || !hs) return -1;
    uint8_t src_len = (uint8_t)strlen(hs->src_peer_id);
    uint8_t dst_len = (uint8_t)strlen(hs->dst_peer_id);
    size_t needed = TCPPUNCH_ATTEMPT_ID_SIZE + 1 + src_len + 1 + dst_len + 1;
    if (buf_len < needed) return -1;

    uint8_t* p = out_buf;
    memcpy(p, hs->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    *p++ = src_len;
    if (src_len > 0) {
        memcpy(p, hs->src_peer_id, src_len);
        p += src_len;
    }

    *p++ = dst_len;
    if (dst_len > 0) {
        memcpy(p, hs->dst_peer_id, dst_len);
        p += dst_len;
    }

    *p++ = hs->role;

    if (out_len) *out_len = (size_t)(p - out_buf);
    return 0;
}

int tcppunch_p2p_handshake_decode(tcppunch_p2p_handshake_t* out_hs,
                                 const uint8_t* in_buf, size_t in_len) {
    if (!out_hs || !in_buf || in_len < (TCPPUNCH_ATTEMPT_ID_SIZE + 2)) return -1;
    memset(out_hs, 0, sizeof(*out_hs));

    const uint8_t* p = in_buf;
    const uint8_t* end = in_buf + in_len;

    memcpy(out_hs->attempt_id, p, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    uint8_t src_len = *p++;
    if (src_len > TCPPUNCH_MAX_PEER_ID_LEN || (size_t)(end - p) < src_len) return -1;
    if (src_len > 0) {
        memcpy(out_hs->src_peer_id, p, src_len);
        p += src_len;
    }
    out_hs->src_peer_id[src_len] = '\0';

    if (p >= end) return -1;
    uint8_t dst_len = *p++;
    if (dst_len > TCPPUNCH_MAX_PEER_ID_LEN || (size_t)(end - p) < dst_len) return -1;
    if (dst_len > 0) {
        memcpy(out_hs->dst_peer_id, p, dst_len);
        p += dst_len;
    }
    out_hs->dst_peer_id[dst_len] = '\0';

    if (p >= end) return -1;
    out_hs->role = *p++;

    return 0;
}

int tcppunch_p2p_handshake_ack_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                     const tcppunch_p2p_handshake_ack_t* ack) {
    if (!out_buf || !ack) return -1;
    uint8_t src_len = (uint8_t)strlen(ack->src_peer_id);
    uint8_t dst_len = (uint8_t)strlen(ack->dst_peer_id);
    size_t needed = TCPPUNCH_ATTEMPT_ID_SIZE + 1 + src_len + 1 + dst_len + 1;
    if (buf_len < needed) return -1;

    uint8_t* p = out_buf;
    memcpy(p, ack->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    *p++ = src_len;
    if (src_len > 0) {
        memcpy(p, ack->src_peer_id, src_len);
        p += src_len;
    }

    *p++ = dst_len;
    if (dst_len > 0) {
        memcpy(p, ack->dst_peer_id, dst_len);
        p += dst_len;
    }

    *p++ = ack->status;

    if (out_len) *out_len = (size_t)(p - out_buf);
    return 0;
}

int tcppunch_p2p_handshake_ack_decode(tcppunch_p2p_handshake_ack_t* out_ack,
                                     const uint8_t* in_buf, size_t in_len) {
    if (!out_ack || !in_buf || in_len < (TCPPUNCH_ATTEMPT_ID_SIZE + 2)) return -1;
    memset(out_ack, 0, sizeof(*out_ack));

    const uint8_t* p = in_buf;
    const uint8_t* end = in_buf + in_len;

    memcpy(out_ack->attempt_id, p, TCPPUNCH_ATTEMPT_ID_SIZE);
    p += TCPPUNCH_ATTEMPT_ID_SIZE;

    uint8_t src_len = *p++;
    if (src_len > TCPPUNCH_MAX_PEER_ID_LEN || (size_t)(end - p) < src_len) return -1;
    if (src_len > 0) {
        memcpy(out_ack->src_peer_id, p, src_len);
        p += src_len;
    }
    out_ack->src_peer_id[src_len] = '\0';

    if (p >= end) return -1;
    uint8_t dst_len = *p++;
    if (dst_len > TCPPUNCH_MAX_PEER_ID_LEN || (size_t)(end - p) < dst_len) return -1;
    if (dst_len > 0) {
        memcpy(out_ack->dst_peer_id, p, dst_len);
        p += dst_len;
    }
    out_ack->dst_peer_id[dst_len] = '\0';

    if (p >= end) return -1;
    out_ack->status = *p++;

    return 0;
}
