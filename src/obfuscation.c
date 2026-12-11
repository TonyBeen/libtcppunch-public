#include "obfuscation.h"
#include <string.h>
#include <assert.h>

static const uint8_t k_default_keyset[TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT][TCPPUNCH_OBFUSCATION_SEED_SIZE] = {
    {0x8eu, 0x21u, 0x5au, 0xc4u, 0x13u, 0x6fu, 0x98u, 0x02u, 0xb7u, 0x4du, 0xe0u, 0x39u, 0x76u, 0xacu, 0x55u, 0x1bu},
    {0x32u, 0xd9u, 0x70u, 0x0fu, 0xa5u, 0x48u, 0xceu, 0x81u, 0x1du, 0xf4u, 0x67u, 0xb2u, 0x09u, 0x5cu, 0x93u, 0xe8u},
    {0xc7u, 0x04u, 0xadu, 0x58u, 0x96u, 0x2bu, 0xf1u, 0x3eu, 0x64u, 0xd0u, 0x17u, 0x8au, 0xb5u, 0x49u, 0xecu, 0x20u},
    {0x5du, 0xb8u, 0x16u, 0xe3u, 0x2cu, 0x91u, 0x4au, 0xf7u, 0x08u, 0xc6u, 0x73u, 0x9eu, 0x35u, 0xd4u, 0x6bu, 0xa0u},
    {0xf2u, 0x6cu, 0x83u, 0x19u, 0xd7u, 0x40u, 0xaeu, 0x65u, 0x0bu, 0x94u, 0x3fu, 0xc1u, 0x78u, 0x25u, 0xedu, 0x56u},
    {0x0au, 0xe5u, 0x4cu, 0xb1u, 0x7du, 0x26u, 0x90u, 0xdfu, 0x53u, 0x18u, 0xa7u, 0x68u, 0xcdu, 0x34u, 0xf9u, 0x82u},
    {0x9bu, 0x47u, 0xf0u, 0x2du, 0x61u, 0xceu, 0x85u, 0x3au, 0xd8u, 0x14u, 0x6eu, 0xb9u, 0x05u, 0x7cu, 0xa2u, 0x59u},
    {0x44u, 0x9fu, 0x28u, 0xd6u, 0x71u, 0x0cu, 0xb3u, 0xeau, 0x5fu, 0x86u, 0x1au, 0xc8u, 0x39u, 0xf5u, 0x62u, 0x0du},
    {0xd1u, 0x3bu, 0xa4u, 0x75u, 0x0eu, 0x98u, 0x46u, 0xc2u, 0x6du, 0xf8u, 0x20u, 0x5bu, 0xb0u, 0x17u, 0xecu, 0x94u},
    {0x67u, 0xc0u, 0x1fu, 0x8du, 0x52u, 0xe9u, 0x34u, 0xabu, 0x79u, 0x06u, 0xd5u, 0x4eu, 0x91u, 0x2au, 0xf3u, 0x68u},
    {0x24u, 0x7au, 0xd3u, 0x0bu, 0xbcu, 0x56u, 0x89u, 0xe1u, 0x3du, 0xa6u, 0x4fu, 0x10u, 0xc9u, 0x75u, 0x2eu, 0x98u},
    {0xb6u, 0x0du, 0x94u, 0x63u, 0x1eu, 0xc7u, 0x38u, 0xfau, 0x85u, 0x29u, 0xdeu, 0x47u, 0x70u, 0xabu, 0x15u, 0xecu},
    {0x7fu, 0xe2u, 0x49u, 0xa0u, 0x36u, 0x8cu, 0xd1u, 0x5bu, 0x0fu, 0xb4u, 0x68u, 0x95u, 0x2cu, 0xf6u, 0x13u, 0xcdu},
    {0x18u, 0xb5u, 0x6eu, 0xd4u, 0x41u, 0x9au, 0x27u, 0xf0u, 0xceu, 0x53u, 0x0du, 0x86u, 0x79u, 0x34u, 0xebu, 0x62u},
    {0xe8u, 0x31u, 0x7cu, 0x05u, 0xadu, 0x64u, 0x92u, 0x3fu, 0x50u, 0xcbu, 0x16u, 0xf9u, 0x47u, 0x80u, 0x2du, 0xb6u},
    {0x4fu, 0x96u, 0x20u, 0xdbu, 0x75u, 0x0au, 0xc4u, 0x38u, 0xe7u, 0x51u, 0x8bu, 0x14u, 0xf2u, 0x6du, 0xa9u, 0x03u},
};

static uint64_t tcppunch_mix64(uint64_t value) {
    value ^= value >> 30u;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27u;
    value *= UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31u);
}

static uint64_t tcppunch_load_be64(const uint8_t bytes[8]) {
    return ((uint64_t)bytes[0] << 56u) | ((uint64_t)bytes[1] << 48u) | ((uint64_t)bytes[2] << 40u) |
           ((uint64_t)bytes[3] << 32u) | ((uint64_t)bytes[4] << 24u) | ((uint64_t)bytes[5] << 16u) |
           ((uint64_t)bytes[6] << 8u) | (uint64_t)bytes[7];
}

uint8_t tcppunch_obfuscation_expand_byte(const uint8_t seed[TCPPUNCH_OBFUSCATION_SEED_SIZE], size_t offset) {
    uint64_t state = tcppunch_load_be64(seed) ^
                     ((tcppunch_load_be64(seed + 8u) << 29u) |
                      (tcppunch_load_be64(seed + 8u) >> 35u));
    state ^= ((uint64_t)offset + UINT64_C(1)) * UINT64_C(0x9e3779b97f4a7c15);
    state = tcppunch_mix64(state);
    return (uint8_t)(state >> ((offset & 7u) * 8u));
}

void tcppunch_obfuscation_default_keyset(tcppunch_obfuscation_keyset_t* keyset) {
    if (!keyset) return;
    memcpy(keyset->seeds, k_default_keyset, sizeof(k_default_keyset));
    keyset->epoch = 0;
}

uint8_t tcppunch_obfuscation_select_slot(uint64_t salt) {
    uint64_t hash = tcppunch_mix64(salt ^ UINT64_C(0x1469598103934665));
    return (uint8_t)(1u + (hash % TCPPUNCH_OBFUSCATION_SENDABLE_SLOT_COUNT));
}

int tcppunch_obfuscation_apply(uint8_t* data, size_t length, size_t wire_offset,
                              const tcppunch_obfuscation_keyset_t* keyset,
                              uint8_t seed_slot, uint8_t wire_selector) {
    if (!data || !keyset || seed_slot >= TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT) {
        return -1;
    }
    const uint8_t* seed = keyset->seeds[seed_slot];
    for (size_t i = 0; i < length; ++i) {
        size_t abs_offset = wire_offset + i;
        if (abs_offset == 2u) {
            data[i] = wire_selector;
        } else {
            data[i] ^= tcppunch_obfuscation_expand_byte(seed, abs_offset);
        }
    }
    return 0;
}

static bool tcppunch_try_decode_slot(uint8_t* data, size_t length,
                                    const tcppunch_obfuscation_keyset_t* keyset,
                                    uint8_t slot, uint8_t selector) {
    if (slot >= TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT) return false;

    /* 先尝试反混淆前 8 字节头部并验证 */
    uint8_t header_buf[TCPPUNCH_HEADER_SIZE];
    memcpy(header_buf, data, TCPPUNCH_HEADER_SIZE);

    const uint8_t* seed = keyset->seeds[slot];
    for (size_t i = 0; i < TCPPUNCH_HEADER_SIZE; ++i) {
        if (i == 2u) {
            header_buf[i] = 0;
        } else {
            header_buf[i] ^= tcppunch_obfuscation_expand_byte(seed, i);
        }
    }

    /* 验证 canonical 头部的约束 */
    uint8_t ver = header_buf[0];
    uint8_t res0 = header_buf[2];
    uint8_t res1 = header_buf[3];
    uint32_t payload_len = ((uint32_t)header_buf[4] << 24) |
                           ((uint32_t)header_buf[5] << 16) |
                           ((uint32_t)header_buf[6] << 8) |
                           (uint32_t)header_buf[7];

    if (ver != TCPPUNCH_PROTO_VERSION || res0 != 0 || res1 != 0) {
        return false;
    }
    if (payload_len + TCPPUNCH_HEADER_SIZE != length) {
        return false;
    }

    /* 头部校验通过，就地反混淆整包 */
    for (size_t i = 0; i < length; ++i) {
        if (i == 2u) {
            data[i] = 0;
        } else {
            data[i] ^= tcppunch_obfuscation_expand_byte(seed, i);
        }
    }
    return true;
}

bool tcppunch_obfuscation_decode(uint8_t* data, size_t length,
                                const tcppunch_obfuscation_keyset_t* keyset) {
    if (!data || length < TCPPUNCH_HEADER_SIZE || !keyset) {
        return false;
    }
    /* 从未混淆的固定偏移读取 selector */
    uint8_t selector = data[2];
    if (selector < 1 || selector > TCPPUNCH_OBFUSCATION_SENDABLE_SLOT_COUNT) {
        return false;
    }

    /* 尝试 slot: i, i-1, i+1 */
    uint8_t candidate_slots[3];
    candidate_slots[0] = selector;
    candidate_slots[1] = (selector > 0) ? (selector - 1) : 0;
    candidate_slots[2] = (selector + 1 < TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT) ? (selector + 1) : selector;

    for (int idx = 0; idx < 3; ++idx) {
        uint8_t slot = candidate_slots[idx];
        if (tcppunch_try_decode_slot(data, length, keyset, slot, selector)) {
            return true;
        }
    }
    return false;
}

bool tcppunch_obfuscation_peek_header_slot(const uint8_t* header_8bytes,
                                           const tcppunch_obfuscation_keyset_t* keyset,
                                           tcppunch_header_t* out_hdr,
                                           uint8_t* out_slot) {
    if (!header_8bytes || !keyset || !out_hdr) return false;

    uint8_t selector = header_8bytes[2];
    if (selector < 1 || selector > TCPPUNCH_OBFUSCATION_SENDABLE_SLOT_COUNT) {
        return false;
    }

    uint8_t candidate_slots[3];
    candidate_slots[0] = selector;
    candidate_slots[1] = (uint8_t)(selector - 1);
    candidate_slots[2] = (selector + 1 < TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT) ? (uint8_t)(selector + 1) : selector;

    for (int idx = 0; idx < 3; ++idx) {
        uint8_t slot = candidate_slots[idx];
        const uint8_t* seed = keyset->seeds[slot];
        uint8_t header_buf[TCPPUNCH_HEADER_SIZE];
        memcpy(header_buf, header_8bytes, TCPPUNCH_HEADER_SIZE);

        for (size_t i = 0; i < TCPPUNCH_HEADER_SIZE; ++i) {
            if (i == 2u) {
                header_buf[i] = 0;
            } else {
                header_buf[i] ^= tcppunch_obfuscation_expand_byte(seed, i);
            }
        }

        uint8_t ver = header_buf[0];
        uint8_t res0 = header_buf[2];
        uint8_t res1 = header_buf[3];
        if (ver == TCPPUNCH_PROTO_VERSION && res0 == 0 && res1 == 0) {
            tcppunch_header_t decoded;
            if (tcppunch_header_decode(&decoded, header_buf, TCPPUNCH_HEADER_SIZE) == 0 &&
                decoded.length <= TCPPUNCH_MAX_PAYLOAD_SIZE) {
                *out_hdr = decoded;
                if (out_slot) {
                    *out_slot = slot;
                }
                return true;
            }
        }
    }
    return false;
}

bool tcppunch_obfuscation_peek_header(const uint8_t* header_8bytes,
                                      const tcppunch_obfuscation_keyset_t* keyset,
                                      tcppunch_header_t* out_hdr) {
    return tcppunch_obfuscation_peek_header_slot(header_8bytes, keyset, out_hdr, NULL);
}
