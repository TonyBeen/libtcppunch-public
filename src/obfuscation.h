#ifndef TCPPUNCH_OBFUSCATION_H
#define TCPPUNCH_OBFUSCATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 初始化为内置默认种子表 */
void tcppunch_obfuscation_default_keyset(tcppunch_obfuscation_keyset_t* keyset);

/* 生成一个 1..14 的发送 selector */
uint8_t tcppunch_obfuscation_select_slot(uint64_t salt);

/* 生成特定偏移处的单字节混淆掩码 */
uint8_t tcppunch_obfuscation_expand_byte(const uint8_t seed[TCPPUNCH_OBFUSCATION_SEED_SIZE], size_t offset);

/* 对缓冲区执行整包/整帧混淆 (从 wire_offset 处开始计算掩码) */
int tcppunch_obfuscation_apply(uint8_t* data, size_t length, size_t wire_offset,
                              const tcppunch_obfuscation_keyset_t* keyset,
                              uint8_t seed_slot, uint8_t wire_selector);

/* 反混淆解码与校验 (支持 slot ± 1 滑动容差尝试) */
bool tcppunch_obfuscation_decode(uint8_t* data, size_t length,
                                const tcppunch_obfuscation_keyset_t* keyset);

/* 预检并试探解码前 8 字节消息头 (获取 payload 长度供 TCP 流分包) */
bool tcppunch_obfuscation_peek_header(const uint8_t* header_8bytes,
                                      const tcppunch_obfuscation_keyset_t* keyset,
                                      tcppunch_header_t* out_hdr);

/* 预检并试探解码前 8 字节消息头，可选返回命中的槽位 (支持 slot ± 1 滑动容差) */
bool tcppunch_obfuscation_peek_header_slot(const uint8_t* header_8bytes,
                                           const tcppunch_obfuscation_keyset_t* keyset,
                                           tcppunch_header_t* out_hdr,
                                           uint8_t* out_slot);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_OBFUSCATION_H */
