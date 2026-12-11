#ifndef TCPPUNCH_PROTOCOL_H
#define TCPPUNCH_PROTOCOL_H

#include "tcppunch/tcppunch.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TCPPUNCH_PROTO_VERSION                   0x01u
#define TCPPUNCH_HEADER_SIZE                     8u
#define TCPPUNCH_MAX_PAYLOAD_SIZE                4096u
#define TCPPUNCH_MAX_PEER_ID_LEN                 128u
#define TCPPUNCH_ATTEMPT_ID_SIZE                 16u

#define TCPPUNCH_OBFUSCATION_SENDABLE_SLOT_COUNT 14u  /* slots 1..14 */

#define TCPPUNCH_MAX_UPNP_MAPPINGS               3u
#define TCPPUNCH_MAX_LOCAL_CANDIDATES            7u
#define TCPPUNCH_MAX_CANDIDATES                  12u

/* 消息类型定义 */
typedef enum {
    /* TCP 保活长连接控制帧 (7802/TCP) */
    TCPPUNCH_MSG_TCP_REGISTER        = 0x01u,
    TCPPUNCH_MSG_TCP_REGISTERED      = 0x02u,
    TCPPUNCH_MSG_TCP_PING            = 0x03u,
    TCPPUNCH_MSG_TCP_PONG            = 0x04u,
    TCPPUNCH_MSG_TCP_PUNCH_NOTIFY    = 0x05u,
    TCPPUNCH_MSG_TCP_UNREGISTER      = 0x06u,

    /* UDP 无状态查询与单 RTT 打洞报文 (7802/UDP) */
    TCPPUNCH_MSG_UDP_TCP_QUERY       = 0x10u,
    TCPPUNCH_MSG_UDP_TCP_QUERY_OK    = 0x11u,
    TCPPUNCH_MSG_UDP_TCP_QUERY_FAIL  = 0x12u,
    TCPPUNCH_MSG_UDP_PUNCH_REQUEST   = 0x13u,
    TCPPUNCH_MSG_UDP_PUNCH_RESPONSE  = 0x14u,

    /* P2P 直连首包身份校验与双连仲裁控制帧 */
    TCPPUNCH_MSG_P2P_HANDSHAKE       = 0x20u,
    TCPPUNCH_MSG_P2P_HANDSHAKE_ACK   = 0x21u
} tcppunch_msg_type_t;

/* 错误与原因码 */
typedef enum {
    TCPPUNCH_REASON_OK               = 0u,
    TCPPUNCH_REASON_PEER_NOT_FOUND   = 1u,
    TCPPUNCH_REASON_PEER_OFFLINE     = 2u,
    TCPPUNCH_REASON_INVALID_MSG      = 3u,
    TCPPUNCH_REASON_INTERNAL_ERROR   = 4u,
    TCPPUNCH_REASON_TIMEOUT          = 5u
} tcppunch_reason_code_t;

/* 节点候选计划全集（用于自包含交换） */
typedef struct tcppunch_candidate_plan_s {
    char                    peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    uint8_t                 attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
    tcppunch_nat_class_t    nat_class;
    tcppunch_endpoint_t     observed_public;
    tcppunch_upnp_mapping_t upnp_mappings[TCPPUNCH_MAX_UPNP_MAPPINGS];
    uint8_t                 upnp_count;
    tcppunch_endpoint_t     local_candidates[TCPPUNCH_MAX_LOCAL_CANDIDATES];
    uint8_t                 local_count;
} tcppunch_candidate_plan_t;

/* 固定 8 字节消息头 */
typedef struct tcppunch_header_s {
    uint8_t  version;
    uint8_t  type;
    uint8_t  selector;   /* Reserved[0] in canonical (0), selector in wire */
    uint8_t  reserved1;  /* Reserved[1] (0) */
    uint32_t length;     /* Payload length in host byte order */
} tcppunch_header_t;

/* 编解码工具函数 */
int tcppunch_header_encode(uint8_t* out_buf, size_t buf_len, const tcppunch_header_t* header);
int tcppunch_header_decode(tcppunch_header_t* out_header, const uint8_t* in_buf, size_t buf_len);

int tcppunch_candidate_plan_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                   const tcppunch_candidate_plan_t* plan);
int tcppunch_candidate_plan_decode(tcppunch_candidate_plan_t* out_plan,
                                   const uint8_t* in_buf, size_t in_len);

/* P2P 首包身份校验帧 */
typedef struct {
    uint8_t  attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
    char     src_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    char     dst_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    uint8_t  role;
} tcppunch_p2p_handshake_t;

typedef struct {
    uint8_t  attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
    char     src_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    char     dst_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    uint8_t  status;
} tcppunch_p2p_handshake_ack_t;

int tcppunch_p2p_handshake_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                  const tcppunch_p2p_handshake_t* hs);
int tcppunch_p2p_handshake_decode(tcppunch_p2p_handshake_t* out_hs,
                                  const uint8_t* in_buf, size_t in_len);

int tcppunch_p2p_handshake_ack_encode(uint8_t* out_buf, size_t buf_len, size_t* out_len,
                                      const tcppunch_p2p_handshake_ack_t* ack);
int tcppunch_p2p_handshake_ack_decode(tcppunch_p2p_handshake_ack_t* out_ack,
                                      const uint8_t* in_buf, size_t in_len);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_PROTOCOL_H */
