#ifndef TCPPUNCH_PUNCH_RACING_H
#define TCPPUNCH_PUNCH_RACING_H

#include <event2/event.h>
#include <event2/util.h>
#include "tcppunch/tcppunch.h"
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tcppunch_racing_session_s tcppunch_racing_session_t;

/* 完成回调 */
typedef void (*tcppunch_racing_complete_fn)(
    tcppunch_context_t* ctx,
    tcppunch_status_t   status,
    const char*         peer_id,
    const uint8_t       attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE],
    evutil_socket_t     winner_sock,
    tcppunch_role_t     role,
    void*               user_data
);

/* 创建并启动异步多候选并发打洞 Session */
tcppunch_racing_session_t* tcppunch_racing_start(
    tcppunch_context_t* ctx,
    struct event_base* base,
    tcppunch_af_t af,
    const tcppunch_candidate_plan_t* local_plan,
    const char* bind_ip,
    const char* bind_interface,
    uint16_t local_bind_port,
    const tcppunch_candidate_plan_t* target_plan,
    const tcppunch_obfuscation_keyset_t* keyset,
    uint32_t timeout_ms,
    bool is_caller,
    tcppunch_racing_complete_fn on_complete,
    void* user_data
);

/* 停止并释放打洞 Session */
void tcppunch_racing_stop(tcppunch_racing_session_t* session);

/* 获取当前竞速目标的 peer_id */
const char* tcppunch_racing_get_target_peer_id(const tcppunch_racing_session_t* session);

/* 获取当前竞速 attempt_id */
const uint8_t* tcppunch_racing_get_attempt_id(const tcppunch_racing_session_t* session);

/* 检查 session 是否匹配 attempt_id */
bool tcppunch_racing_matches_attempt(const tcppunch_racing_session_t* session,
                                     const uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE]);

/* 处理入站已校验的握手连接并执行双连碰撞仲裁 */
int tcppunch_racing_handle_inbound(tcppunch_racing_session_t* session,
                                   evutil_socket_t sock,
                                   const char* remote_peer_id,
                                   const uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_PUNCH_RACING_H */
