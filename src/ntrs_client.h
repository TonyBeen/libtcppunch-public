#ifndef TCPPUNCH_NTRS_CLIENT_H
#define TCPPUNCH_NTRS_CLIENT_H

#include <event2/event.h>
#include <event2/util.h>
#include "tcppunch/tcppunch.h"
#include "protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tcppunch_ntrs_keepalive_client_s tcppunch_ntrs_keepalive_client_t;
typedef struct tcppunch_ntrs_punch_request_s    tcppunch_ntrs_punch_request_t;

/* 被叫端收到外部打洞通知回调 */
typedef void (*tcppunch_on_punch_notify_fn)(
    tcppunch_context_t* ctx,
    const tcppunch_candidate_plan_t* caller_plan,
    void* user_data
);

/* 主叫端收到打洞响应回调 */
typedef void (*tcppunch_on_punch_response_fn)(
    tcppunch_context_t* ctx,
    tcppunch_status_t   status,
    const tcppunch_candidate_plan_t* target_plan,
    void* user_data
);

/* 1. 创建被叫端 TCP 映射保活客户端 */
tcppunch_ntrs_keepalive_client_t* tcppunch_ntrs_keepalive_start(
    tcppunch_context_t* ctx,
    struct event_base* base,
    const char* ntrs_host,
    uint16_t ntrs_port,
    uint16_t local_bind_port,
    const tcppunch_candidate_plan_t* local_plan,
    const tcppunch_obfuscation_keyset_t* keyset,
    uint32_t keepalive_interval_ms,
    tcppunch_on_keepalive_state_fn on_state,
    tcppunch_on_punch_notify_fn on_notify,
    void* user_data
);

/* 更新保活客户端的本地候选计划或 keyset */
void tcppunch_ntrs_keepalive_update_plan(
    tcppunch_ntrs_keepalive_client_t* client,
    const tcppunch_candidate_plan_t* local_plan
);

void tcppunch_ntrs_keepalive_update_keyset(
    tcppunch_ntrs_keepalive_client_t* client,
    const tcppunch_obfuscation_keyset_t* keyset
);

void tcppunch_ntrs_keepalive_stop(tcppunch_ntrs_keepalive_client_t* client);

/* 2. 发起主叫端单 RTT 自包含 UDP 打洞请求 */
tcppunch_ntrs_punch_request_t* tcppunch_ntrs_send_punch_request(
    tcppunch_context_t* ctx,
    struct event_base* base,
    const char* ntrs_host,
    uint16_t ntrs_port,
    const char* target_peer_id,
    const tcppunch_candidate_plan_t* my_plan,
    const tcppunch_obfuscation_keyset_t* keyset,
    uint32_t timeout_ms,
    tcppunch_on_punch_response_fn on_response,
    void* user_data
);

void tcppunch_ntrs_cancel_punch_request(tcppunch_ntrs_punch_request_t* req);
void tcppunch_ntrs_punch_request_free(tcppunch_ntrs_punch_request_t* req);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_NTRS_CLIENT_H */
