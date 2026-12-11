#include "tcppunch/tcppunch.h"
#include "protocol.h"
#include "socket_util.h"
#include "obfuscation.h"
#include "ntrs_client.h"
#include "log.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <signal.h>

typedef struct { int calls; tcppunch_log_level_t level; char message[256]; } log_test_state_t;
static void capture_log(tcppunch_log_level_t level, const char* message, void* user_data) {
    log_test_state_t* state = (log_test_state_t*)user_data;
    state->calls++;
    state->level = level;
    snprintf(state->message, sizeof(state->message), "%s", message);
}
static void test_log_callback(void) {
    struct event_base* base = event_base_new();
    assert(base);
    tcppunch_context_t* one = tcppunch_context_create(base, TCPPUNCH_AF_INET, NULL);
    tcppunch_context_t* two = tcppunch_context_create(base, TCPPUNCH_AF_INET, NULL);
    assert(one && two);
    log_test_state_t first = {0}, second = {0};
    TCPPUNCH_LOG(one, TCPPUNCH_LOG_ERROR, "no callback");
    tcppunch_context_set_log_callback(one, capture_log, &first);
    tcppunch_context_set_log_callback(two, capture_log, &second);
    tcppunch_context_set_log_level(one, TCPPUNCH_LOG_WARN);
    tcppunch_context_set_log_level(two, TCPPUNCH_LOG_DEBUG);
    TCPPUNCH_LOG(one, TCPPUNCH_LOG_INFO, "filtered");
    TCPPUNCH_LOG(two, TCPPUNCH_LOG_INFO, "second");
    assert(first.calls == 0 && second.calls == 1);
    TCPPUNCH_LOG(one, TCPPUNCH_LOG_WARN, "problem %d", 42);
    assert(first.calls == 1 && first.level == TCPPUNCH_LOG_WARN);
    assert(strcmp(first.message, "problem 42") == 0);
    tcppunch_context_set_log_level(one, TCPPUNCH_LOG_OFF);
    TCPPUNCH_LOG(one, TCPPUNCH_LOG_ERROR, "disabled");
    assert(first.calls == 1);
    tcppunch_context_set_log_callback(two, NULL, NULL);
    TCPPUNCH_LOG(two, TCPPUNCH_LOG_ERROR, "callback removed");
    assert(second.calls == 1);
    tcppunch_context_destroy(one);
    tcppunch_context_destroy(two);
    event_base_free(base);
}

static void test_nat_is_direct_helper(void) {
    printf("[TEST] Testing tcppunch_nat_is_direct helper aligned with utp_nat_class...\n");
    assert(tcppunch_nat_is_direct(TCPPUNCH_NAT_OPEN_PUBLIC));
    assert(tcppunch_nat_is_direct(TCPPUNCH_NAT_FULL_CONE));
    assert(tcppunch_nat_is_direct((tcppunch_nat_class_t)1));
    assert(tcppunch_nat_is_direct((tcppunch_nat_class_t)3));

    /* OPEN_PUBLIC_WITH_FIREWALL (2) 存在入站防火墙拦截，无法单向直连，必须协助打洞 */
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_OPEN_PUBLIC_WITH_FIREWALL));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)2));

    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_UNKNOWN));
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_IP_RESTRICTED));
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_PORT_RESTRICTED));
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_SYMMETRIC));
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_SYMMETRIC_MULTI_LINE));
    assert(!tcppunch_nat_is_direct(TCPPUNCH_NAT_UDP_BLOCKED));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)0));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)4));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)5));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)6));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)7));
    assert(!tcppunch_nat_is_direct((tcppunch_nat_class_t)8));
    printf("       -> tcppunch_nat_is_direct PASSED!\n");
}

static void test_obfuscation(void) {
    printf("[TEST] Testing wire obfuscation...\n");
    tcppunch_obfuscation_keyset_t keyset;
    tcppunch_obfuscation_default_keyset(&keyset);

    uint8_t payload[] = "Hello Antigravity TCP Hole Punching Obfuscation Test Payload 1234567890!";
    size_t payload_len = sizeof(payload);
    size_t total_len = TCPPUNCH_HEADER_SIZE + payload_len;

    uint8_t wire[256];
    uint8_t selector = tcppunch_obfuscation_select_slot(12345678);
    assert(selector >= 1 && selector <= 14);

    tcppunch_header_t hdr = {
        .version = TCPPUNCH_PROTO_VERSION,
        .type = TCPPUNCH_MSG_UDP_PUNCH_REQUEST,
        .selector = 0,
        .reserved1 = 0,
        .length = (uint32_t)payload_len
    };
    tcppunch_header_encode(wire, sizeof(wire), &hdr);
    memcpy(wire + TCPPUNCH_HEADER_SIZE, payload, payload_len);

    /* 混淆前检查：wire[2] == 0 (canonical reserved[0]) */
    assert(wire[2] == 0);

    /* 执行混淆 */
    assert(tcppunch_obfuscation_apply(wire, total_len, 0, &keyset, selector, selector) == 0);
    /* 混淆后检查：wire[2] 等于 selector */
    assert(wire[2] == selector);
    /* payload 应该已被混淆 */
    assert(memcmp(wire + TCPPUNCH_HEADER_SIZE, payload, payload_len) != 0);

    /* 执行反混淆 */
    assert(tcppunch_obfuscation_decode(wire, total_len, &keyset) == true);
    /* 反混淆后检查：wire[2] 还原为 0 */
    assert(wire[2] == 0);
    /* 校验还原的数据 */
    assert(memcmp(wire + TCPPUNCH_HEADER_SIZE, payload, payload_len) == 0);
    printf("       -> Wire obfuscation PASSED!\n");
}

static void test_protocol_plan(void) {
    printf("[TEST] Testing candidate plan encode/decode...\n");
    tcppunch_candidate_plan_t plan_in;
    memset(&plan_in, 0, sizeof(plan_in));
    strncpy(plan_in.peer_id, "example-node", sizeof(plan_in.peer_id) - 1);
    memset(plan_in.attempt_id, 0xAB, sizeof(plan_in.attempt_id));
    plan_in.nat_class = TCPPUNCH_NAT_PORT_RESTRICTED;

    plan_in.observed_public.family = TCPPUNCH_AF_INET;
    strncpy(plan_in.observed_public.ip, "203.0.113.45", sizeof(plan_in.observed_public.ip) - 1);
    plan_in.observed_public.port = 54321;

    plan_in.upnp_count = 1;
    plan_in.upnp_mappings[0].local_endpoint.family = TCPPUNCH_AF_INET;
    strncpy(plan_in.upnp_mappings[0].local_endpoint.ip, "192.168.1.100", 63);
    plan_in.upnp_mappings[0].local_endpoint.port = 50001;
    plan_in.upnp_mappings[0].public_endpoint.family = TCPPUNCH_AF_INET;
    strncpy(plan_in.upnp_mappings[0].public_endpoint.ip, "203.0.113.45", 63);
    plan_in.upnp_mappings[0].public_endpoint.port = 38920;

    plan_in.local_count = 2;
    plan_in.local_candidates[0].family = TCPPUNCH_AF_INET;
    strncpy(plan_in.local_candidates[0].ip, "192.168.1.100", 63);
    plan_in.local_candidates[0].port = 50001;
    plan_in.local_candidates[1].family = TCPPUNCH_AF_INET6;
    strncpy(plan_in.local_candidates[1].ip, "2409:8a00:1234::1", 63);
    plan_in.local_candidates[1].port = 50001;

    uint8_t buf[1024];
    size_t encoded_len = 0;
    assert(tcppunch_candidate_plan_encode(buf, sizeof(buf), &encoded_len, &plan_in) == 0);
    assert(encoded_len > 0);

    tcppunch_candidate_plan_t plan_out;
    assert(tcppunch_candidate_plan_decode(&plan_out, buf, encoded_len) == 0);

    assert(strcmp(plan_out.peer_id, plan_in.peer_id) == 0);
    assert(plan_out.nat_class == plan_in.nat_class);
    assert(plan_out.observed_public.port == plan_in.observed_public.port);
    assert(strcmp(plan_out.observed_public.ip, plan_in.observed_public.ip) == 0);
    assert(plan_out.upnp_count == 1);
    assert(plan_out.upnp_mappings[0].public_endpoint.port == 38920);
    assert(plan_out.local_count == 2);
    assert(strcmp(plan_out.local_candidates[1].ip, "2409:8a00:1234::1") == 0);

    printf("       -> Candidate plan encode/decode PASSED!\n");
}

static void test_p2p_handshake_codec(void) {
    printf("[TEST] Testing P2P handshake encode/decode...\n");

    tcppunch_p2p_handshake_t hs_in;
    memset(&hs_in, 0, sizeof(hs_in));
    for (int i = 0; i < 16; ++i) hs_in.attempt_id[i] = (uint8_t)(i + 1);
    strcpy(hs_in.src_peer_id, "node_alpha");
    strcpy(hs_in.dst_peer_id, "node_beta");
    hs_in.role = TCPPUNCH_ROLE_SIMULTANEOUS;

    uint8_t buf[256];
    size_t len = 0;
    assert(tcppunch_p2p_handshake_encode(buf, sizeof(buf), &len, &hs_in) == 0);
    assert(len > 0);

    tcppunch_p2p_handshake_t hs_out;
    assert(tcppunch_p2p_handshake_decode(&hs_out, buf, len) == 0);
    assert(memcmp(hs_out.attempt_id, hs_in.attempt_id, 16) == 0);
    assert(strcmp(hs_out.src_peer_id, "node_alpha") == 0);
    assert(strcmp(hs_out.dst_peer_id, "node_beta") == 0);
    assert(hs_out.role == TCPPUNCH_ROLE_SIMULTANEOUS);

    tcppunch_p2p_handshake_ack_t ack_in;
    memset(&ack_in, 0, sizeof(ack_in));
    memcpy(ack_in.attempt_id, hs_in.attempt_id, 16);
    strcpy(ack_in.src_peer_id, "node_beta");
    strcpy(ack_in.dst_peer_id, "node_alpha");
    ack_in.status = 0;

    assert(tcppunch_p2p_handshake_ack_encode(buf, sizeof(buf), &len, &ack_in) == 0);
    tcppunch_p2p_handshake_ack_t ack_out;
    assert(tcppunch_p2p_handshake_ack_decode(&ack_out, buf, len) == 0);
    assert(memcmp(ack_out.attempt_id, ack_in.attempt_id, 16) == 0);
    assert(strcmp(ack_out.src_peer_id, "node_beta") == 0);
    assert(strcmp(ack_out.dst_peer_id, "node_alpha") == 0);
    assert(ack_out.status == 0);

    printf("       -> P2P handshake encode/decode PASSED!\n");
}

static void on_unexpected_connected(tcppunch_context_t* ctx, tcppunch_status_t status,
                                   const char* peer_id, evutil_socket_t sock,
                                   tcppunch_role_t role, void* u) {
    (void)ctx; (void)status; (void)peer_id; (void)sock; (void)role; (void)u;
    assert(0 && "Port scanner was unexpectedly delivered to application callback!");
}

static void test_scanner_rejection(void) {
    printf("[TEST] Testing port scanner / spurious connection rejection...\n");
    struct event_base* base = event_base_new();
    assert(base != NULL);

    tcppunch_callbacks_t cbs = {
        .on_connected = on_unexpected_connected,
        .user_data = NULL
    };
    tcppunch_context_t* ctx = tcppunch_context_create(base, TCPPUNCH_AF_INET, &cbs);
    assert(ctx != NULL);
    uint16_t port = tcppunch_context_get_bind_port(ctx);
    assert(port > 0);

    /* 模拟扫描器发起连接并发送 HTTP GET */
    evutil_socket_t scan_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(scan_fd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

    assert(connect(scan_fd, (struct sockaddr*)&sin, sizeof(sin)) == 0);
    const char http_req[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    send(scan_fd, http_req, (int)strlen(http_req), 0);

    /* 运行事件循环 100ms，等待 context 鉴权失败并主动关闭 */
    struct timeval tv = {0, 100 * 1000};
    event_base_loopexit(base, &tv);
    event_base_dispatch(base);

    /* 验证扫描器 socket 收到 EOF 或 RST */
    char buf[32];
    int n = recv(scan_fd, buf, sizeof(buf), 0);
    assert(n <= 0);
    evutil_closesocket(scan_fd);

    tcppunch_context_destroy(ctx);
    event_base_free(base);
    printf("       -> Port scanner rejection PASSED!\n");
}

static void test_handshake_peer_id_rejection(void) {
    printf("[TEST] Testing inbound handshake with mismatched peer ID rejection...\n");
    struct event_base* base = event_base_new();
    assert(base != NULL);

    tcppunch_callbacks_t cbs = {
        .on_connected = on_unexpected_connected,
        .user_data = NULL
    };
    tcppunch_context_t* ctx = tcppunch_context_create(base, TCPPUNCH_AF_INET, &cbs);
    assert(ctx != NULL);
    uint16_t port = tcppunch_context_get_bind_port(ctx);
    assert(port > 0);

    evutil_socket_t client_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(client_fd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    assert(connect(client_fd, (struct sockaddr*)&sin, sizeof(sin)) == 0);

    tcppunch_p2p_handshake_t hs;
    memset(&hs, 0, sizeof(hs));
    for (int i = 0; i < TCPPUNCH_ATTEMPT_ID_SIZE; ++i) hs.attempt_id[i] = (uint8_t)i;
    strncpy(hs.src_peer_id, "rogue_attacker", sizeof(hs.src_peer_id) - 1);
    strncpy(hs.dst_peer_id, "wrong_dest", sizeof(hs.dst_peer_id) - 1);

    uint8_t payload[256];
    size_t payload_len = 0;
    assert(tcppunch_p2p_handshake_encode(payload, sizeof(payload), &payload_len, &hs) == 0);

    uint8_t packet[512];
    tcppunch_header_t hdr;
    hdr.version = TCPPUNCH_PROTO_VERSION;
    hdr.type = TCPPUNCH_MSG_P2P_HANDSHAKE;
    hdr.selector = 0;
    hdr.reserved1 = 0;
    hdr.length = (uint32_t)payload_len;

    assert(tcppunch_header_encode(packet, sizeof(packet), &hdr) == 0);
    memcpy(packet + TCPPUNCH_HEADER_SIZE, payload, payload_len);
    size_t total_len = TCPPUNCH_HEADER_SIZE + payload_len;

    tcppunch_obfuscation_keyset_t default_keys;
    tcppunch_obfuscation_default_keyset(&default_keys);
    tcppunch_obfuscation_apply(packet, total_len, 0, &default_keys, 0, 0);

    send(client_fd, (const char*)packet, (int)total_len, 0);

    struct timeval tv = {0, 100 * 1000};
    event_base_loopexit(base, &tv);
    event_base_dispatch(base);

    char buf[32];
    int n = recv(client_fd, buf, sizeof(buf), 0);
    assert(n <= 0);
    evutil_closesocket(client_fd);

    tcppunch_context_destroy(ctx);
    event_base_free(base);
    printf("       -> Mismatched peer ID handshake rejection PASSED!\n");
}

static void test_context_cancel(void) {
    printf("[TEST] Testing immediate context cancellation and destruction...\n");
    struct event_base* base = event_base_new();
    assert(base != NULL);

    tcppunch_callbacks_t cbs = {0};
    tcppunch_context_t* ctx = tcppunch_context_create(base, TCPPUNCH_AF_INET, &cbs);
    assert(ctx != NULL);

    tcppunch_target_t target = TCPPUNCH_TARGET_INIT;
    target.local_peer_id  = "cancel_caller";
    target.target_peer_id = "target";
    target.ntrs_host      = "127.0.0.1";
    target.ntrs_port      = 17899; /* 不可达服务 */
    target.timeout_ms     = 5000;

    assert(tcppunch_context_connect_peer(ctx, &target) == 0);

    /* 立即取消打洞并销毁 Context，验证无野指针与崩溃 */
    tcppunch_context_cancel(ctx);
    tcppunch_context_destroy(ctx);
    event_base_free(base);
    printf("       -> Context cancellation and immediate destruction PASSED!\n");
}

int main(void) {
#if !defined(_WIN32)
    signal(SIGPIPE, SIG_IGN);
#endif
    printf("============================================\n");
    printf(" Running libtcppunch Unit Tests\n");
    printf("============================================\n");
    test_log_callback();
    test_nat_is_direct_helper();
    test_obfuscation();
    test_protocol_plan();
    test_p2p_handshake_codec();
    test_scanner_rejection();
    test_handshake_peer_id_rejection();
    test_context_cancel();
    printf("============================================\n");
    printf(" ALL TESTS PASSED SUCCESSFULLY!\n");
    printf("============================================\n");
    return 0;
}
