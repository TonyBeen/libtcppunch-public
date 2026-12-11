#include "log.h"
#include "tcppunch/tcppunch.h"
#include "socket_util.h"
#include "obfuscation.h"
#include "punch_racing.h"
#include "ntrs_client.h"

#include <cstdio>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unordered_map>

typedef struct pending_inbound_s {
    struct pending_inbound_s* next;
    struct tcppunch_context_s* ctx;
    evutil_socket_t           sock;
    struct event*             read_ev;
    struct event*             timer_ev;
    uint8_t                   buf[512];
    size_t                    buf_len;
    bool                      in_read_cb;
} pending_inbound_t;

struct caller_req_info_t {
    tcppunch_context_t* ctx;
    uint8_t             attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
    char                target_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    void*               user_data;
};

struct tcppunch_context_s {
    struct event_base*                 base;
    tcppunch_af_t                      af;
    tcppunch_callbacks_t               callbacks;
    tcppunch_log_callback_t            log_callback;
    void*                              log_user_data;
    tcppunch_log_level_t               log_level;

    char                               bind_interface[64];
    char                               bind_ip[64];

    uint16_t                           local_bind_port;
    evutil_socket_t                    listen_sock;
    struct event*                      listen_ev;
    pending_inbound_t*                 pending_inbounds;

    tcppunch_candidate_plan_t          local_plan;
    tcppunch_obfuscation_keyset_t      keyset;

    tcppunch_ntrs_keepalive_client_t*  keepalive_client;

    std::unordered_map<std::string, tcppunch_ntrs_punch_request_t*> punch_requests;
    std::unordered_map<std::string, tcppunch_racing_session_t*>      racing_sessions;

    std::vector<tcppunch_racing_session_t*>     dead_racing_sessions;
    std::vector<pending_inbound_t*>             dead_pending_inbounds;
    std::vector<tcppunch_ntrs_punch_request_t*> dead_punch_requests;
    struct event*                               deferred_cleanup_timer;

    uint32_t                           default_timeout_ms;
};

static std::string attempt_id_to_hex(const uint8_t id[TCPPUNCH_ATTEMPT_ID_SIZE]) {
    char hex[33];
    for (int i = 0; i < 16; ++i) {
        snprintf(hex + i * 2, 3, "%02x", id[i]);
    }
    hex[32] = '\0';
    return std::string(hex, 32);
}

extern "C" {

void tcppunch_context_set_log_callback(tcppunch_context_t* ctx, tcppunch_log_callback_t callback, void* user_data) {
    if (!ctx) return;
    ctx->log_callback = callback;
    ctx->log_user_data = user_data;
}
void tcppunch_context_set_log_level(tcppunch_context_t* ctx, tcppunch_log_level_t level) {
    if (!ctx || level < TCPPUNCH_LOG_DEBUG || level > TCPPUNCH_LOG_OFF) return;
    ctx->log_level = level;
}
void tcppunch_log_write(tcppunch_context_t* ctx, tcppunch_log_level_t level, const char* format, ...) {
    if (!ctx || !ctx->log_callback || level < ctx->log_level || level >= TCPPUNCH_LOG_OFF) return;
    char message[2048];
    va_list args;
    va_start(args, format);
    const int length = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (length < 0) return;
    if (static_cast<size_t>(length) >= sizeof(message)) {
        message[sizeof(message) - 4] = '.';
        message[sizeof(message) - 3] = '.';
        message[sizeof(message) - 2] = '.';
        message[sizeof(message) - 1] = '\0';
    }
    ctx->log_callback(level, message, ctx->log_user_data);
}

static void on_listen_readable(evutil_socket_t fd, short events, void* arg);

tcppunch_af_t tcppunch_context_get_af(const tcppunch_context_t* ctx) {
    return ctx ? ctx->af : TCPPUNCH_AF_INET;
}

uint16_t tcppunch_context_get_bind_port(const tcppunch_context_t* ctx) {
    return ctx ? ctx->local_bind_port : 0;
}

const char* tcppunch_context_get_bind_ip(const tcppunch_context_t* ctx) {
    return ctx ? ctx->bind_ip : "";
}

const char* tcppunch_context_get_bind_interface(const tcppunch_context_t* ctx) {
    return ctx ? ctx->bind_interface : "";
}

int tcppunch_context_set_bind_interface(tcppunch_context_t* ctx, const char* ifname) {
    if (!ctx) return -1;
    const char* target_if = (ifname && strlen(ifname) > 0) ? ifname : "";
    if (strcmp(ctx->bind_interface, target_if) == 0) {
        return 0;
    }
    if (ifname && strlen(ifname) > 0) {
        strncpy(ctx->bind_interface, ifname, sizeof(ctx->bind_interface) - 1);
        ctx->bind_interface[sizeof(ctx->bind_interface) - 1] = '\0';
        char resolved[64] = {0};
        if (tcppunch_get_interface_ip(ifname, ctx->af, resolved, sizeof(resolved)) == 0) {
            strncpy(ctx->bind_ip, resolved, sizeof(ctx->bind_ip) - 1);
            ctx->bind_ip[sizeof(ctx->bind_ip) - 1] = '\0';
        }
    } else {
        ctx->bind_interface[0] = '\0';
    }

    if (ctx->listen_sock != TCP_INVALID_SOCKET) {
        if (ctx->listen_ev) {
            event_del(ctx->listen_ev);
            event_free(ctx->listen_ev);
            ctx->listen_ev = NULL;
        }
        evutil_closesocket(ctx->listen_sock);
        ctx->listen_sock = TCP_INVALID_SOCKET;

        uint16_t bound = 0;
        bool is_v6 = (ctx->af == TCPPUNCH_AF_INET6);
        const char* b_ip = (strlen(ctx->bind_ip) > 0) ? ctx->bind_ip : (is_v6 ? "::" : "0.0.0.0");
        const char* b_if = (strlen(ctx->bind_interface) > 0) ? ctx->bind_interface : NULL;
        ctx->listen_sock = tcppunch_create_bound_socket_ex(b_ip, b_if, ctx->local_bind_port, is_v6, &bound);
        if (ctx->listen_sock != TCP_INVALID_SOCKET) {
            ctx->local_bind_port = bound;
            listen(ctx->listen_sock, 128);
            ctx->listen_ev = event_new(ctx->base, ctx->listen_sock, EV_READ | EV_PERSIST, on_listen_readable, ctx);
            if (ctx->listen_ev) event_add(ctx->listen_ev, NULL);
        }
    }

    ctx->local_plan.local_count = (uint8_t)tcppunch_gather_local_candidates_ex(
        ctx->bind_interface, ctx->local_bind_port, ctx->af, ctx->local_plan.local_candidates, TCPPUNCH_MAX_LOCAL_CANDIDATES);

    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_plan(ctx->keepalive_client, &ctx->local_plan);
    }
    return 0;
}

int tcppunch_context_set_bind_ip(tcppunch_context_t* ctx, const char* bind_ip) {
    if (!ctx) return -1;
    const char* target_ip = (bind_ip && strlen(bind_ip) > 0) ? bind_ip : "";
    if (strcmp(ctx->bind_ip, target_ip) == 0) {
        return 0;
    }
    if (bind_ip && strlen(bind_ip) > 0) {
        strncpy(ctx->bind_ip, bind_ip, sizeof(ctx->bind_ip) - 1);
        ctx->bind_ip[sizeof(ctx->bind_ip) - 1] = '\0';
    } else {
        ctx->bind_ip[0] = '\0';
    }

    if (ctx->listen_sock != TCP_INVALID_SOCKET) {
        if (ctx->listen_ev) {
            event_del(ctx->listen_ev);
            event_free(ctx->listen_ev);
            ctx->listen_ev = NULL;
        }
        evutil_closesocket(ctx->listen_sock);
        ctx->listen_sock = TCP_INVALID_SOCKET;

        uint16_t bound = 0;
        bool is_v6 = (ctx->af == TCPPUNCH_AF_INET6);
        const char* b_ip = (strlen(ctx->bind_ip) > 0) ? ctx->bind_ip : (is_v6 ? "::" : "0.0.0.0");
        const char* b_if = (strlen(ctx->bind_interface) > 0) ? ctx->bind_interface : NULL;
        ctx->listen_sock = tcppunch_create_bound_socket_ex(b_ip, b_if, ctx->local_bind_port, is_v6, &bound);
        if (ctx->listen_sock != TCP_INVALID_SOCKET) {
            ctx->local_bind_port = bound;
            listen(ctx->listen_sock, 128);
            ctx->listen_ev = event_new(ctx->base, ctx->listen_sock, EV_READ | EV_PERSIST, on_listen_readable, ctx);
            if (ctx->listen_ev) event_add(ctx->listen_ev, NULL);
        }
    }

    ctx->local_plan.local_count = (uint8_t)tcppunch_gather_local_candidates_ex(
        ctx->bind_interface, ctx->local_bind_port, ctx->af, ctx->local_plan.local_candidates, TCPPUNCH_MAX_LOCAL_CANDIDATES);

    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_plan(ctx->keepalive_client, &ctx->local_plan);
    }
    return 0;
}

static void pending_inbound_free(pending_inbound_t* p) {
    if (!p) return;
    if (p->read_ev) {
        event_del(p->read_ev);
        event_free(p->read_ev);
        p->read_ev = NULL;
    }
    if (p->timer_ev) {
        event_del(p->timer_ev);
        event_free(p->timer_ev);
        p->timer_ev = NULL;
    }
    if (p->sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(p->sock);
        p->sock = TCP_INVALID_SOCKET;
    }
    free(p);
}

static void remove_pending_inbound(tcppunch_context_t* ctx, pending_inbound_t* p) {
    if (!ctx || !p) return;
    pending_inbound_t** curr = &ctx->pending_inbounds;
    while (*curr) {
        if (*curr == p) {
            *curr = p->next;
            break;
        }
        curr = &(*curr)->next;
    }
}

static void on_deferred_cleanup_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd; (void)events;
    tcppunch_context_t* ctx = (tcppunch_context_t*)arg;
    if (!ctx) return;

    for (tcppunch_racing_session_t* s : ctx->dead_racing_sessions) {
        tcppunch_racing_stop(s);
    }
    ctx->dead_racing_sessions.clear();

    for (pending_inbound_t* p : ctx->dead_pending_inbounds) {
        pending_inbound_free(p);
    }
    ctx->dead_pending_inbounds.clear();

    for (tcppunch_ntrs_punch_request_t* req : ctx->dead_punch_requests) {
        tcppunch_ntrs_punch_request_free(req);
    }
    ctx->dead_punch_requests.clear();
}

static void schedule_deferred_cleanup(tcppunch_context_t* ctx) {
    if (!ctx || !ctx->base) return;
    if (!ctx->deferred_cleanup_timer) {
        ctx->deferred_cleanup_timer = evtimer_new(ctx->base, on_deferred_cleanup_cb, ctx);
    }
    struct timeval tv = {0, 0};
    evtimer_add(ctx->deferred_cleanup_timer, &tv);
}

static void pending_inbound_drop(tcppunch_context_t* ctx, pending_inbound_t* p) {
    if (!p) return;
    if (p->read_ev) {
        event_del(p->read_ev);
    }
    if (p->timer_ev) {
        event_del(p->timer_ev);
    }
    if (p->sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(p->sock);
        p->sock = TCP_INVALID_SOCKET;
    }
    remove_pending_inbound(ctx, p);
    ctx->dead_pending_inbounds.push_back(p);
    schedule_deferred_cleanup(ctx);
}

static void on_pending_inbound_timeout(evutil_socket_t fd, short events, void* arg) {
    (void)fd; (void)events;
    pending_inbound_t* p = (pending_inbound_t*)arg;
    tcppunch_context_t* ctx = p->ctx;
    tcppunch_endpoint_t rem_ep = {0};
    struct sockaddr_storage rem_sa;
    socklen_t rem_len = sizeof(rem_sa);
    if (getpeername(p->sock, (struct sockaddr*)&rem_sa, &rem_len) == 0) {
        tcppunch_sockaddr_to_endpoint((struct sockaddr*)&rem_sa, rem_len, &rem_ep);
    }
    TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound handshake TIMED OUT (2s expired waiting for handshake from %s:%u, client_fd=%d), dropping\n",
           ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", rem_ep.ip, rem_ep.port, (int)p->sock);
    pending_inbound_drop(ctx, p);
}

static void on_pending_inbound_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    pending_inbound_t* p = (pending_inbound_t*)arg;
    tcppunch_context_t* ctx = p->ctx;

    p->in_read_cb = true;

    /* Use MSG_PEEK to avoid consuming application payload bytes */
    uint8_t peek_buf[512];
    int n = recv(fd, (char*)peek_buf, sizeof(peek_buf), MSG_PEEK);
    if (n <= 0) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound connection closed during handshake (fd=%d)\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }
    if ((size_t)n < TCPPUNCH_HEADER_SIZE) {
        p->in_read_cb = false;
        return;
    }

    tcppunch_header_t hdr;
    if (!tcppunch_obfuscation_peek_header(peek_buf, &ctx->keyset, &hdr)) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound connection sent invalid header (not tcppunch wire protocol), dropping scanner/spurious fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }
    if (hdr.type != TCPPUNCH_MSG_P2P_HANDSHAKE || hdr.length > (sizeof(p->buf) - TCPPUNCH_HEADER_SIZE)) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound connection sent unexpected msg_type=0x%02x, dropping fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", hdr.type, (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }
    size_t frame_len = TCPPUNCH_HEADER_SIZE + hdr.length;
    if ((size_t)n < frame_len) {
        p->in_read_cb = false;
        return;
    }

    /* Consume EXACTLY frame_len bytes from socket receive buffer */
    int consumed = recv(fd, (char*)p->buf, (int)frame_len, 0);
    if (consumed != (int)frame_len) {
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }
    p->buf_len = frame_len;

    if (!tcppunch_obfuscation_decode(p->buf, frame_len, &ctx->keyset)) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound handshake failed de-obfuscation, dropping fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }
    tcppunch_header_decode(&hdr, p->buf, frame_len);

    tcppunch_p2p_handshake_t hs;
    if (tcppunch_p2p_handshake_decode(&hs, p->buf + TCPPUNCH_HEADER_SIZE, hdr.length) != 0) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_ERROR, "[CONTEXT-%s] Failed to decode inbound handshake payload, dropping fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }

    std::string attempt_hex = attempt_id_to_hex(hs.attempt_id);
    auto it = ctx->racing_sessions.find(attempt_hex);
    if (it == ctx->racing_sessions.end()) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound handshake from '%s' (dst='%s') REJECTED: attempt_id '%s' not found (active count=%zu), dropping fd=%d\n",
                     ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", hs.src_peer_id, hs.dst_peer_id,
                     attempt_hex.c_str(), ctx->racing_sessions.size(), (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }

    /* 校验目标 Peer ID: 必须指向本地 Peer */
    if (strncmp(hs.dst_peer_id, ctx->local_plan.peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound handshake REJECTED: dst_peer_id '%s' != local '%s' (src='%s', attempt='%s'), dropping fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", hs.dst_peer_id, ctx->local_plan.peer_id, hs.src_peer_id, attempt_hex.c_str(), (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }

    /* 校验源 Peer ID: 发送者必须与当前打洞 Session 预期的 target_peer_id 一致 */
    const char* expected_peer_id = tcppunch_racing_get_target_peer_id(it->second);
    if (!expected_peer_id || strncmp(hs.src_peer_id, expected_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Inbound handshake REJECTED: src_peer_id '%s' != expected '%s' (dst='%s', attempt='%s'), dropping fd=%d\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", hs.src_peer_id, expected_peer_id ? expected_peer_id : "null", hs.dst_peer_id, attempt_hex.c_str(), (int)p->sock);
        pending_inbound_drop(ctx, p);
        p->in_read_cb = false;
        return;
    }

    TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_DEBUG, "[CONTEXT-%s] Inbound handshake AUTHENTICATED from '%s' to '%s' for attempt '%s'! Replying ACK (status=0), transferring fd=%d to racing...\n",
           ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", hs.src_peer_id, hs.dst_peer_id, attempt_hex.c_str(), (int)p->sock);

    tcppunch_p2p_handshake_ack_t ack;
    memset(&ack, 0, sizeof(ack));
    memcpy(ack.attempt_id, hs.attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    strncpy(ack.src_peer_id, ctx->local_plan.peer_id, sizeof(ack.src_peer_id) - 1);
    strncpy(ack.dst_peer_id, hs.src_peer_id, sizeof(ack.dst_peer_id) - 1);
    ack.status = 0;

    uint8_t payload[256];
    size_t payload_len = 0;
    tcppunch_p2p_handshake_ack_encode(payload, sizeof(payload), &payload_len, &ack);

    uint8_t packet[512];
    tcppunch_header_t resp_hdr;
    resp_hdr.version = TCPPUNCH_PROTO_VERSION;
    resp_hdr.type = TCPPUNCH_MSG_P2P_HANDSHAKE_ACK;
    resp_hdr.selector = tcppunch_obfuscation_select_slot(tcppunch_time_ms());
    resp_hdr.reserved1 = 0;
    resp_hdr.length = (uint32_t)payload_len;

    tcppunch_header_encode(packet, sizeof(packet), &resp_hdr);
    memcpy(packet + TCPPUNCH_HEADER_SIZE, payload, payload_len);
    size_t total_len = TCPPUNCH_HEADER_SIZE + payload_len;

    tcppunch_obfuscation_apply(packet, total_len, 0, &ctx->keyset, resp_hdr.selector, resp_hdr.selector);
    send(p->sock, (const char*)packet, (int)total_len, 0);

    evutil_socket_t authenticated_sock = p->sock;
    p->sock = TCP_INVALID_SOCKET;
    if (p->read_ev) {
        event_del(p->read_ev);
    }
    if (p->timer_ev) {
        event_del(p->timer_ev);
    }
    remove_pending_inbound(ctx, p);
    ctx->dead_pending_inbounds.push_back(p);
    schedule_deferred_cleanup(ctx);

    tcppunch_racing_handle_inbound(it->second, authenticated_sock, hs.src_peer_id, hs.attempt_id);
    p->in_read_cb = false;
}

static void on_listen_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_context_t* ctx = (tcppunch_context_t*)arg;
    struct sockaddr_storage peer_sa;
    socklen_t peer_len = sizeof(peer_sa);

    evutil_socket_t client_sock = accept(fd, (struct sockaddr*)&peer_sa, &peer_len);
    if (client_sock == TCP_INVALID_SOCKET) {
        return;
    }

    tcppunch_socket_set_nonblocking(client_sock, true);
    tcppunch_socket_optimize(client_sock);

    tcppunch_endpoint_t peer_ep;
    tcppunch_sockaddr_to_endpoint((struct sockaddr*)&peer_sa, peer_len, &peer_ep);

    TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_DEBUG, "[CONTEXT-%s] Listen socket [fd=%d] accepted incoming TCP connection from %s:%u (client_fd=%d), awaiting handshake...\n",
           ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4",
           (int)fd, peer_ep.ip, peer_ep.port, (int)client_sock);

    if (tcppunch_is_local_ip(peer_ep.ip) && peer_ep.port == ctx->local_bind_port) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_WARN, "[CONTEXT-%s] Dropping loopback self-connect from %s:%u\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", peer_ep.ip, peer_ep.port);
        evutil_closesocket(client_sock);
        return;
    }

    pending_inbound_t* p = (pending_inbound_t*)calloc(1, sizeof(*p));
    if (!p) {
        evutil_closesocket(client_sock);
        return;
    }
    p->ctx = ctx;
    p->sock = client_sock;
    p->read_ev = event_new(ctx->base, client_sock, EV_READ | EV_PERSIST, on_pending_inbound_readable, p);
    p->timer_ev = evtimer_new(ctx->base, on_pending_inbound_timeout, p);

    struct timeval tv = {2, 0}; /* 2 秒握手校验超时 */
    evtimer_add(p->timer_ev, &tv);
    event_add(p->read_ev, NULL);

    p->next = ctx->pending_inbounds;
    ctx->pending_inbounds = p;
}

tcppunch_context_t* tcppunch_context_create(
    struct event_base* base,
    tcppunch_af_t af,
    const tcppunch_callbacks_t* cbs
) {
    if (!base) return NULL;
    if (af != TCPPUNCH_AF_INET && af != TCPPUNCH_AF_INET6) {
        af = TCPPUNCH_AF_INET;
    }

    tcppunch_context_t* ctx = new tcppunch_context_s();
    memset(&ctx->local_plan, 0, sizeof(ctx->local_plan));

    ctx->log_level = TCPPUNCH_LOG_INFO;
    ctx->base = base;
    ctx->af = af;
    if (cbs) {
        ctx->callbacks = *cbs;
    }

    ctx->default_timeout_ms = 10000;
    tcppunch_obfuscation_default_keyset(&ctx->keyset);

    ctx->listen_sock = TCP_INVALID_SOCKET;
    bool is_v6 = (af == TCPPUNCH_AF_INET6);
    const char* bind_ip = is_v6 ? "::" : "0.0.0.0";
    uint16_t bound_port = 0;

    ctx->listen_sock = tcppunch_create_bound_socket(bind_ip, 0, is_v6, &bound_port);
    if (ctx->listen_sock != TCP_INVALID_SOCKET) {
        ctx->local_bind_port = bound_port;
        listen(ctx->listen_sock, 128);
        ctx->listen_ev = event_new(base, ctx->listen_sock, EV_READ | EV_PERSIST,
                                   on_listen_readable, ctx);
        if (ctx->listen_ev) {
            event_add(ctx->listen_ev, NULL);
        }
    }

    ctx->local_plan.local_count = (uint8_t)tcppunch_gather_local_candidates(
        ctx->local_bind_port, ctx->af, ctx->local_plan.local_candidates, TCPPUNCH_MAX_LOCAL_CANDIDATES);

    return ctx;
}

int tcppunch_context_set_obfuscation_keyset(
    tcppunch_context_t* ctx,
    const tcppunch_obfuscation_keyset_t* keyset
) {
    if (!ctx || !keyset) return -1;
    ctx->keyset = *keyset;
    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_keyset(ctx->keepalive_client, keyset);
    }
    return 0;
}

int tcppunch_context_set_callbacks(
    tcppunch_context_t* ctx,
    const tcppunch_callbacks_t* callbacks
) {
    if (!ctx || !callbacks) return -1;
    ctx->callbacks = *callbacks;
    return 0;
}

int tcppunch_context_set_nat_class(
    tcppunch_context_t* ctx,
    tcppunch_nat_class_t nat_class
) {
    if (!ctx) return -1;
    ctx->local_plan.nat_class = nat_class;
    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_plan(ctx->keepalive_client, &ctx->local_plan);
    }
    return 0;
}

int tcppunch_context_set_upnp_mappings(
    tcppunch_context_t* ctx,
    const tcppunch_upnp_mapping_t* mappings,
    size_t mapping_count
) {
    if (!ctx) return -1;
    if (mapping_count > TCPPUNCH_MAX_UPNP_MAPPINGS) {
        mapping_count = TCPPUNCH_MAX_UPNP_MAPPINGS;
    }
    ctx->local_plan.upnp_count = (uint8_t)mapping_count;
    if (mappings && mapping_count > 0) {
        memcpy(ctx->local_plan.upnp_mappings, mappings, sizeof(tcppunch_upnp_mapping_t) * mapping_count);
    } else {
        memset(ctx->local_plan.upnp_mappings, 0, sizeof(ctx->local_plan.upnp_mappings));
    }

    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_plan(ctx->keepalive_client, &ctx->local_plan);
    }
    return 0;
}

int tcppunch_context_provide_upnp_mapping(
    tcppunch_context_t* ctx,
    const tcppunch_endpoint_t* local_ep,
    const tcppunch_endpoint_t* public_ep
) {
    if (!ctx || !local_ep || !public_ep) return -1;
    if (ctx->local_plan.upnp_count >= TCPPUNCH_MAX_UPNP_MAPPINGS) {
        return -1;
    }
    uint8_t idx = ctx->local_plan.upnp_count++;
    ctx->local_plan.upnp_mappings[idx].local_endpoint = *local_ep;
    ctx->local_plan.upnp_mappings[idx].public_endpoint = *public_ep;
    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_update_plan(ctx->keepalive_client, &ctx->local_plan);
    }
    return 0;
}

static void on_racing_complete_cb(
    tcppunch_context_t* ctx,
    tcppunch_status_t   status,
    const char*         peer_id,
    const uint8_t       attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE],
    evutil_socket_t     winner_sock,
    tcppunch_role_t     role,
    void*               user_data
) {
    if (ctx && attempt_id) {
        std::string attempt_hex = attempt_id_to_hex(attempt_id);
        auto it = ctx->racing_sessions.find(attempt_hex);
        if (it != ctx->racing_sessions.end()) {
            tcppunch_racing_session_t* s = it->second;
            ctx->racing_sessions.erase(it);
            ctx->dead_racing_sessions.push_back(s);
            schedule_deferred_cleanup(ctx);
        }
    }

    if (ctx && ctx->callbacks.on_connected) {
        ctx->callbacks.on_connected(ctx, status, peer_id, winner_sock, role,
                                   user_data ? user_data : ctx->callbacks.user_data);
    } else if (winner_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(winner_sock);
    }
}

static void on_callee_punch_notify_cb(
    tcppunch_context_t* ctx,
    const tcppunch_candidate_plan_t* caller_plan,
    void* user_data
) {
    (void)user_data;
    if (!ctx || !caller_plan) return;

    std::string attempt_hex = attempt_id_to_hex(caller_plan->attempt_id);
    auto it = ctx->racing_sessions.find(attempt_hex);
    if (it != ctx->racing_sessions.end()) {
        TCPPUNCH_LOG(ctx, TCPPUNCH_LOG_DEBUG, "[CONTEXT-%s] Incoming punch notify for existing attempt '%s', restarting session\n",
               ctx->af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4", attempt_hex.c_str());
        tcppunch_racing_stop(it->second);
        ctx->racing_sessions.erase(it);
    }

    uint32_t timeout = ctx->default_timeout_ms > 0 ? ctx->default_timeout_ms : 10000;
    const char* b_ip = (strlen(ctx->bind_ip) > 0) ? ctx->bind_ip : NULL;
    const char* b_if = (strlen(ctx->bind_interface) > 0) ? ctx->bind_interface : NULL;
    tcppunch_racing_session_t* session = tcppunch_racing_start(
        ctx, ctx->base, ctx->af, &ctx->local_plan, b_ip, b_if, ctx->local_bind_port,
        caller_plan, &ctx->keyset, timeout, false /* is_caller = false (callee) */,
        on_racing_complete_cb, NULL);
    if (session) {
        ctx->racing_sessions[attempt_hex] = session;
    }
}

static void on_ctx_keepalive_state(
    tcppunch_context_t* ctx,
    bool alive,
    const tcppunch_endpoint_t* observed_ep,
    void* user_data
) {
    if (alive && observed_ep) {
        ctx->local_plan.observed_public = *observed_ep;
    }
    if (ctx->callbacks.on_keepalive_state) {
        ctx->callbacks.on_keepalive_state(ctx, alive, observed_ep, user_data);
    }
}

int tcppunch_context_listen(
    tcppunch_context_t* ctx,
    const tcppunch_listen_options_t* options
) {
    if (!ctx || !options || !options->local_peer_id || !options->ntrs_host) return -1;

    if (options->bind_interface && strlen(options->bind_interface) > 0) {
        tcppunch_context_set_bind_interface(ctx, options->bind_interface);
    }
    if (options->bind_ip && strlen(options->bind_ip) > 0) {
        tcppunch_context_set_bind_ip(ctx, options->bind_ip);
    }

    strncpy(ctx->local_plan.peer_id, options->local_peer_id, sizeof(ctx->local_plan.peer_id) - 1);

    if (options->listen_port > 0 && options->listen_port != ctx->local_bind_port) {
        if (ctx->listen_ev) {
            event_del(ctx->listen_ev);
            event_free(ctx->listen_ev);
            ctx->listen_ev = NULL;
        }
        if (ctx->listen_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(ctx->listen_sock);
            ctx->listen_sock = TCP_INVALID_SOCKET;
        }

        uint16_t bound = 0;
        bool is_v6 = (ctx->af == TCPPUNCH_AF_INET6);
        const char* bind_ip = (strlen(ctx->bind_ip) > 0) ? ctx->bind_ip : (is_v6 ? "::" : "0.0.0.0");
        const char* bind_if = (strlen(ctx->bind_interface) > 0) ? ctx->bind_interface : NULL;
        ctx->listen_sock = tcppunch_create_bound_socket_ex(bind_ip, bind_if, options->listen_port, is_v6, &bound);
        if (ctx->listen_sock != TCP_INVALID_SOCKET) {
            ctx->local_bind_port = bound;
            listen(ctx->listen_sock, 128);
            ctx->listen_ev = event_new(ctx->base, ctx->listen_sock, EV_READ | EV_PERSIST, on_listen_readable, ctx);
            if (ctx->listen_ev) event_add(ctx->listen_ev, NULL);
        }
        ctx->local_plan.local_count = (uint8_t)tcppunch_gather_local_candidates_ex(
            ctx->bind_interface, ctx->local_bind_port, ctx->af, ctx->local_plan.local_candidates, TCPPUNCH_MAX_LOCAL_CANDIDATES);
    }

    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_stop(ctx->keepalive_client);
        ctx->keepalive_client = NULL;
    }

    ctx->keepalive_client = tcppunch_ntrs_keepalive_start(
        ctx, ctx->base, options->ntrs_host, options->ntrs_port,
        ctx->local_bind_port, &ctx->local_plan, &ctx->keyset,
        options->keepalive_interval_ms, on_ctx_keepalive_state,
        on_callee_punch_notify_cb, ctx->callbacks.user_data);

    return ctx->keepalive_client ? 0 : -1;
}

static void on_caller_punch_response_cb(
    tcppunch_context_t* ctx,
    tcppunch_status_t   status,
    const tcppunch_candidate_plan_t* target_plan,
    void* user_data
) {
    caller_req_info_t* info = (caller_req_info_t*)user_data;
    if (!info) return;

    std::string attempt_hex = attempt_id_to_hex(info->attempt_id);
    if (ctx) {
        auto it = ctx->punch_requests.find(attempt_hex);
        if (it != ctx->punch_requests.end()) {
            tcppunch_ntrs_punch_request_t* req = it->second;
            ctx->punch_requests.erase(it);
            ctx->dead_punch_requests.push_back(req);
            schedule_deferred_cleanup(ctx);
        }
    }

    if (status != TCPPUNCH_STATUS_OK || !target_plan || !ctx) {
        if (ctx && ctx->callbacks.on_connected) {
            void* ud = info->user_data ? info->user_data : ctx->callbacks.user_data;
            ctx->callbacks.on_connected(ctx, status, info->target_peer_id, TCP_INVALID_SOCKET,
                                       TCPPUNCH_ROLE_DIRECT, ud);
        }
        delete info;
        return;
    }

    uint32_t timeout = ctx->default_timeout_ms > 0 ? ctx->default_timeout_ms : 10000;
    const char* b_ip = (strlen(ctx->bind_ip) > 0) ? ctx->bind_ip : NULL;
    const char* b_if = (strlen(ctx->bind_interface) > 0) ? ctx->bind_interface : NULL;
    void* ud = info->user_data ? info->user_data : ctx->callbacks.user_data;
    tcppunch_racing_session_t* session = tcppunch_racing_start(
        ctx, ctx->base, ctx->af, &ctx->local_plan, b_ip, b_if, ctx->local_bind_port,
        target_plan, &ctx->keyset, timeout, true /* is_caller = true */,
        on_racing_complete_cb, ud);

    if (session) {
        ctx->racing_sessions[attempt_hex] = session;
    }
    delete info;
}

int tcppunch_context_connect_peer(
    tcppunch_context_t* ctx,
    const tcppunch_target_t* target
) {
    if (!ctx || !target || !target->target_peer_id || !target->ntrs_host) return -1;

    if (target->bind_interface && strlen(target->bind_interface) > 0) {
        tcppunch_context_set_bind_interface(ctx, target->bind_interface);
    }
    if (target->bind_ip && strlen(target->bind_ip) > 0) {
        tcppunch_context_set_bind_ip(ctx, target->bind_ip);
    }

    if (target->timeout_ms > 0) {
        ctx->default_timeout_ms = target->timeout_ms;
    }

    if (target->local_peer_id && strlen(target->local_peer_id) > 0) {
        strncpy(ctx->local_plan.peer_id, target->local_peer_id, sizeof(ctx->local_plan.peer_id) - 1);
    } else if (ctx->local_plan.peer_id[0] == '\0') {
        snprintf(ctx->local_plan.peer_id, sizeof(ctx->local_plan.peer_id), "caller_%u", (unsigned int)rand());
    }

    caller_req_info_t* info = new caller_req_info_t();
    info->ctx = ctx;
    strncpy(info->target_peer_id, target->target_peer_id, sizeof(info->target_peer_id) - 1);
    info->user_data = target->user_data;

    /* 为每一次并发打洞生成唯一的 16 字节 attempt_id */
    uint64_t t = tcppunch_time_ms();
    for (int i = 0; i < 16; ++i) {
        info->attempt_id[i] = (uint8_t)((t >> ((i % 8) * 8)) ^ rand());
        ctx->local_plan.attempt_id[i] = info->attempt_id[i];
    }

    std::string attempt_hex = attempt_id_to_hex(info->attempt_id);

    tcppunch_ntrs_punch_request_t* req = tcppunch_ntrs_send_punch_request(
        ctx, ctx->base, target->ntrs_host, target->ntrs_port,
        target->target_peer_id,
        &ctx->local_plan, &ctx->keyset, target->timeout_ms,
        on_caller_punch_response_cb, info);

    if (!req) {
        delete info;
        return -1;
    }

    ctx->punch_requests[attempt_hex] = req;
    return 0;
}

void tcppunch_context_cancel(tcppunch_context_t* ctx) {
    if (!ctx) return;
    auto reqs = std::move(ctx->punch_requests);
    ctx->punch_requests.clear();
    for (auto& kv : reqs) {
        tcppunch_ntrs_cancel_punch_request(kv.second);
        ctx->dead_punch_requests.push_back(kv.second);
    }
    schedule_deferred_cleanup(ctx);

    auto sessions = std::move(ctx->racing_sessions);
    ctx->racing_sessions.clear();
    for (auto& kv : sessions) {
        tcppunch_racing_stop(kv.second);
    }
}

void tcppunch_context_destroy(tcppunch_context_t* ctx) {
    if (!ctx) return;
    tcppunch_context_cancel(ctx);

    if (ctx->deferred_cleanup_timer) {
        event_del(ctx->deferred_cleanup_timer);
        event_free(ctx->deferred_cleanup_timer);
        ctx->deferred_cleanup_timer = NULL;
    }

    for (tcppunch_racing_session_t* s : ctx->dead_racing_sessions) {
        tcppunch_racing_stop(s);
    }
    ctx->dead_racing_sessions.clear();

    for (pending_inbound_t* p : ctx->dead_pending_inbounds) {
        pending_inbound_free(p);
    }
    ctx->dead_pending_inbounds.clear();

    for (tcppunch_ntrs_punch_request_t* req : ctx->dead_punch_requests) {
        tcppunch_ntrs_punch_request_free(req);
    }
    ctx->dead_punch_requests.clear();

    while (ctx->pending_inbounds) {
        pending_inbound_t* next = ctx->pending_inbounds->next;
        pending_inbound_free(ctx->pending_inbounds);
        ctx->pending_inbounds = next;
    }

    if (ctx->keepalive_client) {
        tcppunch_ntrs_keepalive_stop(ctx->keepalive_client);
        ctx->keepalive_client = NULL;
    }

    if (ctx->listen_ev) {
        event_del(ctx->listen_ev);
        event_free(ctx->listen_ev);
        ctx->listen_ev = NULL;
    }

    if (ctx->listen_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(ctx->listen_sock);
        ctx->listen_sock = TCP_INVALID_SOCKET;
    }

    delete ctx;
}

} /* extern "C" */
