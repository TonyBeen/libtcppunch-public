#include "log.h"
#include "ntrs_client.h"
#include "socket_util.h"
#include "obfuscation.h"
#include <stdlib.h>
#include <string.h>

#define TCPPUNCH_TCP_BUF_SIZE 4096

struct tcppunch_ntrs_keepalive_client_s {
    tcppunch_context_t*            ctx;
    struct event_base*             base;
    char                           ntrs_host[256];
    uint16_t                       ntrs_port;
    uint16_t                       local_bind_port;
    tcppunch_candidate_plan_t      local_plan;
    tcppunch_obfuscation_keyset_t  keyset;
    uint32_t                       keepalive_interval_ms;
    tcppunch_on_keepalive_state_fn on_state;
    tcppunch_on_punch_notify_fn    on_notify;
    void*                          user_data;

    evutil_socket_t                tcp_sock;
    struct event*                  read_ev;
    struct event*                  write_ev;
    struct event*                  ping_timer;
    struct event*                  reconnect_timer;

    uint8_t                        send_buf[TCPPUNCH_TCP_BUF_SIZE];
    size_t                         send_len;
    size_t                         send_offset;

    uint8_t                        recv_buf[TCPPUNCH_TCP_BUF_SIZE];
    size_t                         recv_len;
    bool                           connected;
    bool                           stopped;
};

static void keepalive_schedule_reconnect(tcppunch_ntrs_keepalive_client_t* c);
static void keepalive_connect(tcppunch_ntrs_keepalive_client_t* c);

static int client_send_flags(void) {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

static void on_keepalive_send_writable(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)arg;
    if (c->stopped || c->tcp_sock == TCP_INVALID_SOCKET) return;

    while (c->send_offset < c->send_len) {
        int n = send(c->tcp_sock, (const char*)c->send_buf + c->send_offset,
                     (int)(c->send_len - c->send_offset), client_send_flags());
        if (n > 0) {
            c->send_offset += (size_t)n;
        } else {
            int err = tcppunch_socket_get_lasterror();
            if (tcppunch_socket_is_wouldblock(err)) {
                return;
            }
            keepalive_schedule_reconnect(c);
            return;
        }
    }
    c->send_len = 0;
    c->send_offset = 0;
    if (c->write_ev) {
        event_del(c->write_ev);
    }
}

static void keepalive_send_msg(tcppunch_ntrs_keepalive_client_t* c, uint8_t type,
                               const uint8_t* payload, size_t payload_len) {
    if (c->tcp_sock == TCP_INVALID_SOCKET || !c->connected) return;

    size_t total_len = TCPPUNCH_HEADER_SIZE + payload_len;
    uint8_t buf[TCPPUNCH_TCP_BUF_SIZE];
    if (total_len > sizeof(buf)) return;

    uint8_t selector = tcppunch_obfuscation_select_slot(tcppunch_time_ms());
    tcppunch_header_t hdr;
    hdr.version = TCPPUNCH_PROTO_VERSION;
    hdr.type = type;
    hdr.selector = selector;
    hdr.reserved1 = 0;
    hdr.length = (uint32_t)payload_len;

    tcppunch_header_encode(buf, sizeof(buf), &hdr);
    if (payload && payload_len > 0) {
        memcpy(buf + TCPPUNCH_HEADER_SIZE, payload, payload_len);
    }

    /* 全帧混淆 */
    tcppunch_obfuscation_apply(buf, total_len, 0, &c->keyset, selector, selector);

    if (c->send_len > c->send_offset) {
        if (c->send_len + total_len <= sizeof(c->send_buf)) {
            memcpy(c->send_buf + c->send_len, buf, total_len);
            c->send_len += total_len;
        }
        return;
    }

    int n = send(c->tcp_sock, (const char*)buf, (int)total_len, client_send_flags());
    if (n == (int)total_len) {
        return;
    }
    if (n < 0) {
        int err = tcppunch_socket_get_lasterror();
        if (!tcppunch_socket_is_wouldblock(err)) {
            keepalive_schedule_reconnect(c);
            return;
        }
    }

    size_t sent = (n > 0) ? (size_t)n : 0;
    size_t remaining = total_len - sent;
    if (remaining <= sizeof(c->send_buf)) {
        memcpy(c->send_buf, buf + sent, remaining);
        c->send_len = remaining;
        c->send_offset = 0;
        if (!c->write_ev) {
            c->write_ev = event_new(c->base, c->tcp_sock, EV_WRITE | EV_PERSIST, on_keepalive_send_writable, c);
        }
        event_add(c->write_ev, NULL);
    }
}

static void on_ping_timer_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)arg;
    if (c->stopped || !c->connected) return;

    keepalive_send_msg(c, TCPPUNCH_MSG_TCP_PING, NULL, 0);
    if (c->stopped || !c->connected) return;

    /* 周期性重新调度下一次保活心跳 */
    struct timeval tv_ping = {c->keepalive_interval_ms / 1000, (c->keepalive_interval_ms % 1000) * 1000};
    evtimer_add(c->ping_timer, &tv_ping);
}

static void keepalive_process_packet(tcppunch_ntrs_keepalive_client_t* c, uint8_t type,
                                     const uint8_t* payload, size_t payload_len) {
    if (type == TCPPUNCH_MSG_TCP_REGISTERED) {
        /* 服务端返回观察到的公网端点 */
        if (payload_len >= 4) {
            tcppunch_endpoint_t obs_ep;
            const uint8_t* p = payload;
            const uint8_t* end = payload + payload_len;
            obs_ep.family = (tcppunch_af_t)(*p++);
            uint8_t ip_len = *p++;
            if (p + ip_len + 2 <= end && ip_len < sizeof(obs_ep.ip)) {
                memcpy(obs_ep.ip, p, ip_len);
                obs_ep.ip[ip_len] = '\0';
                p += ip_len;
                obs_ep.port = ((uint16_t)p[0] << 8) | (uint16_t)p[1];
                c->local_plan.observed_public = obs_ep;
                TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_INFO, "[NTRS-CLIENT] TCP Keepalive Registered! Observed WAN endpoint: %s:%u (%s)\n",
                       obs_ep.ip, obs_ep.port, obs_ep.family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
                if (c->on_state) {
                    c->on_state(c->ctx, true, &obs_ep, c->user_data);
                }
            }
        }
    } else if (type == TCPPUNCH_MSG_TCP_PUNCH_NOTIFY) {
        /* 收到来自主叫方的打洞协同邀请！ */
        tcppunch_candidate_plan_t caller_plan;
        if (tcppunch_candidate_plan_decode(&caller_plan, payload, payload_len) == 0) {
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_INFO, "[NTRS-CLIENT] Received TCP_PUNCH_NOTIFY from NTRS server!\n");
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "              Caller Peer ID   : '%s'\n", caller_plan.peer_id);
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "              Caller Observed  : %s:%u (%s)\n",
                   caller_plan.observed_public.ip, caller_plan.observed_public.port,
                   caller_plan.observed_public.family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "              Caller NAT Class : %d\n", (int)caller_plan.nat_class);
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "              Caller LAN Count : %u\n", (unsigned int)caller_plan.local_count);
            for (uint8_t i = 0; i < caller_plan.local_count; ++i) {
                TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "                LAN candidate #%u: %s:%u\n",
                       i, caller_plan.local_candidates[i].ip, caller_plan.local_candidates[i].port);
            }
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_DEBUG, "              Caller UPnP Count: %u\n", (unsigned int)caller_plan.upnp_count);
            if (c->on_notify) {
                c->on_notify(c->ctx, &caller_plan, c->user_data);
            }
        } else {
            TCPPUNCH_LOG(c->ctx, TCPPUNCH_LOG_ERROR, "[NTRS-CLIENT] Error: failed to decode caller candidate plan in PUNCH_NOTIFY\n");
        }
    }
}

static void on_keepalive_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)arg;
    if (c->stopped) return;

    if (c->recv_len >= sizeof(c->recv_buf)) {
        keepalive_schedule_reconnect(c);
        return;
    }

    int n = recv(fd, (char*)(c->recv_buf + c->recv_len),
                 (int)(sizeof(c->recv_buf) - c->recv_len), 0);
    if (n <= 0) {
        keepalive_schedule_reconnect(c);
        return;
    }
    c->recv_len += (size_t)n;

    /* 解包循环 */
    while (c->recv_len >= TCPPUNCH_HEADER_SIZE) {
        tcppunch_header_t hdr;
        uint8_t matched_slot = 0;
        if (!tcppunch_obfuscation_peek_header_slot(c->recv_buf, &c->keyset, &hdr, &matched_slot)) {
            /* 协议错误，关闭连接 */
            keepalive_schedule_reconnect(c);
            return;
        }

        if (hdr.length > sizeof(c->recv_buf) - TCPPUNCH_HEADER_SIZE) {
            keepalive_schedule_reconnect(c);
            return;
        }

        size_t frame_total_len = TCPPUNCH_HEADER_SIZE + (size_t)hdr.length;
        if (c->recv_len < frame_total_len) {
            /* 数据包不完整，等待后续数据 */
            break;
        }

        /* 完整帧到达，就地反混淆整帧 */
        tcppunch_obfuscation_apply(c->recv_buf, frame_total_len, 0, &c->keyset, matched_slot, 0);

        /* 处理逻辑 */
        keepalive_process_packet(c, hdr.type, c->recv_buf + TCPPUNCH_HEADER_SIZE, hdr.length);

        /* 移出已处理帧 */
        size_t remain = c->recv_len - frame_total_len;
        if (remain > 0) {
            memmove(c->recv_buf, c->recv_buf + frame_total_len, remain);
        }
        c->recv_len = remain;
    }
}

static void on_keepalive_connect_writable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)arg;
    if (c->stopped) return;

    if (c->write_ev) {
        event_del(c->write_ev);
    }

    int err = tcppunch_socket_get_error(fd);
    if (err != 0) {
        keepalive_schedule_reconnect(c);
        return;
    }

    c->connected = true;

    /* 挂载可读事件 */
    if (c->read_ev) {
        event_del(c->read_ev);
        event_free(c->read_ev);
        c->read_ev = NULL;
    }
    c->read_ev = event_new(c->base, c->tcp_sock, EV_READ | EV_PERSIST, on_keepalive_readable, c);
    event_add(c->read_ev, NULL);

    /* 立即发送 TCP_REGISTER */
    uint8_t plan_payload[2048];
    size_t plan_len = 0;
    if (tcppunch_candidate_plan_encode(plan_payload, sizeof(plan_payload), &plan_len, &c->local_plan) == 0) {
        keepalive_send_msg(c, TCPPUNCH_MSG_TCP_REGISTER, plan_payload, plan_len);
    }
    if (c->stopped || !c->connected) return;

    /* 启动保活心跳定时器 */
    struct timeval tv_ping = {c->keepalive_interval_ms / 1000, (c->keepalive_interval_ms % 1000) * 1000};
    evtimer_add(c->ping_timer, &tv_ping);
}

static void on_reconnect_timer_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)arg;
    if (c->stopped) return;
    keepalive_connect(c);
}

static void keepalive_schedule_reconnect(tcppunch_ntrs_keepalive_client_t* c) {
    if (c->stopped) return;
    c->connected = false;
    c->recv_len = 0;

    if (c->ping_timer) {
        event_del(c->ping_timer);
    }
    if (c->read_ev) {
        event_del(c->read_ev);
    }
    if (c->write_ev) {
        event_del(c->write_ev);
    }
    if (c->tcp_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(c->tcp_sock);
        c->tcp_sock = TCP_INVALID_SOCKET;
    }

    if (c->on_state) {
        c->on_state(c->ctx, false, NULL, c->user_data);
    }

    struct timeval tv_recon = {2, 0};
    evtimer_add(c->reconnect_timer, &tv_recon);
}

static void keepalive_connect(tcppunch_ntrs_keepalive_client_t* c) {
    if (c->stopped) return;

    if (c->read_ev) {
        event_del(c->read_ev);
        event_free(c->read_ev);
        c->read_ev = NULL;
    }
    if (c->write_ev) {
        event_del(c->write_ev);
        event_free(c->write_ev);
        c->write_ev = NULL;
    }

    bool is_v6 = (tcppunch_context_get_af(c->ctx) == TCPPUNCH_AF_INET6);
    struct sockaddr_storage ntrs_sa;
    socklen_t sa_len = 0;
    if (tcppunch_resolve_address(c->ntrs_host, c->ntrs_port, is_v6, &ntrs_sa, &sa_len) != 0) {
        keepalive_schedule_reconnect(c);
        return;
    }

    const char* bind_ip = tcppunch_context_get_bind_ip(c->ctx);
    const char* bind_if = tcppunch_context_get_bind_interface(c->ctx);
    c->tcp_sock = tcppunch_create_bound_socket_ex(bind_ip, bind_if, c->local_bind_port, is_v6, NULL);
    if (c->tcp_sock == TCP_INVALID_SOCKET) {
        keepalive_schedule_reconnect(c);
        return;
    }

    int rc = connect(c->tcp_sock, (struct sockaddr*)&ntrs_sa, sa_len);
    if (rc == 0) {
        /* 立即连上 */
        on_keepalive_connect_writable(c->tcp_sock, EV_WRITE, c);
    } else {
        int err = tcppunch_socket_get_lasterror();
        if (tcppunch_socket_is_inprogress(err) || tcppunch_socket_is_wouldblock(err)) {
            c->write_ev = event_new(c->base, c->tcp_sock, EV_WRITE, on_keepalive_connect_writable, c);
            event_add(c->write_ev, NULL);
        } else {
            keepalive_schedule_reconnect(c);
        }
    }
}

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
) {
    if (!ctx || !base || !ntrs_host || !local_plan) return NULL;

    tcppunch_ntrs_keepalive_client_t* c = (tcppunch_ntrs_keepalive_client_t*)calloc(1, sizeof(*c));
    if (!c) return NULL;

    c->ctx = ctx;
    c->base = base;
    strncpy(c->ntrs_host, ntrs_host, sizeof(c->ntrs_host) - 1);
    c->ntrs_port = ntrs_port;
    c->local_bind_port = local_bind_port;
    c->local_plan = *local_plan;
    if (keyset) {
        c->keyset = *keyset;
    } else {
        tcppunch_obfuscation_default_keyset(&c->keyset);
    }
    c->keepalive_interval_ms = keepalive_interval_ms > 0 ? keepalive_interval_ms : 15000;
    c->on_state = on_state;
    c->on_notify = on_notify;
    c->user_data = user_data;
    c->tcp_sock = TCP_INVALID_SOCKET;

    c->ping_timer = evtimer_new(base, on_ping_timer_cb, c);
    c->reconnect_timer = evtimer_new(base, on_reconnect_timer_cb, c);

    keepalive_connect(c);
    return c;
}

void tcppunch_ntrs_keepalive_update_plan(
    tcppunch_ntrs_keepalive_client_t* c,
    const tcppunch_candidate_plan_t* local_plan
) {
    if (!c || !local_plan) return;
    c->local_plan = *local_plan;
    if (c->connected) {
        uint8_t plan_payload[1024];
        size_t plan_len = 0;
        tcppunch_candidate_plan_encode(plan_payload, sizeof(plan_payload), &plan_len, &c->local_plan);
        keepalive_send_msg(c, TCPPUNCH_MSG_TCP_REGISTER, plan_payload, plan_len);
    }
}

void tcppunch_ntrs_keepalive_update_keyset(
    tcppunch_ntrs_keepalive_client_t* c,
    const tcppunch_obfuscation_keyset_t* keyset
) {
    if (!c || !keyset) return;
    c->keyset = *keyset;
}

void tcppunch_ntrs_keepalive_stop(tcppunch_ntrs_keepalive_client_t* c) {
    if (!c) return;
    c->stopped = true;

    if (c->ping_timer) {
        event_del(c->ping_timer);
        event_free(c->ping_timer);
        c->ping_timer = NULL;
    }
    if (c->reconnect_timer) {
        event_del(c->reconnect_timer);
        event_free(c->reconnect_timer);
        c->reconnect_timer = NULL;
    }
    if (c->read_ev) {
        event_del(c->read_ev);
        event_free(c->read_ev);
        c->read_ev = NULL;
    }
    if (c->write_ev) {
        event_del(c->write_ev);
        event_free(c->write_ev);
        c->write_ev = NULL;
    }
    if (c->tcp_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(c->tcp_sock);
        c->tcp_sock = TCP_INVALID_SOCKET;
    }
    free(c);
}

/* ========================================================================= */
/* 主叫端 UDP 单 RTT 自包含打洞请求客户端                                    */
/* ========================================================================= */

struct tcppunch_ntrs_punch_request_s {
    tcppunch_context_t*           ctx;
    struct event_base*            base;
    tcppunch_candidate_plan_t     my_plan;
    tcppunch_obfuscation_keyset_t keyset;
    tcppunch_on_punch_response_fn on_response;
    void*                         user_data;

    evutil_socket_t               udp_sock;
    struct event*                 read_ev;
    struct event*                 timeout_timer;
    struct event*                 retransmit_timer;

    uint8_t                       packet[2048 + TCPPUNCH_HEADER_SIZE];
    size_t                        packet_len;
    struct sockaddr_storage       target_sa;
    socklen_t                     sa_len;
    uint32_t                      retransmit_count;
    bool                          completed;
};

void tcppunch_ntrs_punch_request_free(tcppunch_ntrs_punch_request_t* req) {
    if (!req) return;
    if (req->timeout_timer) {
        event_del(req->timeout_timer);
        event_free(req->timeout_timer);
        req->timeout_timer = NULL;
    }
    if (req->retransmit_timer) {
        event_del(req->retransmit_timer);
        event_free(req->retransmit_timer);
        req->retransmit_timer = NULL;
    }
    if (req->read_ev) {
        event_del(req->read_ev);
        event_free(req->read_ev);
        req->read_ev = NULL;
    }
    if (req->udp_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(req->udp_sock);
        req->udp_sock = TCP_INVALID_SOCKET;
    }
    free(req);
}

static void punch_req_finish(tcppunch_ntrs_punch_request_t* req, tcppunch_status_t status,
                             const tcppunch_candidate_plan_t* target_plan) {
    if (!req || req->completed) return;
    req->completed = true;

    if (req->timeout_timer) {
        event_del(req->timeout_timer);
    }
    if (req->retransmit_timer) {
        event_del(req->retransmit_timer);
    }
    if (req->read_ev) {
        event_del(req->read_ev);
    }
    if (req->udp_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(req->udp_sock);
        req->udp_sock = TCP_INVALID_SOCKET;
    }

    if (req->on_response) {
        tcppunch_on_punch_response_fn cb = req->on_response;
        tcppunch_context_t* ctx = req->ctx;
        void* user_data = req->user_data;
        cb(ctx, status, target_plan, user_data);
    }
}

static void on_punch_req_retransmit(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_ntrs_punch_request_t* req = (tcppunch_ntrs_punch_request_t*)arg;
    if (req->completed || req->udp_sock == TCP_INVALID_SOCKET) return;

    req->retransmit_count++;
    sendto(req->udp_sock, (const char*)req->packet, (int)req->packet_len, 0,
           (struct sockaddr*)&req->target_sa, req->sa_len);

    struct timeval tv = {0, 500 * 1000}; /* 500ms 周期重传 */
    evtimer_add(req->retransmit_timer, &tv);
}

static void on_punch_req_timeout(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_ntrs_punch_request_t* req = (tcppunch_ntrs_punch_request_t*)arg;
    punch_req_finish(req, TCPPUNCH_STATUS_ERR_TIMEOUT, NULL);
}

static void on_punch_req_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_ntrs_punch_request_t* req = (tcppunch_ntrs_punch_request_t*)arg;
    if (req->completed) return;

    uint8_t buf[2048];
    struct sockaddr_storage from_sa;
    socklen_t from_len = sizeof(from_sa);
    int n = recvfrom(fd, (char*)buf, sizeof(buf), 0, (struct sockaddr*)&from_sa, &from_len);
    if (n < (int)TCPPUNCH_HEADER_SIZE) return;

    /* 解混淆 */
    if (!tcppunch_obfuscation_decode(buf, (size_t)n, &req->keyset)) {
        return;
    }

    tcppunch_header_t hdr;
    if (tcppunch_header_decode(&hdr, buf, (size_t)n) != 0) {
        return;
    }

    if (hdr.type == TCPPUNCH_MSG_UDP_PUNCH_RESPONSE) {
        tcppunch_candidate_plan_t target_plan;
        if (tcppunch_candidate_plan_decode(&target_plan, buf + TCPPUNCH_HEADER_SIZE, hdr.length) == 0) {
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_INFO, "[NTRS-CLIENT] Received UDP_PUNCH_RESPONSE from NTRS server!\n");
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "              Callee Peer ID   : '%s'\n", target_plan.peer_id);
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "              Callee Observed  : %s:%u (%s)\n",
                   target_plan.observed_public.ip, target_plan.observed_public.port,
                   target_plan.observed_public.family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "              Callee NAT Class : %d\n", (int)target_plan.nat_class);
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "              Callee LAN Count : %u\n", (unsigned int)target_plan.local_count);
            for (uint8_t i = 0; i < target_plan.local_count; ++i) {
                TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "                LAN candidate #%u: %s:%u\n",
                       i, target_plan.local_candidates[i].ip, target_plan.local_candidates[i].port);
            }
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_DEBUG, "              Callee UPnP Count: %u\n", (unsigned int)target_plan.upnp_count);
            punch_req_finish(req, TCPPUNCH_STATUS_OK, &target_plan);
        } else {
            TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_ERROR, "[NTRS-CLIENT] Error: failed to decode callee candidate plan in UDP_PUNCH_RESPONSE\n");
            punch_req_finish(req, TCPPUNCH_STATUS_ERR_QUERY, NULL);
        }
    } else if (hdr.type == TCPPUNCH_MSG_UDP_TCP_QUERY_FAIL) {
        uint8_t reason = (n > (int)TCPPUNCH_HEADER_SIZE) ? buf[TCPPUNCH_HEADER_SIZE] : 0;
        TCPPUNCH_LOG(req->ctx, TCPPUNCH_LOG_WARN, "[NTRS-CLIENT] Target peer query FAILED (reason: %u - peer offline or not found)\n", (unsigned int)reason);
        punch_req_finish(req, TCPPUNCH_STATUS_ERR_PEER_OFFLINE, NULL);
    }
}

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
) {
    if (!ctx || !base || !ntrs_host || !target_peer_id || !my_plan || !on_response) return NULL;

    bool is_v6 = (tcppunch_context_get_af(ctx) == TCPPUNCH_AF_INET6);
    struct sockaddr_storage target_sa;
    socklen_t sa_len = 0;
    if (tcppunch_resolve_address(ntrs_host, ntrs_port, is_v6, &target_sa, &sa_len) != 0) {
        return NULL;
    }

    int family = target_sa.ss_family;
    evutil_socket_t udp_sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_sock == TCP_INVALID_SOCKET) return NULL;

    evutil_make_socket_nonblocking(udp_sock);

    const char* bind_ip = tcppunch_context_get_bind_ip(ctx);
    const char* bind_if = tcppunch_context_get_bind_interface(ctx);
    if (bind_if && strlen(bind_if) > 0) {
        tcppunch_socket_bind_device(udp_sock, bind_if);
    }
    if (bind_ip && strlen(bind_ip) > 0) {
        struct sockaddr_storage local_sa;
        socklen_t local_sa_len = 0;
        if (tcppunch_resolve_address(bind_ip, 0, is_v6, &local_sa, &local_sa_len) == 0) {
            bind(udp_sock, (struct sockaddr*)&local_sa, local_sa_len);
        }
    }

    tcppunch_ntrs_punch_request_t* req = (tcppunch_ntrs_punch_request_t*)calloc(1, sizeof(*req));
    if (!req) {
        evutil_closesocket(udp_sock);
        return NULL;
    }

    req->ctx = ctx;
    req->base = base;
    req->my_plan = *my_plan;
    if (keyset) {
        req->keyset = *keyset;
    } else {
        tcppunch_obfuscation_default_keyset(&req->keyset);
    }
    req->on_response = on_response;
    req->user_data = user_data;
    req->udp_sock = udp_sock;

    /* 编码 Payload: [1 byte target_len] + [target_peer_id] + [my_plan encode] */
    uint8_t payload[2048];
    size_t target_len = strlen(target_peer_id);
    if (target_len > TCPPUNCH_MAX_PEER_ID_LEN) target_len = TCPPUNCH_MAX_PEER_ID_LEN;
    payload[0] = (uint8_t)target_len;
    memcpy(payload + 1, target_peer_id, target_len);

    size_t plan_len = 0;
    tcppunch_candidate_plan_encode(payload + 1 + target_len, sizeof(payload) - 1 - target_len, &plan_len, my_plan);
    size_t payload_len = 1 + target_len + plan_len;

    /* 构造整包 */
    uint8_t packet[2048 + TCPPUNCH_HEADER_SIZE];
    uint8_t selector = tcppunch_obfuscation_select_slot(tcppunch_time_ms());
    tcppunch_header_t hdr;
    hdr.version = TCPPUNCH_PROTO_VERSION;
    hdr.type = TCPPUNCH_MSG_UDP_PUNCH_REQUEST;
    hdr.selector = selector;
    hdr.reserved1 = 0;
    hdr.length = (uint32_t)payload_len;

    tcppunch_header_encode(packet, sizeof(packet), &hdr);
    memcpy(packet + TCPPUNCH_HEADER_SIZE, payload, payload_len);
    size_t packet_len = TCPPUNCH_HEADER_SIZE + payload_len;

    /* 全包混淆 */
    tcppunch_obfuscation_apply(packet, packet_len, 0, &req->keyset, selector, selector);

    memcpy(&req->target_sa, &target_sa, sizeof(target_sa));
    req->sa_len = sa_len;
    memcpy(req->packet, packet, packet_len);
    req->packet_len = packet_len;

    /* 发送 UDP 数据报 */
    sendto(req->udp_sock, (const char*)packet, (int)packet_len, 0,
           (struct sockaddr*)&target_sa, sa_len);

    /* 挂载可读事件、超时定时器与重传定时器 */
    req->read_ev = event_new(base, req->udp_sock, EV_READ | EV_PERSIST, on_punch_req_readable, req);
    event_add(req->read_ev, NULL);

    req->timeout_timer = evtimer_new(base, on_punch_req_timeout, req);
    uint32_t t = timeout_ms > 0 ? timeout_ms : 3000;
    struct timeval tv = {t / 1000, (t % 1000) * 1000};
    evtimer_add(req->timeout_timer, &tv);

    req->retransmit_timer = evtimer_new(base, on_punch_req_retransmit, req);
    struct timeval tv_retx = {0, 500 * 1000};
    evtimer_add(req->retransmit_timer, &tv_retx);

    return req;
}

void tcppunch_ntrs_cancel_punch_request(tcppunch_ntrs_punch_request_t* req) {
    if (!req) return;
    punch_req_finish(req, TCPPUNCH_STATUS_ERR_CANCELLED, NULL);
}
