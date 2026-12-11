#include "log.h"
#include "punch_racing.h"
#include "socket_util.h"
#include "obfuscation.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TCPPUNCH_MAX_SLOTS 32
#define TCPPUNCH_RETRY_INTERVAL_MS 200

typedef struct tcppunch_probe_slot_s {
    tcppunch_racing_session_t* session;
    tcppunch_endpoint_t        target_ep;
    evutil_socket_t            sock;
    struct event*              write_ev;
    struct event*              read_ev;
    struct event*              retry_timer;
    size_t                     slot_idx;
    uint32_t                   attempt_count;
    int                        last_error;
    bool                       is_simultaneous;
    bool                       active;
    bool                       handshaking;
    bool                       in_read_cb;
    bool                       in_write_cb;
    uint8_t                    hs_buf[256];
    size_t                     buf_len;
} tcppunch_probe_slot_t;

struct tcppunch_racing_session_s {
    tcppunch_context_t*         ctx;
    struct event_base*          base;
    tcppunch_af_t               af;
    char                        local_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    char                        target_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
    char                        bind_ip[64];
    char                        bind_interface[64];
    uint8_t                     attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
    tcppunch_obfuscation_keyset_t keyset;
    uint16_t                    local_bind_port;
    uint32_t                    timeout_ms;
    struct event*               timeout_timer;
    struct event*               collision_timer;
    evutil_socket_t             pending_nonpref_sock;
    tcppunch_role_t             pending_nonpref_role;
    bool                        preferred_won;
    int                         winner_slot_idx;
    tcppunch_racing_complete_fn on_complete;
    void*                       user_data;

    tcppunch_probe_slot_t       slots[TCPPUNCH_MAX_SLOTS];
    size_t                      slot_count;
    bool                        completed;
};

static int send_p2p_handshake(evutil_socket_t sock, const tcppunch_obfuscation_keyset_t* keyset,
                              const uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE],
                              const char* src_peer_id, const char* dst_peer_id, uint8_t role) {
    tcppunch_p2p_handshake_t hs;
    memset(&hs, 0, sizeof(hs));
    memcpy(hs.attempt_id, attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    strncpy(hs.src_peer_id, src_peer_id, sizeof(hs.src_peer_id) - 1);
    strncpy(hs.dst_peer_id, dst_peer_id, sizeof(hs.dst_peer_id) - 1);
    hs.role = role;

    uint8_t payload[256];
    size_t payload_len = 0;
    if (tcppunch_p2p_handshake_encode(payload, sizeof(payload), &payload_len, &hs) != 0) return -1;

    uint8_t packet[512];
    tcppunch_header_t hdr;
    hdr.version = TCPPUNCH_PROTO_VERSION;
    hdr.type = TCPPUNCH_MSG_P2P_HANDSHAKE;
    hdr.selector = tcppunch_obfuscation_select_slot(tcppunch_time_ms());
    hdr.reserved1 = 0;
    hdr.length = (uint32_t)payload_len;

    tcppunch_header_encode(packet, sizeof(packet), &hdr);
    memcpy(packet + TCPPUNCH_HEADER_SIZE, payload, payload_len);
    size_t total_len = TCPPUNCH_HEADER_SIZE + payload_len;

    tcppunch_obfuscation_apply(packet, total_len, 0, keyset, hdr.selector, hdr.selector);
    send(sock, (const char*)packet, (int)total_len, 0);
    return 0;
}

static void probe_slot_close(tcppunch_probe_slot_t* slot) {
    if (!slot) return;
    if (slot->write_ev) {
        event_del(slot->write_ev);
        /* If we are inside on_probe_writable callback, do NOT free write_ev now; free when session stops */
        if (!slot->in_write_cb) {
            event_free(slot->write_ev);
            slot->write_ev = NULL;
        }
    }
    if (slot->read_ev) {
        event_del(slot->read_ev);
        /* If we are inside on_probe_readable callback, do NOT free read_ev now; free when session stops */
        if (!slot->in_read_cb) {
            event_free(slot->read_ev);
            slot->read_ev = NULL;
        }
    }
    if (slot->retry_timer) {
        event_del(slot->retry_timer);
        event_free(slot->retry_timer);
        slot->retry_timer = NULL;
    }
    if (slot->sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(slot->sock);
        slot->sock = TCP_INVALID_SOCKET;
    }
    slot->active = false;
    slot->handshaking = false;
    slot->buf_len = 0;
}

static void session_finish(tcppunch_racing_session_t* s, tcppunch_status_t status,
                           evutil_socket_t winner_sock, tcppunch_role_t role) {
    if (s->completed) return;
    s->completed = true;

    if (s->timeout_timer) {
        event_del(s->timeout_timer);
    }
    if (s->collision_timer) {
        event_del(s->collision_timer);
    }
    if (s->pending_nonpref_sock != TCP_INVALID_SOCKET && s->pending_nonpref_sock != winner_sock) {
        evutil_closesocket(s->pending_nonpref_sock);
        s->pending_nonpref_sock = TCP_INVALID_SOCKET;
    }

    if (status == TCPPUNCH_STATUS_OK) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_INFO, "[RACING] SUCCESS: Hole punched towards '%s'! Role: %s\n",
               s->target_peer_id,
               role == TCPPUNCH_ROLE_SIMULTANEOUS ? "SIMULTANEOUS_OPEN" :
               role == TCPPUNCH_ROLE_DIRECT ? "DIRECT" : "PASSIVE");
    } else {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] FINISHED with status %d (timeout=%u ms, slots_tried=%zu)\n",
               (int)status, s->timeout_ms, s->slot_count);
    }

    /* Deactivate all probe slots, and close losing sockets.
     * Protect the winner slot so its events and detached socket are not closed/freed during callback! */
    for (size_t i = 0; i < s->slot_count; ++i) {
        if ((int)i == s->winner_slot_idx ||
            (winner_sock != TCP_INVALID_SOCKET && s->slots[i].sock != TCP_INVALID_SOCKET && s->slots[i].sock == winner_sock)) {
            /* Winner slot: deactivate events only; do NOT close or free */
            if (s->slots[i].write_ev) {
                event_del(s->slots[i].write_ev);
            }
            if (s->slots[i].read_ev) {
                event_del(s->slots[i].read_ev);
            }
            if (s->slots[i].retry_timer) {
                event_del(s->slots[i].retry_timer);
            }
        } else {
            probe_slot_close(&s->slots[i]);
        }
    }

    if (s->on_complete) {
        tcppunch_racing_complete_fn cb = s->on_complete;
        tcppunch_context_t* ctx = s->ctx;
        char target_peer_id[TCPPUNCH_MAX_PEER_ID_LEN + 1];
        strncpy(target_peer_id, s->target_peer_id, sizeof(target_peer_id) - 1);
        target_peer_id[sizeof(target_peer_id) - 1] = '\0';
        uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE];
        memcpy(attempt_id, s->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
        void* user_data = s->user_data;

        cb(ctx, status, target_peer_id, attempt_id, winner_sock, role, user_data);
    }
}

static void on_collision_timer_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_racing_session_t* s = (tcppunch_racing_session_t*)arg;
    if (s->completed) return;

    if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Arbitration grace period (50ms) expired without preferred collision, delivering secondary connection!\n");
        evutil_socket_t winner = s->pending_nonpref_sock;
        tcppunch_role_t role = s->pending_nonpref_role;
        s->pending_nonpref_sock = TCP_INVALID_SOCKET;
        session_finish(s, TCPPUNCH_STATUS_OK, winner, role);
    }
}

static void on_timeout_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_racing_session_t* s = (tcppunch_racing_session_t*)arg;
    char attempt_hex[33] = {0};
    for (int i = 0; i < 16; ++i) snprintf(attempt_hex + i * 2, 3, "%02x", s->attempt_id[i]);
    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] TIMEOUT: Overall punching timeout (%u ms) expired for target '%s' (attempt_id: %s)!\n",
           s->timeout_ms, s->target_peer_id, attempt_hex);
    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Summary of probe slots attempted:\n");
    if (s->slot_count == 0) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING]   (No outbound probe slots launched; waited in passive listen mode)\n");
    }
    for (size_t i = 0; i < s->slot_count; ++i) {
        tcppunch_probe_slot_t* sl = &s->slots[i];
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING]   Slot #%zu: %s:%u (%s) | Attempts: %u | Last Error: %d (%s) | Sock: fd=%d (handshaking=%d, in_write_cb=%d, in_read_cb=%d)\n",
               i, sl->target_ep.ip, sl->target_ep.port,
               sl->is_simultaneous ? "WAN-Simultaneous" : "Direct/LAN",
               sl->attempt_count, sl->last_error,
               sl->last_error ? strerror(sl->last_error) : "none",
               (int)sl->sock, (int)sl->handshaking, (int)sl->in_write_cb, (int)sl->in_read_cb);
    }
    session_finish(s, TCPPUNCH_STATUS_ERR_TIMEOUT, TCP_INVALID_SOCKET, TCPPUNCH_ROLE_DIRECT);
}

static void probe_connect(tcppunch_probe_slot_t* slot);

static void handle_probe_authenticated(tcppunch_racing_session_t* s, tcppunch_probe_slot_t* slot) {
    if (s->completed) return;

    tcppunch_role_t role = slot->is_simultaneous ? TCPPUNCH_ROLE_SIMULTANEOUS : TCPPUNCH_ROLE_DIRECT;
    evutil_socket_t winner = slot->sock;
    s->winner_slot_idx = (int)slot->slot_idx;
    slot->sock = TCP_INVALID_SOCKET; /* Detach */

    bool is_local_preferred = (strcmp(s->local_peer_id, s->target_peer_id) < 0);
    if (is_local_preferred) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Outbound probe #%zu authenticated and is preferred (%s < %s) -> WON!\n",
               slot->slot_idx, s->local_peer_id, s->target_peer_id);
        s->preferred_won = true;
        if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(s->pending_nonpref_sock);
            s->pending_nonpref_sock = TCP_INVALID_SOCKET;
        }
        if (s->collision_timer) {
            event_del(s->collision_timer);
        }
        session_finish(s, TCPPUNCH_STATUS_OK, winner, role);
    } else {
        if (s->preferred_won) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Outbound probe #%zu authenticated but collision loser to preferred (%s > %s), closing\n",
               slot->slot_idx, s->local_peer_id, s->target_peer_id);
            evutil_closesocket(winner);
            return;
        }
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Outbound probe #%zu authenticated (non-preferred %s > %s), holding for 50ms arbitration grace...\n",
               slot->slot_idx, s->local_peer_id, s->target_peer_id);
        if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(s->pending_nonpref_sock);
        }
        s->pending_nonpref_sock = winner;
        s->pending_nonpref_role = role;
        struct timeval tv = {0, 50 * 1000};
        evtimer_add(s->collision_timer, &tv);
    }
}

static void on_probe_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_probe_slot_t* slot = (tcppunch_probe_slot_t*)arg;
    tcppunch_racing_session_t* s = slot->session;
    if (s->completed) return;

    slot->in_read_cb = true;

    /* Use MSG_PEEK to avoid consuming application payload bytes */
    uint8_t peek_buf[512];
    int n = recv(fd, (char*)peek_buf, sizeof(peek_buf), MSG_PEEK);
    if (n <= 0) {
        int err = tcppunch_socket_get_lasterror();
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d] -> Remote peer %s:%u closed connection (recv returned %d, errno=%d: %s), closing slot\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port, n, err, strerror(err));
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }
    if ((size_t)n < TCPPUNCH_HEADER_SIZE) {
        slot->in_read_cb = false;
        return;
    }

    tcppunch_header_t hdr;
    if (!tcppunch_obfuscation_peek_header(peek_buf, &s->keyset, &hdr)) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d] -> Failed to de-obfuscate peek header from %s:%u (%d bytes peeked), closing slot\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port, n);
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }
    if (hdr.length > sizeof(peek_buf) - TCPPUNCH_HEADER_SIZE) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d] -> Overlarge header payload length %u from %s:%u, closing slot\n",
               slot->slot_idx, (int)slot->sock, hdr.length, slot->target_ep.ip, slot->target_ep.port);
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }

    size_t frame_len = TCPPUNCH_HEADER_SIZE + hdr.length;
    if ((size_t)n < frame_len) {
        slot->in_read_cb = false;
        return;
    }

    /* Consume EXACTLY frame_len bytes from kernel socket receive buffer */
    int consumed = recv(fd, (char*)slot->hs_buf, (int)frame_len, 0);
    if (consumed != (int)frame_len) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d] -> Failed to consume exact frame (%d vs expected %zu), closing slot\n",
               slot->slot_idx, (int)slot->sock, consumed, frame_len);
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }
    slot->buf_len = frame_len;

    if (!tcppunch_obfuscation_decode(slot->hs_buf, frame_len, &s->keyset)) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d] -> Failed full frame de-obfuscation from %s:%u, closing slot\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port);
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }
    tcppunch_header_decode(&hdr, slot->hs_buf, frame_len);

    if (hdr.type == TCPPUNCH_MSG_P2P_HANDSHAKE_ACK) {
        tcppunch_p2p_handshake_ack_t ack;
        if (tcppunch_p2p_handshake_ack_decode(&ack, slot->hs_buf + TCPPUNCH_HEADER_SIZE, hdr.length) != 0) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_ERROR, "[RACING] Slot #%zu [fd=%d]: Failed to decode HANDSHAKE_ACK payload from %s:%u, closing\n",
                   slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port);
            probe_slot_close(slot);
            slot->in_read_cb = false;
            return;
        }

        char ack_hex[33] = {0}, exp_hex[33] = {0};
        for (int i = 0; i < 16; ++i) {
            snprintf(ack_hex + i * 2, 3, "%02x", ack.attempt_id[i]);
            snprintf(exp_hex + i * 2, 3, "%02x", s->attempt_id[i]);
        }

        if (memcmp(ack.attempt_id, s->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE) != 0 || ack.status != 0 ||
            strncmp(ack.src_peer_id, s->target_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0 ||
            strncmp(ack.dst_peer_id, s->local_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d]: Invalid HANDSHAKE_ACK from %s:%u (attempt: ack=%s vs exp=%s, status=%u, src='%s' vs exp='%s', dst='%s' vs exp='%s'), closing\n",
                   slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
                   ack_hex, exp_hex, ack.status, ack.src_peer_id, s->target_peer_id, ack.dst_peer_id, s->local_peer_id);
            probe_slot_close(slot);
            slot->in_read_cb = false;
            return;
        }
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d]: Valid HANDSHAKE_ACK authenticated from %s:%u (src='%s', dst='%s', status=%u)\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
               ack.src_peer_id, ack.dst_peer_id, ack.status);
    } else if (hdr.type == TCPPUNCH_MSG_P2P_HANDSHAKE) {
        tcppunch_p2p_handshake_t hs;
        if (tcppunch_p2p_handshake_decode(&hs, slot->hs_buf + TCPPUNCH_HEADER_SIZE, hdr.length) != 0) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_ERROR, "[RACING] Slot #%zu [fd=%d]: Failed to decode HANDSHAKE payload from %s:%u, closing\n",
                   slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port);
            probe_slot_close(slot);
            slot->in_read_cb = false;
            return;
        }

        char hs_hex[33] = {0}, exp_hex[33] = {0};
        for (int i = 0; i < 16; ++i) {
            snprintf(hs_hex + i * 2, 3, "%02x", hs.attempt_id[i]);
            snprintf(exp_hex + i * 2, 3, "%02x", s->attempt_id[i]);
        }

        if (memcmp(hs.attempt_id, s->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE) != 0 ||
            strncmp(hs.src_peer_id, s->target_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0 ||
            strncmp(hs.dst_peer_id, s->local_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d]: Invalid HANDSHAKE in simultaneous open from %s:%u (attempt: hs=%s vs exp=%s, src='%s' vs exp='%s', dst='%s' vs exp='%s'), closing\n",
                   slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
                   hs_hex, exp_hex, hs.src_peer_id, s->target_peer_id, hs.dst_peer_id, s->local_peer_id);
            probe_slot_close(slot);
            slot->in_read_cb = false;
            return;
        }
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d]: Valid HANDSHAKE authenticated in simultaneous open from %s:%u (src='%s', dst='%s', role=%u)\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
               hs.src_peer_id, hs.dst_peer_id, hs.role);
        /* Simultaneous Open: Both peers are outbound probes that exchanged P2P_HANDSHAKE.
         * Mutual receipt completes authentication. Do NOT send P2P_HANDSHAKE_ACK back here,
         * because the peer immediately detaches and hands the socket to the application layer.
         * Sending an ACK here would leave 24 unconsumed bytes in the peer's TCP receive buffer,
         * corrupting subsequent application data (e.g. echo/ping payloads). */
    } else {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d] -> Unexpected msg_type 0x%02x from %s:%u, closing slot\n",
               slot->slot_idx, (int)slot->sock, hdr.type, slot->target_ep.ip, slot->target_ep.port);
        probe_slot_close(slot);
        slot->in_read_cb = false;
        return;
    }

    /* Deactivate read_ev with event_del. Do NOT free read_ev here! */
    if (slot->read_ev) {
        event_del(slot->read_ev);
    }

    handle_probe_authenticated(s, slot);
    slot->in_read_cb = false;
}

static void on_probe_writable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tcppunch_probe_slot_t* slot = (tcppunch_probe_slot_t*)arg;
    tcppunch_racing_session_t* s = slot->session;
    if (s->completed) return;

    slot->in_write_cb = true;

    int err = tcppunch_socket_get_error(fd);
    slot->last_error = err;

    if (err == 0) {
        /* 检测并规避 Linux 自连接 (Self-connect) 陷阱 */
        if (tcppunch_is_self_connect(fd) || (tcppunch_is_local_ip(slot->target_ep.ip) && slot->target_ep.port == s->local_bind_port)) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d] -> Self-connect detected on %s:%u, closing and retrying...\n",
                   slot->slot_idx, (int)fd, slot->target_ep.ip, slot->target_ep.port);
            if (slot->write_ev) {
                event_del(slot->write_ev);
            }
            evutil_closesocket(slot->sock);
            slot->sock = TCP_INVALID_SOCKET;
            struct timeval tv = {0, TCPPUNCH_RETRY_INTERVAL_MS * 1000};
            evtimer_add(slot->retry_timer, &tv);
            slot->in_write_cb = false;
            return;
        }

        /* 成功建连！发起首包 P2P 握手身份校验 */
        tcppunch_endpoint_t loc_ep = {0}, rem_ep = {0};
        struct sockaddr_storage loc_sa, rem_sa;
        socklen_t loc_len = sizeof(loc_sa), rem_len = sizeof(rem_sa);
        if (getsockname(fd, (struct sockaddr*)&loc_sa, &loc_len) == 0) {
            tcppunch_sockaddr_to_endpoint((struct sockaddr*)&loc_sa, loc_len, &loc_ep);
        }
        if (getpeername(fd, (struct sockaddr*)&rem_sa, &rem_len) == 0) {
            tcppunch_sockaddr_to_endpoint((struct sockaddr*)&rem_sa, rem_len, &rem_ep);
        }
        char attempt_hex[33] = {0};
        for (int i = 0; i < 16; ++i) snprintf(attempt_hex + i * 2, 3, "%02x", s->attempt_id[i]);

        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d] -> TCP connect to %s:%u established (Local: %s:%u <-> Remote: %s:%u), sending P2P handshake (attempt: %s, role=%s)...\n",
               slot->slot_idx, (int)fd, slot->target_ep.ip, slot->target_ep.port,
               loc_ep.ip, loc_ep.port, rem_ep.ip, rem_ep.port, attempt_hex,
               slot->is_simultaneous ? "simultaneous" : "direct");

        if (slot->write_ev) {
            event_del(slot->write_ev);
        }

        uint8_t role_byte = slot->is_simultaneous ? (uint8_t)TCPPUNCH_ROLE_SIMULTANEOUS : (uint8_t)TCPPUNCH_ROLE_DIRECT;
        send_p2p_handshake(slot->sock, &s->keyset, s->attempt_id, s->local_peer_id, s->target_peer_id, role_byte);
        slot->handshaking = true;
        slot->buf_len = 0;
        slot->read_ev = event_new(s->base, slot->sock, EV_READ | EV_PERSIST, on_probe_readable, slot);
        if (slot->read_ev) {
            event_add(slot->read_ev, NULL);
        }
    } else {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d] -> Connect to %s:%u failed (errno=%d: %s), retry in %d ms...\n",
               slot->slot_idx, (int)fd, slot->target_ep.ip, slot->target_ep.port,
               err, strerror(err), TCPPUNCH_RETRY_INTERVAL_MS);
        /* 连接失败，关闭并触发重试定时器 */
        if (slot->write_ev) {
            event_del(slot->write_ev);
        }
        if (slot->read_ev) {
            event_del(slot->read_ev);
            event_free(slot->read_ev);
            slot->read_ev = NULL;
        }
        evutil_closesocket(slot->sock);
        slot->sock = TCP_INVALID_SOCKET;
        slot->handshaking = false;
        slot->buf_len = 0;

        struct timeval tv = {0, TCPPUNCH_RETRY_INTERVAL_MS * 1000};
        evtimer_add(slot->retry_timer, &tv);
    }
    slot->in_write_cb = false;
}

static void on_retry_timer_cb(evutil_socket_t fd, short events, void* arg) {
    (void)fd;
    (void)events;
    tcppunch_probe_slot_t* slot = (tcppunch_probe_slot_t*)arg;
    if (slot->session->completed) return;
    probe_connect(slot);
}

static void probe_connect(tcppunch_probe_slot_t* slot) {
    tcppunch_racing_session_t* s = slot->session;
    if (s->completed) return;

    slot->attempt_count++;

    if (slot->write_ev) {
        event_del(slot->write_ev);
        event_free(slot->write_ev);
        slot->write_ev = NULL;
    }
    if (slot->read_ev) {
        event_del(slot->read_ev);
        event_free(slot->read_ev);
        slot->read_ev = NULL;
    }
    if (slot->sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(slot->sock);
        slot->sock = TCP_INVALID_SOCKET;
    }
    slot->handshaking = false;
    slot->buf_len = 0;

    bool is_v6 = (slot->target_ep.family == TCPPUNCH_AF_INET6);
    const char* bind_ip = (strlen(s->bind_ip) > 0) ? s->bind_ip : (is_v6 ? "::" : "0.0.0.0");
    const char* bind_if = (strlen(s->bind_interface) > 0) ? s->bind_interface : NULL;
    uint16_t bound_port = 0;

    slot->sock = tcppunch_create_bound_socket_ex(bind_ip, bind_if, s->local_bind_port, is_v6, &bound_port);
    if (slot->sock == TCP_INVALID_SOCKET) {
        return;
    }

    struct sockaddr_storage target_sa;
    socklen_t target_len = 0;
    if (tcppunch_endpoint_to_sockaddr(&slot->target_ep, &target_sa, &target_len) != 0) {
        evutil_closesocket(slot->sock);
        slot->sock = TCP_INVALID_SOCKET;
        return;
    }

    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [attempt #%u, fd=%d]: connect(local_port=%u -> %s:%u) initiated...\n",
           slot->slot_idx, slot->attempt_count, (int)slot->sock, s->local_bind_port,
           slot->target_ep.ip, slot->target_ep.port);

    int rc = connect(slot->sock, (struct sockaddr*)&target_sa, target_len);
    if (rc == 0) {
        tcppunch_endpoint_t loc_ep = {0}, rem_ep = {0};
        struct sockaddr_storage loc_sa, rem_sa;
        socklen_t loc_len = sizeof(loc_sa), rem_len = sizeof(rem_sa);
        if (getsockname(slot->sock, (struct sockaddr*)&loc_sa, &loc_len) == 0) {
            tcppunch_sockaddr_to_endpoint((struct sockaddr*)&loc_sa, loc_len, &loc_ep);
        }
        if (getpeername(slot->sock, (struct sockaddr*)&rem_sa, &rem_len) == 0) {
            tcppunch_sockaddr_to_endpoint((struct sockaddr*)&rem_sa, rem_len, &rem_ep);
        }
        char attempt_hex[33] = {0};
        for (int i = 0; i < 16; ++i) snprintf(attempt_hex + i * 2, 3, "%02x", s->attempt_id[i]);

        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d] -> Immediate connect to %s:%u succeeded (Local: %s:%u <-> Remote: %s:%u), sending P2P handshake (attempt: %s, role=%s)...\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
               loc_ep.ip, loc_ep.port, rem_ep.ip, rem_ep.port, attempt_hex,
               slot->is_simultaneous ? "simultaneous" : "direct");
        uint8_t role_byte = slot->is_simultaneous ? (uint8_t)TCPPUNCH_ROLE_SIMULTANEOUS : (uint8_t)TCPPUNCH_ROLE_DIRECT;
        send_p2p_handshake(slot->sock, &s->keyset, s->attempt_id, s->local_peer_id, s->target_peer_id, role_byte);
        slot->handshaking = true;
        slot->buf_len = 0;
        slot->read_ev = event_new(s->base, slot->sock, EV_READ | EV_PERSIST, on_probe_readable, slot);
        if (slot->read_ev) {
            event_add(slot->read_ev, NULL);
        }
        return;
    }

    int err = tcppunch_socket_get_lasterror();
    slot->last_error = err;
    if (tcppunch_socket_is_inprogress(err) || tcppunch_socket_is_wouldblock(err)) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Slot #%zu [fd=%d]: SYN sent to %s:%u (EINPROGRESS), awaiting writable/SYN-ACK...\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port);
        slot->write_ev = event_new(s->base, slot->sock, EV_WRITE, on_probe_writable, slot);
        if (slot->write_ev) {
            event_add(slot->write_ev, NULL);
        }
    } else {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Slot #%zu [fd=%d]: Connect to %s:%u failed immediately (errno=%d: %s), retry in %d ms...\n",
               slot->slot_idx, (int)slot->sock, slot->target_ep.ip, slot->target_ep.port,
               err, strerror(err), TCPPUNCH_RETRY_INTERVAL_MS);
        evutil_closesocket(slot->sock);
        slot->sock = TCP_INVALID_SOCKET;
        struct timeval tv = {0, TCPPUNCH_RETRY_INTERVAL_MS * 1000};
        evtimer_add(slot->retry_timer, &tv);
    }
}

static void add_probe_slot(tcppunch_racing_session_t* s, const tcppunch_endpoint_t* ep, bool is_simultaneous) {
    if (s->slot_count >= TCPPUNCH_MAX_SLOTS || !ep || ep->port == 0 || strlen(ep->ip) == 0) {
        return;
    }
    if (ep->family != s->af) {
        return;
    }
    for (size_t i = 0; i < s->slot_count; ++i) {
        if (s->slots[i].target_ep.port == ep->port &&
            strcmp(s->slots[i].target_ep.ip, ep->ip) == 0) {
            return;
        }
    }

    size_t idx = s->slot_count++;
    tcppunch_probe_slot_t* slot = &s->slots[idx];
    memset(slot, 0, sizeof(*slot));
    slot->session = s;
    slot->target_ep = *ep;
    slot->sock = TCP_INVALID_SOCKET;
    slot->slot_idx = idx;
    slot->is_simultaneous = is_simultaneous;
    slot->active = true;
    slot->retry_timer = evtimer_new(s->base, on_retry_timer_cb, slot);

    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Candidate #%zu: %s:%u (%s, %s)\n",
           idx, ep->ip, ep->port,
           ep->family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4",
           is_simultaneous ? "WAN-Simultaneous" : "Direct/LAN");
}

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
) {
    if (!ctx || !base || !target_plan || !on_complete) return NULL;

    tcppunch_racing_session_t* s = (tcppunch_racing_session_t*)calloc(1, sizeof(*s));
    if (!s) return NULL;

    s->ctx = ctx;
    s->base = base;
    s->af = af;
    if (local_plan && local_plan->peer_id[0] != '\0') {
        strncpy(s->local_peer_id, local_plan->peer_id, sizeof(s->local_peer_id) - 1);
    }
    strncpy(s->target_peer_id, target_plan->peer_id, sizeof(s->target_peer_id) - 1);
    if (bind_ip) strncpy(s->bind_ip, bind_ip, sizeof(s->bind_ip) - 1);
    if (bind_interface) strncpy(s->bind_interface, bind_interface, sizeof(s->bind_interface) - 1);
    memcpy(s->attempt_id, target_plan->attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE);
    if (keyset) {
        s->keyset = *keyset;
    } else {
        tcppunch_obfuscation_default_keyset(&s->keyset);
    }
    s->local_bind_port = local_bind_port;
    s->timeout_ms = timeout_ms > 0 ? timeout_ms : 10000;
    s->pending_nonpref_sock = TCP_INVALID_SOCKET;
    s->winner_slot_idx = -1;
    s->on_complete = on_complete;
    s->user_data = user_data;

    tcppunch_nat_class_t local_nat = local_plan ? local_plan->nat_class : TCPPUNCH_NAT_UNKNOWN;
    tcppunch_nat_class_t remote_nat = target_plan ? target_plan->nat_class : TCPPUNCH_NAT_UNKNOWN;
    bool local_direct = tcppunch_nat_is_direct(local_nat);
    bool remote_direct = tcppunch_nat_is_direct(remote_nat);

    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_INFO, "[RACING] Starting racing towards '%s' (local_port=%u, timeout=%u ms, af=%s, role=%s)\n",
           s->target_peer_id, local_bind_port, s->timeout_ms,
           af == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4",
           is_caller ? "CALLER" : "CALLEE");
    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] NAT Classification: Local=%d (%s), Remote=%d (%s)\n",
           (int)local_nat, local_direct ? "DIRECT (NAT1/NAT3)" : "RESTRICTED",
           (int)remote_nat, remote_direct ? "DIRECT (NAT1/NAT3)" : "RESTRICTED");

    /* 1. 全局超时定时器与双连仲裁定时器 */
    s->timeout_timer = evtimer_new(base, on_timeout_cb, s);
    struct timeval tv_timeout = {s->timeout_ms / 1000, (s->timeout_ms % 1000) * 1000};
    evtimer_add(s->timeout_timer, &tv_timeout);

    s->collision_timer = evtimer_new(base, on_collision_timer_cb, s);

    /* 2. 收集候选槽位 (由 add_probe_slot 根据 s->af 自动匹配过滤) */
    bool should_probe_wan = true;
    if (!is_caller && local_direct) {
        /* 被叫端属于公网直达类型 (NAT 1 OPEN_PUBLIC 或 NAT 3 FULL_CONE):
         * 任何对端均可直接向被叫发起单向 TCP 握手。被叫抑制向主叫 WAN 发送探测 SYN，
         * 避免本端产生 SYN_SENT 套接字诱发 Simultaneous Open 与移动 CGNAT 丢弃 SYN-ACK 问题。
         * 注意：NAT 2 (OPEN_PUBLIC_WITH_FIREWALL) 存在入站防火墙，不可抑制探测，必须协助打洞。 */
        should_probe_wan = false;
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Callee is Direct (Local NAT: %d), suppressing outbound WAN probe -> Passive Listen Mode\n",
               (int)local_nat);
    } else if (is_caller && local_direct && !remote_direct) {
        /* 主叫端属于公网直达类型 (NAT 1 OPEN_PUBLIC 或 NAT 3 FULL_CONE)，而被叫端属于受限或防火墙类型:
         * 被叫防火墙/NAT 会拦截主叫的主动 SYN，但被叫可以连接主叫 WAN 端点 (反向连接 Reverse Connect)。
         * 主叫抑制向被叫 WAN 发送探测 SYN，在 listen_sock 上静默等待被叫反向建连。 */
        should_probe_wan = false;
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Caller is Direct (Local NAT: %d) & Callee is Restricted (Remote NAT: %d), suppressing outbound WAN probe -> Awaiting Reverse Connect from '%s'\n",
               (int)local_nat, (int)remote_nat, s->target_peer_id);
    }

    if (should_probe_wan) {
        /* 优先级 1: 对端 NTRS 观察到的 WAN 公网端点 */
        if (target_plan->observed_public.port > 0 && strlen(target_plan->observed_public.ip) > 0) {
            bool is_simultaneous = !remote_direct;
            add_probe_slot(s, &target_plan->observed_public, is_simultaneous);
        }

        /* 优先级 2: 对端 UPnP 映射公网端点 */
        for (uint8_t i = 0; i < target_plan->upnp_count; ++i) {
            add_probe_slot(s, &target_plan->upnp_mappings[i].public_endpoint, false);
        }

        /* 优先级 3: 对端本地/全球候选端点 */
        for (uint8_t i = 0; i < target_plan->local_count; ++i) {
            add_probe_slot(s, &target_plan->local_candidates[i], false);
        }
    } else {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Outbound probe slots bypassed (Passive listen on local_port=%u)\n", local_bind_port);
    }
    TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Total candidate slots assembled: %zu\n", s->slot_count);

    /* 3. 并发启动所有候选探测 */
    for (size_t i = 0; i < s->slot_count; ++i) {
        probe_connect(&s->slots[i]);
    }

    return s;
}

int tcppunch_racing_handle_inbound(
    tcppunch_racing_session_t* s,
    evutil_socket_t sock,
    const char* remote_peer_id,
    const uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE]
) {
    if (!s || s->completed) {
        TCPPUNCH_LOG(s ? s->ctx : NULL, TCPPUNCH_LOG_WARN, "[RACING] Inbound connection (fd=%d) dropped: session %s\n",
               (int)sock, !s ? "is null" : "already completed");
        evutil_closesocket(sock);
        return -1;
    }
    if (memcmp(s->attempt_id, attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE) != 0) {
        char act_hex[33] = {0}, exp_hex[33] = {0};
        for (int i = 0; i < 16; ++i) {
            snprintf(act_hex + i * 2, 3, "%02x", attempt_id[i]);
            snprintf(exp_hex + i * 2, 3, "%02x", s->attempt_id[i]);
        }
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Inbound connection (fd=%d) rejected: attempt mismatch (inbound=%s vs session=%s)\n",
               (int)sock, act_hex, exp_hex);
        evutil_closesocket(sock);
        return -1;
    }
    if (!remote_peer_id || strncmp(s->target_peer_id, remote_peer_id, TCPPUNCH_MAX_PEER_ID_LEN) != 0) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_WARN, "[RACING] Inbound connection (fd=%d) rejected: remote peer '%s' != expected target '%s'\n",
               (int)sock, remote_peer_id ? remote_peer_id : "null", s->target_peer_id);
        evutil_closesocket(sock);
        return -1;
    }

    /* 检查当前 session 是否有正在进行中的出站探测 */
    bool has_active_outbound = false;
    for (size_t i = 0; i < s->slot_count; ++i) {
        if (s->slots[i].active && s->slots[i].sock != TCP_INVALID_SOCKET) {
            has_active_outbound = true;
            break;
        }
    }

    if (!has_active_outbound) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Inbound connection from '%s' accepted (no outbound probe in flight) -> WON immediately!\n",
               remote_peer_id);
        s->preferred_won = true;
        if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(s->pending_nonpref_sock);
            s->pending_nonpref_sock = TCP_INVALID_SOCKET;
        }
        if (s->collision_timer) {
            event_del(s->collision_timer);
        }
        session_finish(s, TCPPUNCH_STATUS_OK, sock, TCPPUNCH_ROLE_PASSIVE);
        return 0;
    }

    bool is_remote_preferred = (strcmp(remote_peer_id, s->local_peer_id) < 0);
    if (is_remote_preferred) {
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Inbound connection from '%s' is preferred (%s < %s) -> WON!\n",
               remote_peer_id, remote_peer_id, s->local_peer_id);
        s->preferred_won = true;
        if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(s->pending_nonpref_sock);
            s->pending_nonpref_sock = TCP_INVALID_SOCKET;
        }
        if (s->collision_timer) {
            event_del(s->collision_timer);
        }
        session_finish(s, TCPPUNCH_STATUS_OK, sock, TCPPUNCH_ROLE_PASSIVE);
        return 0;
    } else {
        if (s->preferred_won) {
            TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Inbound connection from '%s' is collision loser (%s > %s), closing\n",
                   remote_peer_id, remote_peer_id, s->local_peer_id);
            evutil_closesocket(sock);
            return 0;
        }
        TCPPUNCH_LOG(s->ctx, TCPPUNCH_LOG_DEBUG, "[RACING] Inbound connection from '%s' (non-preferred %s > %s), holding for 50ms arbitration grace...\n",
               remote_peer_id, remote_peer_id, s->local_peer_id);
        if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
            evutil_closesocket(s->pending_nonpref_sock);
        }
        s->pending_nonpref_sock = sock;
        s->pending_nonpref_role = TCPPUNCH_ROLE_PASSIVE;
        struct timeval tv = {0, 50 * 1000};
        evtimer_add(s->collision_timer, &tv);
        return 0;
    }
}

const uint8_t* tcppunch_racing_get_attempt_id(const tcppunch_racing_session_t* s) {
    return s ? s->attempt_id : NULL;
}

bool tcppunch_racing_matches_attempt(const tcppunch_racing_session_t* s,
                                     const uint8_t attempt_id[TCPPUNCH_ATTEMPT_ID_SIZE]) {
    if (!s || !attempt_id) return false;
    return (memcmp(s->attempt_id, attempt_id, TCPPUNCH_ATTEMPT_ID_SIZE) == 0);
}

void tcppunch_racing_stop(tcppunch_racing_session_t* s) {
    if (!s) return;
    if (s->timeout_timer) {
        event_del(s->timeout_timer);
        event_free(s->timeout_timer);
        s->timeout_timer = NULL;
    }
    if (s->collision_timer) {
        event_del(s->collision_timer);
        event_free(s->collision_timer);
        s->collision_timer = NULL;
    }
    if (s->pending_nonpref_sock != TCP_INVALID_SOCKET) {
        evutil_closesocket(s->pending_nonpref_sock);
        s->pending_nonpref_sock = TCP_INVALID_SOCKET;
    }
    for (size_t i = 0; i < s->slot_count; ++i) {
        probe_slot_close(&s->slots[i]);
        if (s->slots[i].read_ev) {
            event_del(s->slots[i].read_ev);
            event_free(s->slots[i].read_ev);
            s->slots[i].read_ev = NULL;
        }
        if (s->slots[i].write_ev) {
            event_del(s->slots[i].write_ev);
            event_free(s->slots[i].write_ev);
            s->slots[i].write_ev = NULL;
        }
    }
    free(s);
}

const char* tcppunch_racing_get_target_peer_id(const tcppunch_racing_session_t* s) {
    return s ? s->target_peer_id : NULL;
}
