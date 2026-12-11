#include "tcppunch/tcppunch.h"
#include "socket_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(TCPPUNCH_OS_POSIX)
#include <unistd.h>
#include <sys/time.h>
#include <poll.h>
#endif

typedef enum {
    TOOL_MODE_ECHO = 0,
    TOOL_MODE_INTERACTIVE = 1,
    TOOL_MODE_BENCH = 2
} tool_work_mode_t;

typedef struct {
    struct event_base*  base;
    tcppunch_context_t* ctx_v4;
    tcppunch_context_t* ctx_v6;
    bool                done;
    tool_work_mode_t    work_mode;
    uint32_t            bench_mb;
    const char*         custom_msg;
    bool                is_caller;
    bool                is_probe;
    tcppunch_target_t   target;
    uint16_t            local_port;
    uint64_t            start_time_ms;

    /* 上层赛马状态 (Upper-layer Racing) */
    evutil_socket_t     winner_sock;
    tcppunch_af_t       winner_af;
    int                 probes_finished;
    int                 contexts_active;
    int                 contexts_failed;
    bool                caller_started_v4;
    bool                caller_started_v6;
    void*               echo_ctx;
    tcppunch_target_t   target_v4;
    tcppunch_target_t   target_v6;
} tool_context_t;

static void print_socket_endpoints(evutil_socket_t sock) {
    struct sockaddr_storage loc, rem;
    socklen_t loc_len = sizeof(loc), rem_len = sizeof(rem);
    char loc_str[128] = "unknown", rem_str[128] = "unknown";

    if (getsockname(sock, (struct sockaddr*)&loc, &loc_len) == 0) {
        tcppunch_endpoint_t ep;
        if (tcppunch_sockaddr_to_endpoint((struct sockaddr*)&loc, loc_len, &ep) == 0) {
            snprintf(loc_str, sizeof(loc_str), "%s:%u (%s)", ep.ip, ep.port,
                     ep.family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
        }
    }
    if (getpeername(sock, (struct sockaddr*)&rem, &rem_len) == 0) {
        tcppunch_endpoint_t ep;
        if (tcppunch_sockaddr_to_endpoint((struct sockaddr*)&rem, rem_len, &ep) == 0) {
            snprintf(rem_str, sizeof(rem_str), "%s:%u (%s)", ep.ip, ep.port,
                     ep.family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
        }
    }
    printf("       [ENDPOINT] Local  : %s\n", loc_str);
    printf("       [ENDPOINT] Remote : %s\n", rem_str);
}

static void run_bench_mode(evutil_socket_t sock, tool_context_t* tc) {
    size_t total_bytes = (size_t)tc->bench_mb * 1024 * 1024;
    char buffer[16384];
    memset(buffer, 'A', sizeof(buffer));

    printf("\n[BENCH] Starting benchmark (%u MB)...\n", tc->bench_mb);
    uint64_t t0 = tcppunch_time_ms();

    if (tc->is_caller) {
        size_t sent = 0;
        while (sent < total_bytes) {
            size_t chunk = sizeof(buffer);
            if (total_bytes - sent < chunk) chunk = total_bytes - sent;
            int n = send(sock, buffer, (int)chunk, 0);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        uint64_t elapsed_ms = tcppunch_time_ms() - t0;
        if (elapsed_ms == 0) elapsed_ms = 1;
        double speed_mb = ((double)sent / (1024.0 * 1024.0)) / ((double)elapsed_ms / 1000.0);
        printf("[BENCH] Sent %zu MB in %.2f sec -> %.2f MB/s\n",
               sent / (1024 * 1024), (double)elapsed_ms / 1000.0, speed_mb);
    } else {
        size_t recvd = 0;
        while (recvd < total_bytes) {
            int n = recv(sock, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            recvd += (size_t)n;
        }
        uint64_t elapsed_ms = tcppunch_time_ms() - t0;
        if (elapsed_ms == 0) elapsed_ms = 1;
        double speed_mb = ((double)recvd / (1024.0 * 1024.0)) / ((double)elapsed_ms / 1000.0);
        printf("[BENCH] Received %zu MB in %.2f sec -> %.2f MB/s\n",
               recvd / (1024 * 1024), (double)elapsed_ms / 1000.0, speed_mb);
    }
}

static void run_interactive_mode(evutil_socket_t sock) {
#if defined(TCPPUNCH_OS_POSIX)
    printf("\n[CHAT] Connected! Type messages and press Enter to send (Ctrl+C or 'exit' to quit):\n");
    tcppunch_socket_set_nonblocking(sock, true);

    char buf[1024];
    struct pollfd fds[2];
    fds[0].fd = STDIN_FILENO;
    fds[0].events = POLLIN;
    fds[1].fd = sock;
    fds[1].events = POLLIN;

    while (1) {
        int ret = poll(fds, 2, -1);
        if (ret < 0) break;

        if (fds[0].revents & POLLIN) {
            if (!fgets(buf, sizeof(buf), stdin)) break;
            if (strncmp(buf, "exit", 4) == 0) break;
            int len = (int)strlen(buf);
            if (send(sock, buf, len, 0) <= 0) {
                printf("\n[CHAT] Send failed, connection closed.\n");
                break;
            }
        }

        if (fds[1].revents & POLLIN) {
            int n = recv(sock, buf, sizeof(buf) - 1, 0);
            if (n <= 0) {
                printf("\n[CHAT] Peer disconnected.\n");
                break;
            }
            buf[n] = '\0';
            printf("[PEER] %s", buf);
            fflush(stdout);
        }
    }
#endif
}

static void on_keepalive_state(tcppunch_context_t* ctx, bool alive,
                               const tcppunch_endpoint_t* obs_ep, void* user_data) {
    tool_context_t* tc = (tool_context_t*)user_data;
    tcppunch_af_t af = tcppunch_context_get_af(ctx);
    const char* af_str = (af == TCPPUNCH_AF_INET6) ? "IPv6" : "IPv4";

    if (alive && obs_ep) {
        printf("\n======================================================\n");
        printf("[NTRS-%s] Connected & Keepalive Established!\n", af_str);
        printf("         [OBSERVED PUBLIC] %s:%u (%s)\n",
               obs_ep->ip, obs_ep->port, obs_ep->family == TCPPUNCH_AF_INET6 ? "IPv6" : "IPv4");
        printf("======================================================\n");

        if (tc->is_probe) {
            uint64_t rtt = tcppunch_time_ms() - tc->start_time_ms;
            printf("[PROBE-%s] NTRS round-trip latency : %llu ms\n", af_str, (unsigned long long)rtt);
            printf("[PROBE-%s] NAT mapping diagnostics:\n", af_str);
            if (tc->local_port > 0) {
                if (obs_ep->port == tc->local_port) {
                    printf("         -> Port Preserved (Cone NAT / FullCone or Restricted Cone)\n");
                } else {
                    printf("         -> Port Translated (%u -> %u, likely Symmetric or Random Mapping)\n",
                           tc->local_port, obs_ep->port);
                }
            }
            tc->probes_finished++;
            if (tc->probes_finished >= tc->contexts_active) {
                printf("[PROBE] All diagnostics complete. Exiting.\n\n");
                tc->done = true;
                event_base_loopbreak(tc->base);
            }
            return;
        }

        if (tc->is_caller && !tc->done && tc->winner_sock == TCP_INVALID_SOCKET) {
            bool* started = (af == TCPPUNCH_AF_INET6) ? &tc->caller_started_v6 : &tc->caller_started_v4;
            if (*started) {
                return;
            }
            *started = true;
            printf("[CALLER-%s] Initiating punch from '%s' to '%s' (carrying public %s:%u)...\n",
                   af_str, tc->target.local_peer_id, tc->target.target_peer_id,
                   obs_ep->ip, obs_ep->port);
            const tcppunch_target_t* tgt = (af == TCPPUNCH_AF_INET6) ? &tc->target_v6 : &tc->target_v4;
            if (tcppunch_context_connect_peer(ctx, tgt) != 0) {
                fprintf(stderr, "[CALLER-%s] Failed to initiate connect_peer\n", af_str);
                tc->contexts_failed++;
                if (tc->contexts_failed >= tc->contexts_active) {
                    tc->done = true;
                    event_base_loopbreak(tc->base);
                }
            }
        }
    } else {
        printf("[NTRS-%s] Keepalive disconnected or reconnecting...\n", af_str);
    }
}

typedef struct {
    tool_context_t* tc;
    evutil_socket_t sock;
    struct event*   ev;
    struct event*   timer_ev;
    uint64_t        t0;
} tool_echo_ctx_t;

static void tool_echo_cleanup(tool_echo_ctx_t* echo) {
    if (!echo) return;
    if (echo->ev) {
        event_del(echo->ev);
        event_free(echo->ev);
        echo->ev = NULL;
    }
    if (echo->timer_ev) {
        event_del(echo->timer_ev);
        event_free(echo->timer_ev);
        echo->timer_ev = NULL;
    }
    free(echo);
}

static void on_echo_timeout(evutil_socket_t fd, short events, void* arg) {
    (void)fd; (void)events;
    tool_echo_ctx_t* echo = (tool_echo_ctx_t*)arg;
    printf("[DATA] Echo test timed out (5s) waiting for peer response.\n");
    if (echo->ev) event_del(echo->ev);
    if (echo->timer_ev) event_del(echo->timer_ev);
    echo->tc->done = true;
    event_base_loopbreak(echo->tc->base);
}

static void on_echo_caller_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tool_echo_ctx_t* echo = (tool_echo_ctx_t*)arg;
    char buf[256];
    int n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n > 0) {
        buf[n] = '\0';
        uint64_t rtt = tcppunch_time_ms() - echo->t0;
        if (strcmp(buf, "PONG: Data channel verified!") == 0) {
            printf("[DATA] Echo SUCCESS: '%s' (RTT = %llu ms)\n",
                   buf, (unsigned long long)rtt);
        } else {
            printf("[DATA] Echo RECEIVED UNEXPECTED (%d bytes): '%s' (RTT = %llu ms)\n",
                   n, buf, (unsigned long long)rtt);
            printf("[DATA] Hex dump: ");
            for (int i = 0; i < n && i < 64; ++i) printf("%02x ", (unsigned char)buf[i]);
            printf("\n");
        }
    } else {
        printf("[DATA] Peer closed connection during echo (recv=%d, errno=%d: %s).\n",
               n, errno, strerror(errno));
    }
    if (echo->ev) event_del(echo->ev);
    if (echo->timer_ev) event_del(echo->timer_ev);
    echo->tc->done = true;
    event_base_loopbreak(echo->tc->base);
}

static void on_echo_callee_readable(evutil_socket_t fd, short events, void* arg) {
    (void)events;
    tool_echo_ctx_t* echo = (tool_echo_ctx_t*)arg;
    char buf[256];
    int n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n > 0) {
        buf[n] = '\0';
        if (strcmp(buf, "PING: P2P Hole Punching Data Channel Test") == 0) {
            printf("[DATA] Received ping from caller: '%s'\n", buf);
        } else {
            printf("[DATA] Received unexpected payload (%d bytes): '%s'\n", n, buf);
            printf("[DATA] Hex dump: ");
            for (int i = 0; i < n && i < 64; ++i) printf("%02x ", (unsigned char)buf[i]);
            printf("\n");
        }
        const char reply[] = "PONG: Data channel verified!";
        send(fd, reply, (int)strlen(reply), 0);
    } else {
        printf("[DATA] Caller closed connection before ping (recv=%d, errno=%d: %s).\n",
               n, errno, strerror(errno));
    }
    if (echo->ev) event_del(echo->ev);
    if (echo->timer_ev) event_del(echo->timer_ev);
    echo->tc->done = true;
    event_base_loopbreak(echo->tc->base);
}

static void on_connected(tcppunch_context_t* ctx, tcppunch_status_t status,
                         const char* peer_id, evutil_socket_t sock,
                         tcppunch_role_t role, void* user_data) {
    tool_context_t* tc = (tool_context_t*)user_data;
    tcppunch_af_t af = tcppunch_context_get_af(ctx);
    const char* af_str = (af == TCPPUNCH_AF_INET6) ? "IPv6" : "IPv4";

    if (tc->done || tc->winner_sock != TCP_INVALID_SOCKET) {
        if (sock != TCP_INVALID_SOCKET) {
            printf("[UPPER RACING] %s finished handshake after race won, closing redundant socket (fd=%d)\n",
                   af_str, (int)sock);
            evutil_closesocket(sock);
        }
        return;
    }

    if (status != TCPPUNCH_STATUS_OK) {
        printf("[PUNCH-%s] Connection attempt ended with status: %d\n", af_str, (int)status);
        tc->contexts_failed++;
        if (tc->contexts_failed >= tc->contexts_active && tc->winner_sock == TCP_INVALID_SOCKET) {
            printf("[PUNCH] All address family connection attempts failed!\n");
            tc->done = true;
            event_base_loopbreak(tc->base);
        }
        return;
    }

    if (tc->winner_sock != TCP_INVALID_SOCKET) {
        /* 上层赛马已有获胜者，关闭多余的迟到连接 */
        printf("[UPPER RACING] %s finished handshake after race won, closing redundant socket (fd=%d)\n",
               af_str, (int)sock);
        evutil_closesocket(sock);
        return;
    }

    /* 胜出当前赛马！ */
    tc->winner_sock = sock;
    tc->winner_af = af;

    const char* role_str = (role == TCPPUNCH_ROLE_DIRECT) ? "DIRECT" :
                           (role == TCPPUNCH_ROLE_SIMULTANEOUS) ? "SIMULTANEOUS_OPEN" : "PASSIVE_ACCEPTED";

    tcppunch_endpoint_t loc_ep = {0}, rem_ep = {0};
    struct sockaddr_storage loc_sa, rem_sa;
    socklen_t loc_len = sizeof(loc_sa), rem_len = sizeof(rem_sa);
    if (getsockname(sock, (struct sockaddr*)&loc_sa, &loc_len) == 0) {
        tcppunch_sockaddr_to_endpoint((struct sockaddr*)&loc_sa, loc_len, &loc_ep);
    }
    if (getpeername(sock, (struct sockaddr*)&rem_sa, &rem_len) == 0) {
        tcppunch_sockaddr_to_endpoint((struct sockaddr*)&rem_sa, rem_len, &rem_ep);
    }

    printf("\n[PUNCH-%s] ======================================================\n", af_str);
    printf("[PUNCH-%s] SUCCESS: Hole punched towards '%s'!\n", af_str, peer_id);
    printf("[PUNCH-%s] Winner socket: fd=%d (Local: %s:%u <-> Remote: %s:%u)\n",
           af_str, (int)sock, loc_ep.ip, loc_ep.port, rem_ep.ip, rem_ep.port);
    printf("[PUNCH-%s] Winner role  : %s\n", af_str, role_str);
    printf("[PUNCH-%s] ======================================================\n\n", af_str);
    printf("\n======================================================\n");
    if (tc->contexts_active > 1) {
        printf("[UPPER RACING] >>> RACE WINNER: %s completed handshake first! <<<\n", af_str);
    }
    printf("[PUNCH] SUCCESS! Established connection with '%s' via %s!\n", peer_id, af_str);
    printf("       [ROLE]     %s\n", role_str);
    print_socket_endpoints(sock);
    printf("======================================================\n");

    /* 取消另一个未完成 Context 的探测以省资源 */
    if (af == TCPPUNCH_AF_INET && tc->ctx_v6) {
        tcppunch_context_cancel(tc->ctx_v6);
    } else if (af == TCPPUNCH_AF_INET6 && tc->ctx_v4) {
        tcppunch_context_cancel(tc->ctx_v4);
    }

    if (tc->work_mode == TOOL_MODE_BENCH || tc->work_mode == TOOL_MODE_INTERACTIVE) {
        /* Bench & interactive modes run after event loop breaks */
        tc->done = true;
        event_base_loopbreak(tc->base);
        return;
    }

    /* Default Echo / Ping-Pong Test via non-blocking libevent */
    tool_echo_ctx_t* echo = (tool_echo_ctx_t*)calloc(1, sizeof(*echo));
    if (!echo) {
        tc->done = true;
        event_base_loopbreak(tc->base);
        return;
    }
    echo->tc = tc;
    tc->echo_ctx = echo;
    echo->sock = sock;
    echo->t0 = tcppunch_time_ms();

    echo->timer_ev = evtimer_new(tc->base, on_echo_timeout, echo);
    struct timeval tv = {5, 0};
    evtimer_add(echo->timer_ev, &tv);

    if (tc->is_caller) {
        const char* msg = tc->custom_msg ? tc->custom_msg : "PING: TCP Hole Punching Link OK";
        send(sock, msg, (int)strlen(msg), 0);
        printf("[DATA] Sent to peer: '%s'\n", msg);
        echo->ev = event_new(tc->base, sock, EV_READ, on_echo_caller_readable, echo);
    } else {
        echo->ev = event_new(tc->base, sock, EV_READ, on_echo_callee_readable, echo);
    }
    if (echo->ev) {
        event_add(echo->ev, NULL);
    }
}

static void print_usage(const char* prog) {
    printf("libtcppunch - Cross-Platform TCP P2P Punching Tool\n\n");
    printf("Usage:\n");
    printf("  1. Probe mode (Test NTRS connectivity & show mapped public IP:port):\n");
    printf("     %s probe <local_peer_id> <ntrs_host> [options]\n\n", prog);
    printf("  2. Listen mode (Callee / Receiver):\n");
    printf("     %s listen <local_peer_id> <ntrs_host> [options]\n\n", prog);
    printf("  3. Connect mode (Caller / Initiator):\n");
    printf("     %s connect <local_peer_id> <target_peer_id> <ntrs_host> [options]\n\n", prog);
    printf("Common Options:\n");
    printf("  -s, --server-port <port>   NTRS server port (default: 7802)\n");
    printf("  -p, --port <port>          Local bind port (default: 0 for auto)\n");
    printf("  -I, --interface <ifname>   Bind to specific network interface (e.g. eth0, wlan0)\n");
    printf("  -B, --bind-ip <ip>         Bind to specific local IP address (auto-detects IPv4 or IPv6)\n");
    printf("  --bind-ip-v4 <ip>          Bind to specific local IPv4 address\n");
    printf("  --bind-ip-v6 <ip>          Bind to specific local IPv6 address\n");
    printf("  -t, --timeout <ms>         Punching timeout in ms (default: 10000)\n");
    printf("  -4, --ipv4-only            Use IPv4 context only\n");
    printf("  -6, --ipv6-only            Use IPv6 context only\n");
    printf("                             (Default: Run both IPv4 and IPv6 contexts and race them at upper layer)\n");
    printf("  -n, --nat <type>           Report NAT class (1..8 or name, e.g. full_cone, port_restricted, symmetric)\n");
    printf("  -u, --upnp <ip:port>       Report UPnP public port mapping\n");
    printf("  -i, --interactive          Interactive bidirectional chat mode\n");
    printf("  -b, --bench <MB>           Bandwidth throughput benchmark mode (e.g. -b 10)\n");
    printf("  -m, --message <text>       Custom payload string to send\n");
    printf("  -h, --help                 Display this help information\n\n");
    printf("Examples:\n");
    printf("  # 1. Test IPv4 NAT traversal only:\n");
    printf("  %s connect node_a node_b 1.2.3.4 -4\n\n", prog);
    printf("  # 2. Dual-stack upper layer racing:\n");
    printf("  %s connect node_a node_b 1.2.3.4\n\n", prog);
    printf("  # 3. Interactive chat:\n");
    printf("  %s connect node_a node_b 1.2.3.4 -i\n", prog);
}

static const char* tcppunch_nat_class_name(tcppunch_nat_class_t nat_class) {
    switch (nat_class) {
    case TCPPUNCH_NAT_UNKNOWN:                   return "unknown";
    case TCPPUNCH_NAT_OPEN_PUBLIC:               return "open_public";
    case TCPPUNCH_NAT_OPEN_PUBLIC_WITH_FIREWALL: return "open_public_with_firewall";
    case TCPPUNCH_NAT_FULL_CONE:                 return "full_cone";
    case TCPPUNCH_NAT_IP_RESTRICTED:             return "ip_restricted";
    case TCPPUNCH_NAT_PORT_RESTRICTED:           return "port_restricted";
    case TCPPUNCH_NAT_SYMMETRIC:                 return "symmetric";
    case TCPPUNCH_NAT_SYMMETRIC_MULTI_LINE:      return "symmetric_multi_line";
    case TCPPUNCH_NAT_UDP_BLOCKED:               return "udp_blocked";
    default:                                     return "invalid";
    }
}

static bool resolve_host_to_ip(const char* host, bool prefer_v6, char* out_ip, size_t out_len) {
    if (!host || !out_ip || out_len == 0) return false;
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1 || inet_pton(AF_INET6, host, &a6) == 1) {
        strncpy(out_ip, host, out_len - 1);
        out_ip[out_len - 1] = '\0';
        return true;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = prefer_v6 ? AF_INET6 : AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) {
        hints.ai_family = AF_UNSPEC;
        if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return false;
    }
    if (res->ai_family == AF_INET) {
        inet_ntop(AF_INET, &((struct sockaddr_in*)res->ai_addr)->sin_addr, out_ip, (socklen_t)out_len);
    } else if (res->ai_family == AF_INET6) {
        inet_ntop(AF_INET6, &((struct sockaddr_in6*)res->ai_addr)->sin6_addr, out_ip, (socklen_t)out_len);
    }
    freeaddrinfo(res);
    return true;
}

static void tool_log(tcppunch_log_level_t level, const char* message, void* user_data) {
    (void)level;
    (void)user_data;
    fputs(message, stderr);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char* mode = argv[1];
    if (strcmp(mode, "-h") == 0 || strcmp(mode, "--help") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    bool is_probe = (strcmp(mode, "probe") == 0);
    bool is_listen = (strcmp(mode, "listen") == 0);
    bool is_connect = (strcmp(mode, "connect") == 0);

    if (!is_probe && !is_listen && !is_connect) {
        print_usage(argv[0]);
        return 1;
    }

    int required_args = is_connect ? 5 : 4;
    if (argc < required_args) {
        print_usage(argv[0]);
        return 1;
    }

    const char* local_id = argv[2];
    const char* target_id = is_connect ? argv[3] : NULL;
    const char* ntrs_host = is_connect ? argv[4] : argv[3];

    uint16_t ntrs_port = 7802;
    uint16_t local_port = 0;
    uint32_t timeout_ms = 10000;
    bool use_v4 = true;
    bool use_v6 = true;
    tool_work_mode_t work_mode = TOOL_MODE_ECHO;
    uint32_t bench_mb = 10;
    const char* custom_msg = NULL;
    tcppunch_nat_class_t nat_class = TCPPUNCH_NAT_UNKNOWN;
    const char* upnp_str = NULL;
    const char* ifname = NULL;
    const char* bind_ip_v4 = NULL;
    const char* bind_ip_v6 = NULL;

    int opt_idx = is_connect ? 5 : 4;
    while (opt_idx < argc) {
        if ((strcmp(argv[opt_idx], "-s") == 0 || strcmp(argv[opt_idx], "--server-port") == 0) && opt_idx + 1 < argc) {
            ntrs_port = (uint16_t)atoi(argv[++opt_idx]);
        } else if ((strcmp(argv[opt_idx], "-p") == 0 || strcmp(argv[opt_idx], "--port") == 0) && opt_idx + 1 < argc) {
            local_port = (uint16_t)atoi(argv[++opt_idx]);
        } else if ((strcmp(argv[opt_idx], "-I") == 0 || strcmp(argv[opt_idx], "--interface") == 0) && opt_idx + 1 < argc) {
            ifname = argv[++opt_idx];
        } else if ((strcmp(argv[opt_idx], "-B") == 0 || strcmp(argv[opt_idx], "--bind") == 0 || strcmp(argv[opt_idx], "--bind-ip") == 0) && opt_idx + 1 < argc) {
            const char* ip = argv[++opt_idx];
            if (strchr(ip, ':')) {
                bind_ip_v6 = ip;
            } else {
                bind_ip_v4 = ip;
            }
        } else if (strcmp(argv[opt_idx], "--bind-ip-v4") == 0 && opt_idx + 1 < argc) {
            bind_ip_v4 = argv[++opt_idx];
        } else if (strcmp(argv[opt_idx], "--bind-ip-v6") == 0 && opt_idx + 1 < argc) {
            bind_ip_v6 = argv[++opt_idx];
        } else if ((strcmp(argv[opt_idx], "-t") == 0 || strcmp(argv[opt_idx], "--timeout") == 0) && opt_idx + 1 < argc) {
            timeout_ms = (uint32_t)atoi(argv[++opt_idx]);
        } else if ((strcmp(argv[opt_idx], "-n") == 0 || strcmp(argv[opt_idx], "--nat") == 0) && opt_idx + 1 < argc) {
            const char* n = argv[++opt_idx];
            if (strcmp(n, "0") == 0 || strcmp(n, "unknown") == 0) nat_class = TCPPUNCH_NAT_UNKNOWN;
            else if (strcmp(n, "1") == 0 || strcmp(n, "open") == 0 || strcmp(n, "open_public") == 0 || strcmp(n, "public") == 0) nat_class = TCPPUNCH_NAT_OPEN_PUBLIC;
            else if (strcmp(n, "2") == 0 || strcmp(n, "open_public_with_firewall") == 0 || strcmp(n, "open_firewall") == 0) nat_class = TCPPUNCH_NAT_OPEN_PUBLIC_WITH_FIREWALL;
            else if (strcmp(n, "3") == 0 || strcmp(n, "cone") == 0 || strcmp(n, "full_cone") == 0 || strcmp(n, "fullcone") == 0) nat_class = TCPPUNCH_NAT_FULL_CONE;
            else if (strcmp(n, "4") == 0 || strcmp(n, "ip_restricted") == 0 || strcmp(n, "ip-restricted") == 0) nat_class = TCPPUNCH_NAT_IP_RESTRICTED;
            else if (strcmp(n, "5") == 0 || strcmp(n, "port_restricted") == 0 || strcmp(n, "port-restricted") == 0 || strcmp(n, "restricted") == 0) nat_class = TCPPUNCH_NAT_PORT_RESTRICTED;
            else if (strcmp(n, "6") == 0 || strcmp(n, "symmetric") == 0) nat_class = TCPPUNCH_NAT_SYMMETRIC;
            else if (strcmp(n, "7") == 0 || strcmp(n, "symmetric_multi_line") == 0 || strcmp(n, "multiline") == 0) nat_class = TCPPUNCH_NAT_SYMMETRIC_MULTI_LINE;
            else if (strcmp(n, "8") == 0 || strcmp(n, "udp_blocked") == 0 || strcmp(n, "blocked") == 0) nat_class = TCPPUNCH_NAT_UDP_BLOCKED;
            else nat_class = (tcppunch_nat_class_t)atoi(n);
        } else if ((strcmp(argv[opt_idx], "-u") == 0 || strcmp(argv[opt_idx], "--upnp") == 0) && opt_idx + 1 < argc) {
            upnp_str = argv[++opt_idx];
        } else if (strcmp(argv[opt_idx], "-4") == 0 || strcmp(argv[opt_idx], "--ipv4-only") == 0) {
            use_v4 = true;
            use_v6 = false;
        } else if (strcmp(argv[opt_idx], "-6") == 0 || strcmp(argv[opt_idx], "--ipv6-only") == 0) {
            use_v4 = false;
            use_v6 = true;
        } else if (strcmp(argv[opt_idx], "-i") == 0 || strcmp(argv[opt_idx], "--interactive") == 0) {
            work_mode = TOOL_MODE_INTERACTIVE;
        } else if ((strcmp(argv[opt_idx], "-b") == 0 || strcmp(argv[opt_idx], "--bench") == 0)) {
            work_mode = TOOL_MODE_BENCH;
            if (opt_idx + 1 < argc && argv[opt_idx + 1][0] != '-') {
                bench_mb = (uint32_t)atoi(argv[++opt_idx]);
            }
        } else if ((strcmp(argv[opt_idx], "-m") == 0 || strcmp(argv[opt_idx], "--message") == 0) && opt_idx + 1 < argc) {
            custom_msg = argv[++opt_idx];
        } else if (opt_idx == (is_connect ? 5 : 4) && argv[opt_idx][0] != '-') {
            ntrs_port = (uint16_t)atoi(argv[opt_idx]);
        }
        opt_idx++;
    }

    char ntrs_ip_v4[64] = {0};
    char ntrs_ip_v6[64] = {0};
    if (use_v4) {
        if (!resolve_host_to_ip(ntrs_host, false, ntrs_ip_v4, sizeof(ntrs_ip_v4))) {
            fprintf(stderr, "Error: Could not resolve '%s' to an IPv4 address\n", ntrs_host);
            use_v4 = false;
        }
    }
    if (use_v6) {
        if (!resolve_host_to_ip(ntrs_host, true, ntrs_ip_v6, sizeof(ntrs_ip_v6))) {
            fprintf(stderr, "Error: Could not resolve '%s' to an IPv6 address\n", ntrs_host);
            use_v6 = false;
        }
    }

    if (!use_v4 && !use_v6) {
        fprintf(stderr, "Error: Failed to resolve NTRS server host for any enabled address family\n");
        return 1;
    }

    struct event_base* base = event_base_new();
    if (!base) {
        fprintf(stderr, "Failed to create libevent base\n");
        return 1;
    }

    tool_context_t tc;
    memset(&tc, 0, sizeof(tc));
    tc.base = base;
    tc.done = false;
    tc.work_mode = work_mode;
    tc.bench_mb = bench_mb > 0 ? bench_mb : 10;
    tc.custom_msg = custom_msg;
    tc.is_caller = is_connect;
    tc.is_probe = is_probe;
    tc.local_port = local_port;
    tc.start_time_ms = tcppunch_time_ms();
    tc.winner_sock = TCP_INVALID_SOCKET;
    tc.winner_af = TCPPUNCH_AF_UNSPEC;
    tc.probes_finished = 0;
    tc.contexts_active = 0;
    tc.contexts_failed = 0;

    if (is_connect) {
        tcppunch_target_t target = TCPPUNCH_TARGET_INIT;
        target.local_peer_id  = local_id;
        target.target_peer_id = target_id;
        target.ntrs_port      = ntrs_port;
        target.local_port     = local_port;
        target.timeout_ms     = timeout_ms;
        target.bind_interface = ifname;
        tc.target = target;

        tc.target_v4 = target;
        tc.target_v4.ntrs_host = ntrs_ip_v4;
        tc.target_v4.bind_ip   = bind_ip_v4;

        tc.target_v6 = target;
        tc.target_v6.ntrs_host = ntrs_ip_v6;
        tc.target_v6.bind_ip   = bind_ip_v6;
    }

    tcppunch_callbacks_t cbs = {
        .on_keepalive_state = on_keepalive_state,
        .on_connected       = on_connected,
        .user_data          = &tc
    };

    if (use_v4) {
        tc.ctx_v4 = tcppunch_context_create(base, TCPPUNCH_AF_INET, &cbs);
        if (tc.ctx_v4) {
            tcppunch_context_set_log_callback(tc.ctx_v4, tool_log, NULL);
            tcppunch_context_set_log_level(tc.ctx_v4, TCPPUNCH_LOG_INFO);
            tc.contexts_active++;
        } else {
            fprintf(stderr, "[WARN] Failed to create IPv4 context\n");
        }
    }

    if (use_v6) {
        tc.ctx_v6 = tcppunch_context_create(base, TCPPUNCH_AF_INET6, &cbs);
        if (tc.ctx_v6) {
            tcppunch_context_set_log_callback(tc.ctx_v6, tool_log, NULL);
            tcppunch_context_set_log_level(tc.ctx_v6, TCPPUNCH_LOG_INFO);
            tc.contexts_active++;
        } else {
            fprintf(stderr, "[WARN] Failed to create IPv6 context\n");
        }
    }

    if (tc.contexts_active == 0) {
        fprintf(stderr, "Error: No valid context created\n");
        event_base_free(base);
        return 1;
    }

    if (use_v4 && !use_v6) {
        printf("[MODE] Decoupled Context: IPv4-ONLY (-4 enforced, NTRS IP: %s)\n", ntrs_ip_v4);
    } else if (!use_v4 && use_v6) {
        printf("[MODE] Decoupled Context: IPv6-ONLY (-6 enforced, NTRS IP: %s)\n", ntrs_ip_v6);
    } else {
        printf("[MODE] Decoupled Context: Dual-Stack Upper-Layer Racing (v4: %s, v6: %s)\n",
               ntrs_ip_v4, ntrs_ip_v6);
    }

    /* 配置绑定网卡与本地 IP */
    if (ifname) {
        if (tc.ctx_v4) tcppunch_context_set_bind_interface(tc.ctx_v4, ifname);
        if (tc.ctx_v6) tcppunch_context_set_bind_interface(tc.ctx_v6, ifname);
        printf("[CONFIG] Bound to network interface: %s\n", ifname);
    }
    if (bind_ip_v4 && tc.ctx_v4) {
        tcppunch_context_set_bind_ip(tc.ctx_v4, bind_ip_v4);
        printf("[CONFIG] IPv4 bound to local IP: %s\n", bind_ip_v4);
    }
    if (bind_ip_v6 && tc.ctx_v6) {
        tcppunch_context_set_bind_ip(tc.ctx_v6, bind_ip_v6);
        printf("[CONFIG] IPv6 bound to local IP: %s\n", bind_ip_v6);
    }

    /* 配置 NAT 分类与 UPnP 映射 */
    if (nat_class != TCPPUNCH_NAT_UNKNOWN) {
        if (tc.ctx_v4) tcppunch_context_set_nat_class(tc.ctx_v4, nat_class);
        if (tc.ctx_v6) tcppunch_context_set_nat_class(tc.ctx_v6, nat_class);
        printf("[CONFIG] NAT classification set to: %d (%s, direct_accessible=%s)\n",
               (int)nat_class, tcppunch_nat_class_name(nat_class),
               tcppunch_nat_is_direct(nat_class) ? "YES" : "NO");
    }

    if (upnp_str) {
        char ip[64] = {0};
        int p = 0;
        if (sscanf(upnp_str, "%63[^:]:%d", ip, &p) == 2 && p > 0) {
            tcppunch_upnp_mapping_t m;
            memset(&m, 0, sizeof(m));
            m.public_endpoint.family = strchr(ip, ':') ? TCPPUNCH_AF_INET6 : TCPPUNCH_AF_INET;
            strncpy(m.public_endpoint.ip, ip, sizeof(m.public_endpoint.ip) - 1);
            m.public_endpoint.port = (uint16_t)p;

            if (m.public_endpoint.family == TCPPUNCH_AF_INET && tc.ctx_v4) {
                tcppunch_context_set_upnp_mappings(tc.ctx_v4, &m, 1);
            } else if (m.public_endpoint.family == TCPPUNCH_AF_INET6 && tc.ctx_v6) {
                tcppunch_context_set_upnp_mappings(tc.ctx_v6, &m, 1);
            }
            printf("[CONFIG] UPnP public mapping set to: %s:%d\n", ip, p);
        }
    }

    /* 启动每个已初始化的 Context */
    tcppunch_listen_options_t opt_v4 = TCPPUNCH_LISTEN_OPTIONS_INIT;
    opt_v4.local_peer_id = local_id;
    opt_v4.ntrs_host = ntrs_ip_v4;
    opt_v4.ntrs_port = ntrs_port;
    opt_v4.listen_port = local_port;
    opt_v4.keepalive_interval_ms = 15000;
    opt_v4.bind_interface = ifname;
    opt_v4.bind_ip = bind_ip_v4;

    tcppunch_listen_options_t opt_v6 = TCPPUNCH_LISTEN_OPTIONS_INIT;
    opt_v6.local_peer_id = local_id;
    opt_v6.ntrs_host = ntrs_ip_v6;
    opt_v6.ntrs_port = ntrs_port;
    opt_v6.listen_port = local_port;
    opt_v6.keepalive_interval_ms = 15000;
    opt_v6.bind_interface = ifname;
    opt_v6.bind_ip = bind_ip_v6;

    if (tc.ctx_v4) {
        if (tcppunch_context_listen(tc.ctx_v4, &opt_v4) != 0) {
            fprintf(stderr, "[WARN] Failed to start IPv4 listen/keepalive towards %s:%u\n", ntrs_ip_v4, ntrs_port);
        }
    }
    if (tc.ctx_v6) {
        if (tcppunch_context_listen(tc.ctx_v6, &opt_v6) != 0) {
            fprintf(stderr, "[WARN] Failed to start IPv6 listen/keepalive towards %s:%u\n", ntrs_ip_v6, ntrs_port);
        }
    }

    if (is_probe) {
        printf("[PROBE] Running probe towards NTRS %s:%u as '%s'...\n", ntrs_host, ntrs_port, local_id);
    } else if (is_listen) {
        printf("[CALLEE] Listening as '%s', connected to NTRS %s:%u...\n", local_id, ntrs_host, ntrs_port);
    } else {
        printf("[CALLER] Connecting to NTRS %s:%u to register '%s'...\n", ntrs_host, ntrs_port, local_id);
    }

    event_base_dispatch(base);

    if (tc.echo_ctx) {
        tool_echo_cleanup((tool_echo_ctx_t*)tc.echo_ctx);
        tc.echo_ctx = NULL;
    }

    if (tc.winner_sock != TCP_INVALID_SOCKET) {
        if (tc.work_mode == TOOL_MODE_BENCH) {
            run_bench_mode(tc.winner_sock, &tc);
        } else if (tc.work_mode == TOOL_MODE_INTERACTIVE) {
            run_interactive_mode(tc.winner_sock);
        }
        evutil_closesocket(tc.winner_sock);
        tc.winner_sock = TCP_INVALID_SOCKET;
    }

    if (tc.ctx_v4) tcppunch_context_destroy(tc.ctx_v4);
    if (tc.ctx_v6) tcppunch_context_destroy(tc.ctx_v6);
    event_base_free(base);
    return 0;
}
