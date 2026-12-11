#include "socket_util.h"
#include <time.h>
#include <string.h>
#include <stdio.h>

#if defined(TCPPUNCH_OS_POSIX)
#include <signal.h>
#include <net/if.h>
#if !defined(__ANDROID__) || __ANDROID_API__ >= 24
#include <ifaddrs.h>
#endif
#endif


int tcppunch_socket_set_nonblocking(tcp_socket_t sock, bool nonblocking) {
    if (sock == TCP_INVALID_SOCKET) return -1;
#if defined(TCPPUNCH_OS_WINDOWS)
    u_long mode = nonblocking ? 1 : 0;
    return (ioctlsocket(sock, FIONBIO, &mode) == 0) ? 0 : -1;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) return -1;
    flags = nonblocking ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return (fcntl(sock, F_SETFL, flags) == 0) ? 0 : -1;
#endif
}

int tcppunch_socket_set_reuse(tcp_socket_t sock) {
    if (sock == TCP_INVALID_SOCKET) return -1;
#if defined(TCPPUNCH_OS_WINDOWS)
    int opt = 1;
    return setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
#else
    int opt = 1;
    int ret = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#if defined(SO_REUSEPORT)
    if (ret == 0) {
        ret = setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    }
#endif
    return ret;
#endif
}

int tcppunch_socket_get_error(tcp_socket_t sock) {
    if (sock == TCP_INVALID_SOCKET) return -1;
    int error = 0;
    socklen_t len = sizeof(error);
#if defined(TCPPUNCH_OS_WINDOWS)
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&error, &len) != 0) {
        return WSAGetLastError();
    }
#else
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len) != 0) {
        return errno;
    }
#endif
    return error;
}

int tcppunch_socket_get_lasterror(void) {
#if defined(TCPPUNCH_OS_WINDOWS)
    return WSAGetLastError();
#else
    return errno;
#endif
}

bool tcppunch_socket_is_wouldblock(int err) {
#if defined(TCPPUNCH_OS_WINDOWS)
    return (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
    return (err == EWOULDBLOCK || err == EAGAIN || err == EINPROGRESS);
#endif
}

bool tcppunch_socket_is_inprogress(int err) {
#if defined(TCPPUNCH_OS_WINDOWS)
    return (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS);
#else
    return (err == EINPROGRESS);
#endif
}

bool tcppunch_socket_is_connrefused(int err) {
#if defined(TCPPUNCH_OS_WINDOWS)
    return (err == WSAECONNREFUSED || err == WSAENETUNREACH || err == WSAEHOSTUNREACH);
#else
    return (err == ECONNREFUSED || err == ENETUNREACH || err == EHOSTUNREACH);
#endif
}

void tcppunch_sleep_ms(uint32_t ms) {
#if defined(TCPPUNCH_OS_WINDOWS)
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000;
    nanosleep(&ts, NULL);
#endif
}

uint64_t tcppunch_time_ms(void) {
#if defined(TCPPUNCH_OS_WINDOWS)
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((uint64_t)ts.tv_sec * 1000) + ((uint64_t)ts.tv_nsec / 1000000);
#endif
}

int tcppunch_socket_optimize(tcp_socket_t sock) {
    if (sock == TCP_INVALID_SOCKET) return -1;
    int opt = 1;
#if defined(TCPPUNCH_OS_WINDOWS)
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char*)&opt, sizeof(opt));
    setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, (const char*)&opt, sizeof(opt));
#else
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt));
#endif
    return 0;
}

bool tcppunch_is_self_connect(tcp_socket_t sock) {
    struct sockaddr_storage local_addr, peer_addr;
    socklen_t local_len = sizeof(local_addr);
    socklen_t peer_len = sizeof(peer_addr);

    if (getsockname(sock, (struct sockaddr*)&local_addr, &local_len) != 0 ||
        getpeername(sock, (struct sockaddr*)&peer_addr, &peer_len) != 0) {
        return false;
    }

    if (local_addr.ss_family != peer_addr.ss_family) return false;

    if (local_addr.ss_family == AF_INET) {
        struct sockaddr_in* l = (struct sockaddr_in*)&local_addr;
        struct sockaddr_in* p = (struct sockaddr_in*)&peer_addr;
        return (l->sin_port == p->sin_port && l->sin_addr.s_addr == p->sin_addr.s_addr);
    } else if (local_addr.ss_family == AF_INET6) {
        struct sockaddr_in6* l = (struct sockaddr_in6*)&local_addr;
        struct sockaddr_in6* p = (struct sockaddr_in6*)&peer_addr;
        return (l->sin6_port == p->sin6_port &&
                memcmp(&l->sin6_addr, &p->sin6_addr, sizeof(struct in6_addr)) == 0);
    }
    return false;
}

bool tcppunch_is_local_ip(const char* ip) {
    if (!ip || !*ip) return false;
    if (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0 || strcmp(ip, "0.0.0.0") == 0 || strcmp(ip, "::") == 0) {
        return true;
    }
#if defined(TCPPUNCH_OS_POSIX)
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) == 0 && ifaddr) {
        for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr) continue;
            int family = ifa->ifa_addr->sa_family;
            char buf[INET6_ADDRSTRLEN] = {0};
            if (family == AF_INET) {
                struct sockaddr_in* sin = (struct sockaddr_in*)ifa->ifa_addr;
                if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                    if (strcmp(buf, ip) == 0) {
                        freeifaddrs(ifaddr);
                        return true;
                    }
                }
            } else if (family == AF_INET6) {
                struct sockaddr_in6* sin6 = (struct sockaddr_in6*)ifa->ifa_addr;
                if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
                    if (strcmp(buf, ip) == 0) {
                        freeifaddrs(ifaddr);
                        return true;
                    }
                }
            }
        }
        freeifaddrs(ifaddr);
    }
#endif
    return false;
}

int tcppunch_resolve_address(const char* host, uint16_t port, bool is_ipv6,
                             struct sockaddr_storage* out_addr, socklen_t* out_len) {
    if (!host || !out_addr || !out_len) return -1;
    memset(out_addr, 0, sizeof(*out_addr));

    /* libtcppunch 专注打洞传输，不进行阻塞式域名解析，仅接受纯 IP 字符串 */
    if (is_ipv6 || strchr(host, ':')) {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)out_addr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, host, &sin6->sin6_addr) <= 0) {
            return -1;
        }
        *out_len = sizeof(struct sockaddr_in6);
        return 0;
    } else {
        struct sockaddr_in* sin = (struct sockaddr_in*)out_addr;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        if (inet_pton(AF_INET, host, &sin->sin_addr) <= 0) {
            return -1;
        }
        *out_len = sizeof(struct sockaddr_in);
        return 0;
    }
}

int tcppunch_sockaddr_to_endpoint(const struct sockaddr* sa, socklen_t sa_len, tcppunch_endpoint_t* out_ep) {
    (void)sa_len;
    if (!sa || !out_ep) return -1;
    memset(out_ep, 0, sizeof(*out_ep));

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)sa;
        out_ep->family = TCPPUNCH_AF_INET;
        out_ep->port = ntohs(sin->sin_port);
        inet_ntop(AF_INET, &sin->sin_addr, out_ep->ip, sizeof(out_ep->ip));
        return 0;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)sa;
        out_ep->family = TCPPUNCH_AF_INET6;
        out_ep->port = ntohs(sin6->sin6_port);
        inet_ntop(AF_INET6, &sin6->sin6_addr, out_ep->ip, sizeof(out_ep->ip));
        return 0;
    }
    return -1;
}

int tcppunch_endpoint_to_sockaddr(const tcppunch_endpoint_t* ep, struct sockaddr_storage* out_sa, socklen_t* out_len) {
    if (!ep || !out_sa || !out_len) return -1;
    memset(out_sa, 0, sizeof(*out_sa));

    if (ep->family == TCPPUNCH_AF_INET) {
        struct sockaddr_in* sin = (struct sockaddr_in*)out_sa;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(ep->port);
        if (inet_pton(AF_INET, ep->ip, &sin->sin_addr) <= 0) return -1;
        *out_len = sizeof(struct sockaddr_in);
        return 0;
    } else if (ep->family == TCPPUNCH_AF_INET6) {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)out_sa;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(ep->port);
        if (inet_pton(AF_INET6, ep->ip, &sin6->sin6_addr) <= 0) return -1;
        *out_len = sizeof(struct sockaddr_in6);
        return 0;
    }
    return -1;
}

int tcppunch_socket_bind_device(tcp_socket_t sock, const char* ifname) {
    if (sock == TCP_INVALID_SOCKET || !ifname || strlen(ifname) == 0) return 0;
#if defined(SO_BINDTODEVICE)
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name) - 1);
    if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, (const void*)&ifr, sizeof(ifr)) < 0) {
        return -1;
    }
    return 0;
#else
    (void)sock;
    (void)ifname;
    return -1;
#endif
}

int tcppunch_get_interface_ip(const char* ifname, tcppunch_af_t af, char* out_ip, size_t out_len) {
    if (!ifname || !out_ip || out_len == 0) return -1;
#if defined(TCPPUNCH_OS_POSIX) && (!defined(__ANDROID__) || __ANDROID_API__ >= 24)
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return -1;

    int found = -1;
    for (struct ifaddrs* ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || !ifa->ifa_name) continue;
        if (strcmp(ifa->ifa_name, ifname) != 0) continue;

        int family = ifa->ifa_addr->sa_family;
        if (family == AF_INET && (af == TCPPUNCH_AF_INET || af == TCPPUNCH_AF_UNSPEC)) {
            struct sockaddr_in* sin = (struct sockaddr_in*)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, out_ip, (socklen_t)out_len)) {
                found = 0;
                break;
            }
        } else if (family == AF_INET6 && (af == TCPPUNCH_AF_INET6 || af == TCPPUNCH_AF_UNSPEC)) {
            struct sockaddr_in6* sin6 = (struct sockaddr_in6*)ifa->ifa_addr;
            char buf[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
                if (strncmp(buf, "fe80", 4) != 0 || found != 0) {
                    strncpy(out_ip, buf, out_len - 1);
                    out_ip[out_len - 1] = '\0';
                    found = 0;
                    if (strncmp(buf, "fe80", 4) != 0) break;
                }
            }
        }
    }
    freeifaddrs(ifaddr);
    return found;
#else
    return -1;
#endif
}

tcp_socket_t tcppunch_create_bound_socket_ex(const char* bind_ip, const char* ifname, uint16_t bind_port, bool is_ipv6, uint16_t* out_bound_port) {
    int family = is_ipv6 ? AF_INET6 : AF_INET;
    tcp_socket_t sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (sock == TCP_INVALID_SOCKET) {
        return TCP_INVALID_SOCKET;
    }

    tcppunch_socket_set_reuse(sock);
    tcppunch_socket_set_nonblocking(sock, true);
    tcppunch_socket_optimize(sock);

    if (ifname && strlen(ifname) > 0) {
        tcppunch_socket_bind_device(sock, ifname);
    }

    char resolved_ip[64] = {0};
    if ((!bind_ip || strlen(bind_ip) == 0 || strcmp(bind_ip, "0.0.0.0") == 0 || strcmp(bind_ip, "::") == 0) &&
        (ifname && strlen(ifname) > 0)) {
        if (tcppunch_get_interface_ip(ifname, is_ipv6 ? TCPPUNCH_AF_INET6 : TCPPUNCH_AF_INET, resolved_ip, sizeof(resolved_ip)) == 0) {
            bind_ip = resolved_ip;
        }
    }

    struct sockaddr_storage addr;
    memset(&addr, 0, sizeof(addr));

    if (is_ipv6) {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*)&addr;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(bind_port);
        if (bind_ip && strlen(bind_ip) > 0) {
            inet_pton(AF_INET6, bind_ip, &sin6->sin6_addr);
        } else {
            sin6->sin6_addr = in6addr_any;
        }
#if defined(IPV6_V6ONLY)
        int v6only = 1;
        setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&v6only, sizeof(v6only));
#endif
    } else {
        struct sockaddr_in* sin = (struct sockaddr_in*)&addr;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(bind_port);
        if (bind_ip && strlen(bind_ip) > 0) {
            inet_pton(AF_INET, bind_ip, &sin->sin_addr);
        } else {
            sin->sin_addr.s_addr = INADDR_ANY;
        }
    }

    socklen_t addr_len = is_ipv6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (bind(sock, (struct sockaddr*)&addr, addr_len) != 0) {
        tcp_close_socket(sock);
        return TCP_INVALID_SOCKET;
    }

    if (out_bound_port) {
        struct sockaddr_storage actual_addr;
        socklen_t actual_len = sizeof(actual_addr);
        if (getsockname(sock, (struct sockaddr*)&actual_addr, &actual_len) == 0) {
            if (actual_addr.ss_family == AF_INET) {
                *out_bound_port = ntohs(((struct sockaddr_in*)&actual_addr)->sin_port);
            } else if (actual_addr.ss_family == AF_INET6) {
                *out_bound_port = ntohs(((struct sockaddr_in6*)&actual_addr)->sin6_port);
            }
        }
    }

    return sock;
}

tcp_socket_t tcppunch_create_bound_socket(const char* bind_ip, uint16_t bind_port, bool is_ipv6, uint16_t* out_bound_port) {
    return tcppunch_create_bound_socket_ex(bind_ip, NULL, bind_port, is_ipv6, out_bound_port);
}

static bool is_virtual_or_ignored_interface(const char* name) {
    if (!name) return false;
    const char* prefixes[] = {
        "lo", "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "tailscale", "tun", "tap"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0) return true;
    }
    return false;
}

int tcppunch_gather_local_candidates_ex(const char* ifname, uint16_t port, tcppunch_af_t af, tcppunch_endpoint_t* out_candidates, uint8_t max_count) {
    if (!out_candidates || max_count == 0) return 0;
    int count = 0;

#if defined(TCPPUNCH_OS_POSIX) && (!defined(__ANDROID__) || __ANDROID_API__ >= 24)
    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) == 0 && ifaddr) {
        for (struct ifaddrs* ifa = ifaddr; ifa != NULL && count < max_count; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || !ifa->ifa_name) continue;
            if (ifname && strlen(ifname) > 0) {
                if (strcmp(ifa->ifa_name, ifname) != 0) continue;
            } else {
                if (is_virtual_or_ignored_interface(ifa->ifa_name)) continue;
            }

            int family = ifa->ifa_addr->sa_family;
            if (family == AF_INET && (af == TCPPUNCH_AF_INET || af == TCPPUNCH_AF_UNSPEC)) {
                struct sockaddr_in* sin = (struct sockaddr_in*)ifa->ifa_addr;
                char ip_buf[INET_ADDRSTRLEN];
                if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
                    if (strcmp(ip_buf, "127.0.0.1") != 0 && strncmp(ip_buf, "169.254", 7) != 0) {
                        out_candidates[count].family = TCPPUNCH_AF_INET;
                        strncpy(out_candidates[count].ip, ip_buf, sizeof(out_candidates[count].ip) - 1);
                        out_candidates[count].port = port;
                        count++;
                    }
                }
            } else if (family == AF_INET6 && (af == TCPPUNCH_AF_INET6 || af == TCPPUNCH_AF_UNSPEC)) {
                struct sockaddr_in6* sin6 = (struct sockaddr_in6*)ifa->ifa_addr;
                char ip_buf[INET6_ADDRSTRLEN];
                if (inet_ntop(AF_INET6, &sin6->sin6_addr, ip_buf, sizeof(ip_buf))) {
                    /* Only include non-loopback and non-link-local (fe80) IPv6 */
                    if (strcmp(ip_buf, "::1") != 0 && strncmp(ip_buf, "fe80", 4) != 0) {
                        out_candidates[count].family = TCPPUNCH_AF_INET6;
                        strncpy(out_candidates[count].ip, ip_buf, sizeof(out_candidates[count].ip) - 1);
                        out_candidates[count].port = port;
                        count++;
                    }
                }
            }
        }
        freeifaddrs(ifaddr);
    }
#endif

    return count;
}

int tcppunch_gather_local_candidates(uint16_t port, tcppunch_af_t af, tcppunch_endpoint_t* out_candidates, uint8_t max_count) {
    return tcppunch_gather_local_candidates_ex(NULL, port, af, out_candidates, max_count);
}
