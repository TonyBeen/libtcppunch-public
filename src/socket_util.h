#ifndef TCPPUNCH_SOCKET_UTIL_H
#define TCPPUNCH_SOCKET_UTIL_H

#include "platform.h"
#include "protocol.h"
#include "tcppunch/tcppunch.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Create and configure a non-blocking TCP socket bound to a specific local endpoint with reuse enabled */
tcp_socket_t tcppunch_create_bound_socket(const char* bind_ip, uint16_t bind_port, bool is_ipv6, uint16_t* out_bound_port);

/* Create and configure a non-blocking TCP socket bound to a specific local endpoint and interface */
tcp_socket_t tcppunch_create_bound_socket_ex(const char* bind_ip, const char* ifname, uint16_t bind_port, bool is_ipv6, uint16_t* out_bound_port);

/* Bind socket to network interface (via SO_BINDTODEVICE on Linux) */
int tcppunch_socket_bind_device(tcp_socket_t sock, const char* ifname);

/* Resolve interface name to IP address */
int tcppunch_get_interface_ip(const char* ifname, tcppunch_af_t af, char* out_ip, size_t out_len);

/* Setup address structure */
int tcppunch_resolve_address(const char* host, uint16_t port, bool is_ipv6,
                             struct sockaddr_storage* out_addr, socklen_t* out_len);

/* Convert sockaddr to tcppunch_endpoint_t */
int tcppunch_sockaddr_to_endpoint(const struct sockaddr* sa, socklen_t sa_len, tcppunch_endpoint_t* out_ep);

/* Convert tcppunch_endpoint_t to sockaddr */
int tcppunch_endpoint_to_sockaddr(const tcppunch_endpoint_t* ep, struct sockaddr_storage* out_sa, socklen_t* out_len);

/* Check if connection is a self-connect (Linux kernel edge case) */
bool tcppunch_is_self_connect(tcp_socket_t sock);

/* Check if an IP address belongs to any local network interface of this machine */
bool tcppunch_is_local_ip(const char* ip);

/* Set TCP_NODELAY and KeepAlive */
int tcppunch_socket_optimize(tcp_socket_t sock);

/* Gather local network interface candidates filtered by address family (AF_INET or AF_INET6) */
int tcppunch_gather_local_candidates(uint16_t port, tcppunch_af_t af, tcppunch_endpoint_t* out_candidates, uint8_t max_count);

/* Gather local network interface candidates filtered by interface name and address family */
int tcppunch_gather_local_candidates_ex(const char* ifname, uint16_t port, tcppunch_af_t af, tcppunch_endpoint_t* out_candidates, uint8_t max_count);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_SOCKET_UTIL_H */
