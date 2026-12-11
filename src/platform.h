#ifndef TCPPUNCH_PLATFORM_H
#define TCPPUNCH_PLATFORM_H

/* Platform Detection */
#if defined(_WIN32) || defined(_WIN64)
    #define TCPPUNCH_OS_WINDOWS 1
#elif defined(__ANDROID__)
    #define TCPPUNCH_OS_ANDROID 1
    #define TCPPUNCH_OS_POSIX 1
#elif defined(__OHOS__) || defined(__OpenHarmony__)
    #define TCPPUNCH_OS_HARMONYOS 1
    #define TCPPUNCH_OS_POSIX 1
#elif defined(__APPLE__)
    #include <TargetConditionals.h>
    #if TARGET_OS_IPHONE || TARGET_OS_SIMULATOR
        #define TCPPUNCH_OS_IOS 1
    #else
        #define TCPPUNCH_OS_MACOS 1
    #endif
    #define TCPPUNCH_OS_POSIX 1
#elif defined(__linux__)
    #define TCPPUNCH_OS_LINUX 1
    #define TCPPUNCH_OS_POSIX 1
#elif defined(__unix__) || defined(_XOPEN_SOURCE) || defined(_POSIX_C_SOURCE)
    #define TCPPUNCH_OS_POSIX 1
#else
    #define TCPPUNCH_OS_UNKNOWN 1
#endif

/* Standard C headers */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Networking headers */
#if defined(TCPPUNCH_OS_WINDOWS)
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <windows.h>
    #include <io.h>

    typedef SOCKET tcp_socket_t;
    #define TCP_INVALID_SOCKET INVALID_SOCKET
    #define tcp_close_socket(s) closesocket(s)
#else
    #include <sys/types.h>
    #include <sys/socket.h>
    #include <sys/time.h>
    #include <sys/ioctl.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <fcntl.h>
    #include <errno.h>
    #include <poll.h>

    typedef int tcp_socket_t;
    #define TCP_INVALID_SOCKET (-1)
    #define tcp_close_socket(s) close(s)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Cross-platform socket helpers */
int tcppunch_socket_set_nonblocking(tcp_socket_t sock, bool nonblocking);
int tcppunch_socket_set_reuse(tcp_socket_t sock);
int tcppunch_socket_get_error(tcp_socket_t sock);
int tcppunch_socket_get_lasterror(void);
bool tcppunch_socket_is_wouldblock(int err);
bool tcppunch_socket_is_inprogress(int err);
bool tcppunch_socket_is_connrefused(int err);

/* Millisecond sleep and monotonic clock */
void tcppunch_sleep_ms(uint32_t ms);
uint64_t tcppunch_time_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_PLATFORM_H */
