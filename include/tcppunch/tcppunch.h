#ifndef TCPPUNCH_H
#define TCPPUNCH_H

#include <event2/event.h>
#include <event2/util.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "export.h"

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(_WIN64)
    #define TCPPUNCH_INVALID_SOCKET ((evutil_socket_t)(~0))
#else
    #define TCPPUNCH_INVALID_SOCKET ((evutil_socket_t)-1)
#endif

typedef struct tcppunch_context_s tcppunch_context_t;

/** Per-context logging. The callback receives one NUL-terminated message valid only
 * during the call. This API is not thread-safe: all calls and callbacks must
 * run serially on the library's event-loop thread. Keep user_data alive until
 * the callback is removed and all calls have returned. A NULL callback disables
 * output (default). Do not destroy library objects from a log callback. */
typedef enum {
    TCPPUNCH_LOG_DEBUG = 0,
    TCPPUNCH_LOG_INFO = 1,
    TCPPUNCH_LOG_WARN = 2,
    TCPPUNCH_LOG_ERROR = 3,
    TCPPUNCH_LOG_OFF = 4
} tcppunch_log_level_t;
typedef void (*tcppunch_log_callback_t)(tcppunch_log_level_t level, const char* message, void* user_data);
TCPPUNCH_API void tcppunch_context_set_log_callback(tcppunch_context_t* ctx, tcppunch_log_callback_t callback, void* user_data);
/** Minimum severity; defaults to INFO. Invalid levels leave the setting unchanged. */
TCPPUNCH_API void tcppunch_context_set_log_level(tcppunch_context_t* ctx, tcppunch_log_level_t level);

/* 地址族 */
typedef enum {
    TCPPUNCH_AF_UNSPEC = 0u,
    TCPPUNCH_AF_INET   = 4u,
    TCPPUNCH_AF_INET6  = 6u
} tcppunch_af_t;

/* NAT 分类枚举（与 utp_nat_class 完全对齐） */
typedef enum {
    TCPPUNCH_NAT_UNKNOWN                   = 0u,  /* 观测不足或未配置 */
    TCPPUNCH_NAT_OPEN_PUBLIC               = 1u,  /* 独立公网 IP */
    TCPPUNCH_NAT_OPEN_PUBLIC_WITH_FIREWALL = 2u,  /* 独立公网 IP 带防火墙 */
    TCPPUNCH_NAT_FULL_CONE                 = 3u,  /* 全锥型 NAT (外部可单向直连) */
    TCPPUNCH_NAT_IP_RESTRICTED             = 4u,  /* IP 受限锥型 */
    TCPPUNCH_NAT_PORT_RESTRICTED           = 5u,  /* 端口受限锥型 */
    TCPPUNCH_NAT_SYMMETRIC                 = 6u,  /* 对称型 NAT */
    TCPPUNCH_NAT_SYMMETRIC_MULTI_LINE      = 7u,  /* 多线路对称型 NAT */
    TCPPUNCH_NAT_UDP_BLOCKED               = 8u   /* UDP 被拦截 */
} tcppunch_nat_class_t;

/**
 * @brief 判断 NAT 类型是否属于外部可单向直达类型 (Open Public / FullCone)
 * 与 utp_nat_class 规范一致：
 * 仅 1 (OPEN_PUBLIC) 与 3 (FULL_CONE) 具备外部单向直连可达性；
 * 2 (OPEN_PUBLIC_WITH_FIREWALL) 存在入站防火墙策略过滤，无法单向直连，必须双向协助打洞。
 */
static inline bool tcppunch_nat_is_direct(tcppunch_nat_class_t nat_class) {
    return (nat_class == TCPPUNCH_NAT_OPEN_PUBLIC ||
            nat_class == TCPPUNCH_NAT_FULL_CONE);
}

/* 双栈端点结构体 */
typedef struct tcppunch_endpoint_s {
    char          ip[64];
    uint16_t      port;
    tcppunch_af_t family;
} tcppunch_endpoint_t;

/* UPnP 映射结构体 */
typedef struct tcppunch_upnp_mapping_s {
    tcppunch_endpoint_t local_endpoint;
    tcppunch_endpoint_t public_endpoint;
} tcppunch_upnp_mapping_t;

/* 混淆 Keyset 结构体 */
#define TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT   16u
#define TCPPUNCH_OBFUSCATION_SEED_SIZE           16u

typedef struct tcppunch_obfuscation_keyset_s {
    uint8_t  seeds[TCPPUNCH_OBFUSCATION_KEYSET_SLOT_COUNT][TCPPUNCH_OBFUSCATION_SEED_SIZE];
    uint64_t epoch;
} tcppunch_obfuscation_keyset_t;

/* 打洞建连状态 */
typedef enum {
    TCPPUNCH_STATUS_OK = 0,
    TCPPUNCH_STATUS_ERR_RESOLVE,       /* NTRS 地址解析失败 */
    TCPPUNCH_STATUS_ERR_QUERY,         /* UDP 查询失败或对端不存在 */
    TCPPUNCH_STATUS_ERR_PEER_OFFLINE,  /* 目标 peer 已离线/心跳超时 */
    TCPPUNCH_STATUS_ERR_TIMEOUT,       /* 建连或打洞总超时 */
    TCPPUNCH_STATUS_ERR_CANCELLED,     /* 主动取消 */
    TCPPUNCH_STATUS_ERR_INTERNAL       /* 套接字内部错误 */
} tcppunch_status_t;

/* 连接成功角色 */
typedef enum {
    TCPPUNCH_ROLE_DIRECT = 0,          /* 直连打通 (IPv6 / UPnP / 公网 / FullCone / 局域网) */
    TCPPUNCH_ROLE_SIMULTANEOUS = 1,    /* 双向同时打开打通 */
    TCPPUNCH_ROLE_PASSIVE = 2          /* 被叫端接受连入 */
} tcppunch_role_t;

/**
 * @brief 打洞完成（或被叫收到连入）的异步回调函数
 * @param sock 打通的套接字描述符，成功时所有权完全移交调用方
 */
typedef void (*tcppunch_on_connected_fn)(
    tcppunch_context_t* ctx,
    tcppunch_status_t   status,
    const char*         peer_id,
    evutil_socket_t     sock,
    tcppunch_role_t     role,
    void*               user_data
);

/**
 * @brief 被叫端 NTRS-TCP 保活状态变迁与公网端点反馈回调
 */
typedef void (*tcppunch_on_keepalive_state_fn)(
    tcppunch_context_t* ctx,
    bool                alive,
    const tcppunch_endpoint_t* observed_endpoint,
    void*               user_data
);

typedef struct tcppunch_callbacks_s {
    tcppunch_on_keepalive_state_fn on_keepalive_state;
    tcppunch_on_connected_fn       on_connected;
    void*                          user_data;
} tcppunch_callbacks_t;

/* 目标连接配置 */
typedef struct tcppunch_target_s {
    const char*   local_peer_id;   /* 选填：本机的 peer-id (如未 listen 则由本字段指定) */
    const char*   target_peer_id;  /* 必填：目标节点的 peer-id (1~128 字节) */
    const char*   ntrs_host;       /* 必填：目标 ntrs-tcp IP 地址 (如 "1.2.3.4" 或 "::1"，不接受域名) */
    uint16_t      ntrs_port;       /* 必填：目标 ntrs-tcp 端口 (默认 7802) */
    uint16_t      local_port;      /* 选填：本地已监听端口 (0 则自动分配并常驻 listen) */
    uint32_t      timeout_ms;      /* 选填：建连总超时时间 (ms)，默认 5000ms */
    int8_t        retries;         /* 选填：重试次数，默认 2 次 */
    void*         user_data;       /* 选填：用户上下文 */
    const char*   bind_interface;  /* 选填：绑定的网卡接口名 (如 "eth0") */
    const char*   bind_ip;         /* 选填：绑定的本地 IP 地址 */
} tcppunch_target_t;

#define TCPPUNCH_TARGET_INIT { NULL, NULL, NULL, 7802u, 0u, 5000u, 2, NULL, NULL, NULL }

/* 被叫端常驻监听配置 */
typedef struct tcppunch_listen_options_s {
    const char*   local_peer_id;         /* 必填：本机的 peer-id */
    const char*   ntrs_host;             /* 必填：自身 ntrs-tcp IP 地址 (如 "1.2.3.4" 或 "::1"，不接受域名) */
    uint16_t      ntrs_port;             /* 必填：自身 ntrs-tcp 端口 (默认 7802) */
    uint16_t      listen_port;           /* 选填：本地监听端口 (0 则系统自动分配) */
    uint32_t      keepalive_interval_ms; /* 选填：保活心跳周期 (ms)，默认 15000ms */
    const char*   bind_interface;        /* 选填：绑定的网卡接口名 (如 "eth0") */
    const char*   bind_ip;               /* 选填：绑定的本地 IP 地址 */
} tcppunch_listen_options_t;

#define TCPPUNCH_LISTEN_OPTIONS_INIT { NULL, NULL, 7802u, 0u, 15000u, NULL, NULL }

/**
 * @brief 1. 创建 Context（绑定指定协议族端口并开启常驻 listen，加载默认混淆种子）
 * @param base libevent 事件循环
 * @param af 地址族：TCPPUNCH_AF_INET (IPv4) 或 TCPPUNCH_AF_INET6 (IPv6)
 * @param cbs 回调集合
 */
TCPPUNCH_API tcppunch_context_t* tcppunch_context_create(
    struct event_base* base,
    tcppunch_af_t af,
    const tcppunch_callbacks_t* cbs
);

/**
 * @brief 获取 Context 绑定的地址族 (TCPPUNCH_AF_INET 或 TCPPUNCH_AF_INET6)
 */
TCPPUNCH_API tcppunch_af_t tcppunch_context_get_af(const tcppunch_context_t* ctx);

/**
 * @brief 获取 Context 本地常驻监听端口
 */
TCPPUNCH_API uint16_t tcppunch_context_get_bind_port(const tcppunch_context_t* ctx);

/**
 * @brief 2. 设置/热更新动态混淆种子表 (从 Tracker 获取后注入)
 */
TCPPUNCH_API int tcppunch_context_set_obfuscation_keyset(
    tcppunch_context_t* ctx,
    const tcppunch_obfuscation_keyset_t* keyset
);

/**
 * @brief 设置 Context 绑定的网卡名称 (如 "eth0")
 * 设置后，本地监听、出站探测以及信令均绑定到该网卡设备与对应 IP
 */
TCPPUNCH_API int tcppunch_context_set_bind_interface(
    tcppunch_context_t* ctx,
    const char* ifname
);

/**
 * @brief 设置 Context 绑定的本地具体 IP 地址
 */
TCPPUNCH_API int tcppunch_context_set_bind_ip(
    tcppunch_context_t* ctx,
    const char* bind_ip
);

/**
 * @brief 获取 Context 绑定的本地 IP 地址
 */
TCPPUNCH_API const char* tcppunch_context_get_bind_ip(const tcppunch_context_t* ctx);

/**
 * @brief 获取 Context 绑定的网卡接口名
 */
TCPPUNCH_API const char* tcppunch_context_get_bind_interface(const tcppunch_context_t* ctx);

/**
 * @brief 3. 设置应用层探测出的本地 NAT 类型
 */
TCPPUNCH_API int tcppunch_context_set_nat_class(
    tcppunch_context_t* ctx,
    tcppunch_nat_class_t nat_class
);

/**
 * @brief 4. 设置应用层通过 UPnP 获取的端口映射
 */
TCPPUNCH_API int tcppunch_context_set_upnp_mappings(
    tcppunch_context_t* ctx,
    const tcppunch_upnp_mapping_t* mappings,
    size_t mapping_count
);

/**
 * @brief 5. 注册本地节点并维持与自身 ntrs-tcp 的保活长连接 (异步非阻塞)
 */
TCPPUNCH_API int tcppunch_context_listen(
    tcppunch_context_t* ctx,
    const tcppunch_listen_options_t* options
);

/**
 * @brief 6. 发起打洞建连（纯异步非阻塞立即返回，结果通过 on_connected 回调报告）
 * 内部流程：自包含 UDP 查询 -> 针对该地址族的候选并发探测 -> 先到先得交付
 */
TCPPUNCH_API int tcppunch_context_connect_peer(
    tcppunch_context_t* ctx,
    const tcppunch_target_t* target
);

/**
 * @brief 7. 取消进行中的异步打洞任务
 */
TCPPUNCH_API void tcppunch_context_cancel(tcppunch_context_t* ctx);

/**
 * @brief 8. 销毁并释放 Context（不关闭已移交给回调的业务 socket）
 */
TCPPUNCH_API void tcppunch_context_destroy(tcppunch_context_t* ctx);

/**
 * @brief 获取本机网卡有效候选地址 (过滤回环地址与 fe80 链路本地 IPv6 地址)
 */
TCPPUNCH_API int tcppunch_gather_local_candidates(
    uint16_t port,
    tcppunch_af_t af,
    tcppunch_endpoint_t* out_candidates,
    uint8_t max_count
);

#ifdef __cplusplus
}
#endif

#endif /* TCPPUNCH_H */
