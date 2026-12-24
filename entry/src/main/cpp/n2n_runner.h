#ifndef N2N_RUNNER_H
#define N2N_RUNNER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*n2n_ohos_protect_cb)(int fd);
typedef void (*n2n_ohos_log_cb)(int level, const char *msg);
typedef void (*n2n_ohos_state_cb)(const char *state, const char *detail);

typedef struct n2n_ohos_config {
    int tun_fd;
    char community[64];
    char key[128];
    char cipher[16];      /* none / tf / aes / cc20 / speck */
    char supernode[256];
    char supernode2[256]; /* 备用中心节点（可选） */
    char ipv4[64];        /* 例如 192.168.254.10/24 或空 */
    char ipv6[96];        /* 例如 fd00::10/64 或空 */
    char default_gw4[64]; /* 默认 IPv4 网关（可选） */
    char default_gw6[96]; /* 默认 IPv6 网关（可选） */
    char routes[512];     /* 自定义路由表：cidr,gw;cidr,gw */
    char mac[32];         /* 可选固定 MAC */
    int ip_family;        /* 0: 自动, 4: IPv4, 6: IPv6 */
    int local_port;       /* 0: 随机端口 */
    int trace_level;      /* 0: 错误, 1: 警告, 2: 常规, 3: 信息, 4: 调试 */
    int mtu;
    int enable_multicast;
    int enable_compress;
    int enable_routing;
    int header_encryption; /* v2 报头加密 (-H) */
    char token[64];        /* v26 注册认证令牌 (-T) */
    int enable_ws;         /* v26 WebSocket 中继模式 (-w) */
    int enable_gaming;     /* v26 游戏模式主动探测 (-G) */
    int relay_stance;      /* v26 中继姿态 (-Z: 0/1/2/3) */
} n2n_ohos_config_t;

typedef struct n2n_ohos_stats {
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t tx_packets;
    uint64_t rx_packets;
} n2n_ohos_stats_t;

void n2n_ohos_set_callbacks(n2n_ohos_protect_cb protect_cb,
                            n2n_ohos_log_cb log_cb,
                            n2n_ohos_state_cb state_cb);

int n2n_ohos_start(const n2n_ohos_config_t *cfg);
void n2n_ohos_stop(void);
int n2n_ohos_is_running(void);
void n2n_ohos_get_stats(n2n_ohos_stats_t *out_stats);
int n2n_ohos_query_mgmt(char *out_buf, size_t out_size);

/* 供 tuntap_ohos.c 与 n2n6 内部调用 */
int n2n_ohos_get_tun_fd(void);
int n2n_ohos_get_wake_fd(void);
const n2n_ohos_config_t *n2n_ohos_get_config(void);
int n2n_ohos_protect_fd(int fd);
void n2n_ohos_log(int level, const char *msg);
void n2n_ohos_report_state(const char *state, const char *detail);
void n2n_ohos_add_tx(uint64_t bytes);
void n2n_ohos_add_rx(uint64_t bytes);

#ifdef __cplusplus
}
#endif

#endif /* N2N_RUNNER_H */
