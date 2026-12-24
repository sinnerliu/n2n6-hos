#define _POSIX_C_SOURCE 200809L
#include "n2n_runner.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <hilog/log.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#define LOG_DOMAIN 0xFF00
#define LOG_TAG "N2N6_OHOS"

extern volatile int g_edge_running;
extern int traceLevel;
extern int n2n_edge_main(int argc, char *argv[]);

static pthread_mutex_t g_runner_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_edge_thread;
static int g_thread_started = 0;
static int g_is_running = 0;
static int g_wake_pipe[2] = {-1, -1};
static n2n_ohos_config_t g_cfg;
static n2n_ohos_stats_t g_stats;

static n2n_ohos_protect_cb g_protect_cb = NULL;
static n2n_ohos_log_cb g_log_cb = NULL;
static n2n_ohos_state_cb g_state_cb = NULL;

void n2n_ohos_set_callbacks(n2n_ohos_protect_cb protect_cb,
                            n2n_ohos_log_cb log_cb,
                            n2n_ohos_state_cb state_cb) {
    pthread_mutex_lock(&g_runner_lock);
    g_protect_cb = protect_cb;
    g_log_cb = log_cb;
    g_state_cb = state_cb;
    pthread_mutex_unlock(&g_runner_lock);
}

int n2n_ohos_get_tun_fd(void) {
    return g_cfg.tun_fd;
}

int n2n_ohos_get_wake_fd(void) {
    return g_wake_pipe[0];
}

const n2n_ohos_config_t *n2n_ohos_get_config(void) {
    return &g_cfg;
}

int n2n_ohos_protect_fd(int fd) {
    if (fd < 0) {
        return -1;
    }
    n2n_ohos_protect_cb cb = g_protect_cb;
    if (cb) {
        int ok = cb(fd);
        OH_LOG_INFO(LOG_APP, "protect fd=%{public}d result=%{public}d", fd, ok);
        return ok ? 0 : -1;
    }
    return 0;
}

void n2n_ohos_log(int level, const char *msg) {
    if (!msg) {
        return;
    }
    if (level <= 0) {
        OH_LOG_ERROR(LOG_APP, "%{public}s", msg);
    } else if (level == 1) {
        OH_LOG_WARN(LOG_APP, "%{public}s", msg);
    } else {
        OH_LOG_INFO(LOG_APP, "%{public}s", msg);
    }
    n2n_ohos_log_cb cb = g_log_cb;
    if (cb) {
        cb(level, msg);
    }
}

void n2n_ohos_report_state(const char *state, const char *detail) {
    n2n_ohos_state_cb cb = g_state_cb;
    if (cb) {
        cb(state ? state : "", detail ? detail : "");
    }
}

void n2n_ohos_add_tx(uint64_t bytes) {
    __sync_fetch_and_add(&g_stats.tx_bytes, bytes);
    __sync_fetch_and_add(&g_stats.tx_packets, 1);
}

void n2n_ohos_add_rx(uint64_t bytes) {
    __sync_fetch_and_add(&g_stats.rx_bytes, bytes);
    __sync_fetch_and_add(&g_stats.rx_packets, 1);
}

void n2n_ohos_get_stats(n2n_ohos_stats_t *out_stats) {
    if (!out_stats) {
        return;
    }
    out_stats->tx_bytes = __sync_fetch_and_add(&g_stats.tx_bytes, 0);
    out_stats->rx_bytes = __sync_fetch_and_add(&g_stats.rx_bytes, 0);
    out_stats->tx_packets = __sync_fetch_and_add(&g_stats.tx_packets, 0);
    out_stats->rx_packets = __sync_fetch_and_add(&g_stats.rx_packets, 0);
}

int n2n_ohos_is_running(void) {
    return g_is_running;
}

int n2n_ohos_query_mgmt(char *out_buf, size_t out_size) {
    if (!out_buf || out_size < 2) {
        return -1;
    }
    out_buf[0] = '\0';
    if (!g_is_running) {
        return 0;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5664); /* N2N_EDGE_MGMT_PORT */
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const char *req = "status\n";
    if (sendto(fd, req, strlen(req), 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    size_t used = 0;
    char tmp[1500];
    while (used < out_size - 1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv;
        /* 首包等 80ms，收到内容后仅短等 20ms 收尾包；遇到 Supernodes 行立刻结束 */
        tv.tv_sec = 0;
        tv.tv_usec = (used == 0) ? 80000 : 20000;
        int rc = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (rc <= 0) {
            break;
        }
        ssize_t n = recv(fd, tmp, sizeof(tmp) - 1, 0);
        if (n <= 0) {
            break;
        }
        size_t copy_len = (size_t)n;
        if (copy_len > out_size - 1 - used) {
            copy_len = out_size - 1 - used;
        }
        memcpy(out_buf + used, tmp, copy_len);
        used += copy_len;
        out_buf[used] = '\0';

        if (strstr(out_buf, "Tx/rx:") != NULL) {
            const char *tx_pos = strstr(out_buf, "Tx/rx:");
            if (strchr(tx_pos, '\n') != NULL) {
                break;
            }
        }
    }

    close(fd);
    return (int)used;
}

static void add_arg(char **argv, int *argc, int max_args, const char *val) {
    if (*argc >= max_args - 1 || !val) {
        return;
    }
    argv[(*argc)++] = strdup(val);
}

static void free_args(char **argv, int argc) {
    for (int i = 0; i < argc; i++) {
        free(argv[i]);
        argv[i] = NULL;
    }
}

static void *edge_thread_entry(void *arg) {
    (void)arg;
    char *argv[48];
    int argc = 0;
    const int max_args = 48;
    char buf[128];

    memset(argv, 0, sizeof(argv));
    add_arg(argv, &argc, max_args, "edge");
    add_arg(argv, &argc, max_args, "-f");
    add_arg(argv, &argc, max_args, "-d");
    add_arg(argv, &argc, max_args, "ohos-tun");
    add_arg(argv, &argc, max_args, "-c");
    add_arg(argv, &argc, max_args, g_cfg.community);
    add_arg(argv, &argc, max_args, "-l");
    add_arg(argv, &argc, max_args, g_cfg.supernode);
    if (g_cfg.supernode2[0] != '\0') {
        add_arg(argv, &argc, max_args, "-l");
        add_arg(argv, &argc, max_args, g_cfg.supernode2);
    }

    if (g_cfg.ip_family == 4) {
        add_arg(argv, &argc, max_args, "-4");
    } else if (g_cfg.ip_family == 6) {
        add_arg(argv, &argc, max_args, "-6");
    }

    if (g_cfg.local_port > 0) {
        snprintf(buf, sizeof(buf), "%d", g_cfg.local_port);
        add_arg(argv, &argc, max_args, "-p");
        add_arg(argv, &argc, max_args, buf);
    }

    traceLevel = g_cfg.trace_level;

    if (g_cfg.key[0] != '\0') {
        add_arg(argv, &argc, max_args, "-k");
        add_arg(argv, &argc, max_args, g_cfg.key);
    }

    if (g_cfg.cipher[0] != '\0') {
        if (strcmp(g_cfg.cipher, "none") == 0) {
            add_arg(argv, &argc, max_args, "-A1");
        } else if (strcmp(g_cfg.cipher, "tf") == 0 || strcmp(g_cfg.cipher, "twofish") == 0) {
            add_arg(argv, &argc, max_args, "-A2");
        } else if (strcmp(g_cfg.cipher, "aes") == 0) {
            add_arg(argv, &argc, max_args, "-A3");
        } else if (strcmp(g_cfg.cipher, "cc20") == 0) {
            add_arg(argv, &argc, max_args, "-A4");
        } else if (strcmp(g_cfg.cipher, "speck") == 0) {
            add_arg(argv, &argc, max_args, "-A5");
        } else {
            add_arg(argv, &argc, max_args, "-A4");
        }
    } else {
        add_arg(argv, &argc, max_args, "-A4");
    }

    if (g_cfg.ipv4[0] != '\0') {
        if (strcmp(g_cfg.ipv4, "dhcp") == 0) {
            add_arg(argv, &argc, max_args, "-a");
            add_arg(argv, &argc, max_args, "dhcp:0.0.0.0");
        } else {
            snprintf(buf, sizeof(buf), "static:%s", g_cfg.ipv4);
            add_arg(argv, &argc, max_args, "-a");
            add_arg(argv, &argc, max_args, buf);
        }
    }

    if (g_cfg.ipv6[0] != '\0') {
        /* v2.3_7.8 起移除 -y，统一使用 -a 自动识别 IPv4/IPv6 */
        add_arg(argv, &argc, max_args, "-a");
        add_arg(argv, &argc, max_args, g_cfg.ipv6);
    }

    if (g_cfg.mac[0] != '\0') {
        add_arg(argv, &argc, max_args, "-m");
        add_arg(argv, &argc, max_args, g_cfg.mac);
    }

    if (g_cfg.mtu > 0) {
        snprintf(buf, sizeof(buf), "%d", g_cfg.mtu);
        add_arg(argv, &argc, max_args, "-M");
        add_arg(argv, &argc, max_args, buf);
    }

    if (g_cfg.enable_multicast) {
        add_arg(argv, &argc, max_args, "-E");
    }
    if (g_cfg.enable_routing) {
        add_arg(argv, &argc, max_args, "-r");
    }
    if (g_cfg.token[0] != '\0') {
        add_arg(argv, &argc, max_args, "-T");
        add_arg(argv, &argc, max_args, g_cfg.token);
    }
    if (g_cfg.enable_ws) {
        add_arg(argv, &argc, max_args, "-w");
    }
    if (g_cfg.enable_gaming) {
        add_arg(argv, &argc, max_args, "-G");
    }
    if (g_cfg.relay_stance >= 0 && g_cfg.relay_stance <= 3 && g_cfg.relay_stance != 1) {
        snprintf(buf, sizeof(buf), "%d", g_cfg.relay_stance);
        add_arg(argv, &argc, max_args, "-Z");
        add_arg(argv, &argc, max_args, buf);
    }

    char cmd_log[512];
    snprintf(cmd_log, sizeof(cmd_log),
             "edge 参数: community=%s sn=%s%s%s cipher=%s fam=%d port=%d ipv4=%s ipv6=%s mac=%s mtu=%d r=%d E=%d w=%d G=%d Z=%d T=%s log=%d",
             g_cfg.community, g_cfg.supernode,
             g_cfg.supernode2[0] ? "," : "",
             g_cfg.supernode2[0] ? g_cfg.supernode2 : "",
             g_cfg.cipher[0] ? g_cfg.cipher : "cc20",
             g_cfg.ip_family, g_cfg.local_port,
             g_cfg.ipv4[0] ? g_cfg.ipv4 : "-",
             g_cfg.ipv6[0] ? g_cfg.ipv6 : "-",
             g_cfg.mac[0] ? g_cfg.mac : "auto",
             g_cfg.mtu, g_cfg.enable_routing, g_cfg.enable_multicast,
             g_cfg.enable_ws, g_cfg.enable_gaming, g_cfg.relay_stance,
             g_cfg.token[0] ? "***" : "-",
             g_cfg.trace_level);
    n2n_ohos_log(2, cmd_log);
    n2n_ohos_report_state("starting", "正在初始化 edge");
    g_edge_running = 1;

    int rc = n2n_edge_main(argc, argv);
    free_args(argv, argc);

    pthread_mutex_lock(&g_runner_lock);
    g_is_running = 0;
    if (g_wake_pipe[0] >= 0) {
        close(g_wake_pipe[0]);
        g_wake_pipe[0] = -1;
    }
    if (g_wake_pipe[1] >= 0) {
        close(g_wake_pipe[1]);
        g_wake_pipe[1] = -1;
    }
    pthread_mutex_unlock(&g_runner_lock);

    if (rc == 0) {
        n2n_ohos_report_state("stopped", "edge 已停止");
    } else {
        snprintf(buf, sizeof(buf), "edge 异常退出，错误码=%d", rc);
        n2n_ohos_report_state("error", buf);
    }
    return NULL;
}

int n2n_ohos_start(const n2n_ohos_config_t *cfg) {
    if (!cfg || cfg->tun_fd < 0 || cfg->community[0] == '\0' || cfg->supernode[0] == '\0') {
        return -1;
    }

    pthread_mutex_lock(&g_runner_lock);
    if (g_is_running) {
        pthread_mutex_unlock(&g_runner_lock);
        return -2;
    }

    memset(&g_stats, 0, sizeof(g_stats));
    memcpy(&g_cfg, cfg, sizeof(g_cfg));
    if (g_cfg.mtu <= 0) {
        g_cfg.mtu = 1380;
    }

    if (pipe(g_wake_pipe) != 0) {
        g_wake_pipe[0] = -1;
        g_wake_pipe[1] = -1;
    } else {
        fcntl(g_wake_pipe[0], F_SETFL, O_NONBLOCK);
        fcntl(g_wake_pipe[1], F_SETFL, O_NONBLOCK);
    }

    g_is_running = 1;
    g_edge_running = 1;
    int rc = pthread_create(&g_edge_thread, NULL, edge_thread_entry, NULL);
    if (rc != 0) {
        g_is_running = 0;
        if (g_wake_pipe[0] >= 0) close(g_wake_pipe[0]);
        if (g_wake_pipe[1] >= 0) close(g_wake_pipe[1]);
        g_wake_pipe[0] = g_wake_pipe[1] = -1;
        pthread_mutex_unlock(&g_runner_lock);
        return -3;
    }
    g_thread_started = 1;
    pthread_mutex_unlock(&g_runner_lock);
    return 0;
}

void n2n_ohos_stop(void) {
    pthread_mutex_lock(&g_runner_lock);
    g_edge_running = 0;
    if (g_wake_pipe[1] >= 0) {
        char b = 'q';
        (void)write(g_wake_pipe[1], &b, 1);
    }
    int started = g_thread_started;
    pthread_t th = g_edge_thread;
    g_thread_started = 0;
    pthread_mutex_unlock(&g_runner_lock);

    if (started) {
        pthread_join(th, NULL);
    }
}
