/*
 * HarmonyOS VpnExtensionAbility (L3 TUN fd) <-> n2n6 (L2 TAP Ethernet) adapter.
 * Supports dual-stack IPv4 (ARP) and IPv6 (NDP) translation without external deps.
 */

#include "n2n6/n2n.h"
#include "n2n_runner.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ETH_HDR_LEN        14
#define ETH_TYPE_IPV4      0x0800
#define ETH_TYPE_ARP       0x0806
#define ETH_TYPE_IPV6      0x86DD

#define ARP_CACHE_SIZE     64
#define NDP_CACHE_SIZE     64
#define TX_QUEUE_SIZE      16
#define FRAME_MAX_LEN      2048

struct arp_entry {
    int valid;
    uint32_t ip;       /* network byte order */
    uint8_t mac[6];
    time_t updated;
};

struct ndp_entry {
    int valid;
    uint8_t ip6[16];
    uint8_t mac[6];
    time_t updated;
};

struct queued_frame {
    int len;
    uint8_t data[FRAME_MAX_LEN];
};

static struct arp_entry g_arp_cache[ARP_CACHE_SIZE];
static struct ndp_entry g_ndp_cache[NDP_CACHE_SIZE];

/* 1 槽 ARP 快缓存：走路由或连续传大文件时避免每次遍历 64 槽 */
static int g_last_arp_valid = 0;
static uint32_t g_last_arp_ip = 0;
static uint8_t g_last_arp_mac[6];

static struct queued_frame g_ctrl_queue[TX_QUEUE_SIZE];
static int g_ctrl_head = 0;
static int g_ctrl_tail = 0;

static uint32_t g_default_gw4 = 0; /* network byte order */
static int g_has_default_gw4 = 0;
static uint8_t g_default_gw6[16];
static int g_has_default_gw6 = 0;
static int g_gw_prewarmed = 0;

#define MAX_CUSTOM_ROUTES 32
struct custom_route4 {
    int valid;
    uint32_t net;      /* network byte order */
    uint32_t mask;     /* network byte order */
    uint8_t prefixlen;
    uint32_t gw;       /* network byte order */
};
static struct custom_route4 g_routes4[MAX_CUSTOM_ROUTES];
static int g_routes4_count = 0;

static const uint8_t BROADCAST_MAC[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void enqueue_ctrl_frame(const uint8_t *frame, int len) {
    if (!frame || len <= 0 || len > FRAME_MAX_LEN) {
        return;
    }
    int next = (g_ctrl_tail + 1) % TX_QUEUE_SIZE;
    if (next == g_ctrl_head) {
        return; /* 队列已满，丢弃最旧外的新控制帧 */
    }
    memcpy(g_ctrl_queue[g_ctrl_tail].data, frame, (size_t)len);
    g_ctrl_queue[g_ctrl_tail].len = len;
    g_ctrl_tail = next;
}

int tuntap_has_pending_ctrl(void) {
    return (g_ctrl_head != g_ctrl_tail) ? 1 : 0;
}

static int build_arp_request(uint8_t *buf, const tuntap_dev *device, uint32_t target_ip_net);

static void arp_probe_once_per_sec(const tuntap_dev *tuntap, uint32_t target_ip_net) {
    static uint32_t last_ip = 0;
    static time_t last_time = 0;
    time_t now = time(NULL);
    if (last_ip == target_ip_net && (now - last_time) < 1) {
        return;
    }
    last_ip = target_ip_net;
    last_time = now;
    uint8_t req[64];
    int req_len = build_arp_request(req, tuntap, target_ip_net);
    enqueue_ctrl_frame(req, req_len);
}

void tuntap_prewarm_gateways(const tuntap_dev *device) {
    if (!device || device->ip_addr == 0 || g_gw_prewarmed) {
        return;
    }
    g_gw_prewarmed = 1;
    uint32_t sent[MAX_CUSTOM_ROUTES + 1];
    int sent_count = 0;

    if (g_has_default_gw4 && g_default_gw4 != 0) {
        uint8_t req[64];
        int rlen = build_arp_request(req, device, g_default_gw4);
        enqueue_ctrl_frame(req, rlen);
        sent[sent_count++] = g_default_gw4;
        char gwbuf[INET_ADDRSTRLEN] = {0};
        char msg[128];
        inet_ntop(AF_INET, &g_default_gw4, gwbuf, sizeof(gwbuf));
        snprintf(msg, sizeof(msg), "[tun2tap] 预热默认网关 ARP: %s", gwbuf);
        n2n_ohos_log(2, msg);
    }

    for (int i = 0; i < g_routes4_count; i++) {
        if (!g_routes4[i].valid || g_routes4[i].gw == 0) {
            continue;
        }
        uint32_t gw = g_routes4[i].gw;
        int dup = 0;
        for (int j = 0; j < sent_count; j++) {
            if (sent[j] == gw) {
                dup = 1;
                break;
            }
        }
        if (!dup && sent_count < MAX_CUSTOM_ROUTES + 1) {
            uint8_t req[64];
            int rlen = build_arp_request(req, device, gw);
            enqueue_ctrl_frame(req, rlen);
            sent[sent_count++] = gw;
            char gwbuf[INET_ADDRSTRLEN] = {0};
            char msg[128];
            inet_ntop(AF_INET, &gw, gwbuf, sizeof(gwbuf));
            snprintf(msg, sizeof(msg), "[tun2tap] 预热路由网关 ARP: %s", gwbuf);
            n2n_ohos_log(2, msg);
        }
    }
}

static int dequeue_ctrl_frame(uint8_t *out, int out_max) {
    if (g_ctrl_head == g_ctrl_tail) {
        return 0;
    }
    struct queued_frame *qf = &g_ctrl_queue[g_ctrl_head];
    int len = qf->len <= out_max ? qf->len : 0;
    if (len > 0) {
        memcpy(out, qf->data, (size_t)len);
    }
    g_ctrl_head = (g_ctrl_head + 1) % TX_QUEUE_SIZE;
    return len;
}

static void arp_update(uint32_t ip_net, const uint8_t mac[6]) {
    if (ip_net == 0 || (mac[0] & 0x01)) {
        return;
    }
    if (g_last_arp_valid && g_last_arp_ip == ip_net) {
        memcpy(g_last_arp_mac, mac, 6);
    }
    time_t now = time(NULL);
    int free_idx = -1;
    int oldest_idx = 0;
    for (int i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_arp_cache[i].valid && g_arp_cache[i].ip == ip_net) {
            int changed = memcmp(g_arp_cache[i].mac, mac, 6) != 0;
            memcpy(g_arp_cache[i].mac, mac, 6);
            g_arp_cache[i].updated = now;
            if (changed) {
                char ipbuf[INET_ADDRSTRLEN] = {0};
                char msg[160];
                inet_ntop(AF_INET, &ip_net, ipbuf, sizeof(ipbuf));
                snprintf(msg, sizeof(msg), "[tun2tap] ARP 更新 %s -> %02x:%02x:%02x:%02x:%02x:%02x",
                         ipbuf, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                n2n_ohos_log(2, msg);
            }
            return;
        }
        if (!g_arp_cache[i].valid && free_idx < 0) {
            free_idx = i;
        }
        if (g_arp_cache[i].updated < g_arp_cache[oldest_idx].updated) {
            oldest_idx = i;
        }
    }
    int idx = free_idx >= 0 ? free_idx : oldest_idx;
    g_arp_cache[idx].valid = 1;
    g_arp_cache[idx].ip = ip_net;
    memcpy(g_arp_cache[idx].mac, mac, 6);
    g_arp_cache[idx].updated = now;

    if ((g_has_default_gw4 && ip_net == g_default_gw4) || g_routes4_count > 0) {
        int is_gw = (g_has_default_gw4 && ip_net == g_default_gw4);
        for (int i = 0; !is_gw && i < g_routes4_count; i++) {
            if (g_routes4[i].valid && g_routes4[i].gw == ip_net) {
                is_gw = 1;
            }
        }
        if (is_gw) {
            char ipbuf[INET_ADDRSTRLEN] = {0};
            char msg[160];
            inet_ntop(AF_INET, &ip_net, ipbuf, sizeof(ipbuf));
            snprintf(msg, sizeof(msg), "[tun2tap] ARP 已学到网关 %s -> %02x:%02x:%02x:%02x:%02x:%02x",
                     ipbuf, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            n2n_ohos_log(2, msg);
        }
    }
}

static int arp_lookup(uint32_t ip_net, uint8_t out_mac[6]) {
    if (g_last_arp_valid && g_last_arp_ip == ip_net) {
        memcpy(out_mac, g_last_arp_mac, 6);
        return 1;
    }
    for (int i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_arp_cache[i].valid && g_arp_cache[i].ip == ip_net) {
            memcpy(out_mac, g_arp_cache[i].mac, 6);
            g_last_arp_valid = 1;
            g_last_arp_ip = ip_net;
            memcpy(g_last_arp_mac, g_arp_cache[i].mac, 6);
            return 1;
        }
    }
    return 0;
}

static void ndp_update(const uint8_t ip6[16], const uint8_t mac[6]) {
    if (mac[0] & 0x01) {
        return;
    }
    time_t now = time(NULL);
    int free_idx = -1;
    int oldest_idx = 0;
    for (int i = 0; i < NDP_CACHE_SIZE; i++) {
        if (g_ndp_cache[i].valid && memcmp(g_ndp_cache[i].ip6, ip6, 16) == 0) {
            memcpy(g_ndp_cache[i].mac, mac, 6);
            g_ndp_cache[i].updated = now;
            return;
        }
        if (!g_ndp_cache[i].valid && free_idx < 0) {
            free_idx = i;
        }
        if (g_ndp_cache[i].updated < g_ndp_cache[oldest_idx].updated) {
            oldest_idx = i;
        }
    }
    int idx = free_idx >= 0 ? free_idx : oldest_idx;
    g_ndp_cache[idx].valid = 1;
    memcpy(g_ndp_cache[idx].ip6, ip6, 16);
    memcpy(g_ndp_cache[idx].mac, mac, 6);
    g_ndp_cache[idx].updated = now;
}

static int ndp_lookup(const uint8_t ip6[16], uint8_t out_mac[6]) {
    for (int i = 0; i < NDP_CACHE_SIZE; i++) {
        if (g_ndp_cache[i].valid && memcmp(g_ndp_cache[i].ip6, ip6, 16) == 0) {
            memcpy(out_mac, g_ndp_cache[i].mac, 6);
            return 1;
        }
    }
    return 0;
}

static uint32_t prefix_to_mask_net(uint8_t prefixlen) {
    if (prefixlen == 0) return 0;
    if (prefixlen >= 32) return 0xFFFFFFFFU;
    return htonl(0xFFFFFFFFU << (32 - prefixlen));
}

static int is_same_ipv4_subnet(uint32_t a, uint32_t b, uint8_t prefixlen) {
    uint32_t mask = prefix_to_mask_net(prefixlen);
    return (a & mask) == (b & mask);
}

static void parse_custom_routes4(const char *spec) {
    g_routes4_count = 0;
    memset(g_routes4, 0, sizeof(g_routes4));
    if (!spec || spec[0] == '\0') {
        return;
    }
    char buf[512];
    strncpy(buf, spec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *saveptr = NULL;
    char *item = strtok_r(buf, ";", &saveptr);
    while (item && g_routes4_count < MAX_CUSTOM_ROUTES) {
        char *comma = strchr(item, ',');
        char *slash = strchr(item, '/');
        if (comma && slash && slash < comma) {
            *comma = '\0';
            *slash = '\0';
            const char *net_str = item;
            const char *plen_str = slash + 1;
            const char *gw_str = comma + 1;
            struct in_addr net_addr, gw_addr;
            if (inet_pton(AF_INET, net_str, &net_addr) == 1 &&
                inet_pton(AF_INET, gw_str, &gw_addr) == 1) {
                int plen = atoi(plen_str);
                if (plen >= 0 && plen <= 32) {
                    uint32_t mask = prefix_to_mask_net((uint8_t)plen);
                    struct custom_route4 *r = &g_routes4[g_routes4_count++];
                    r->valid = 1;
                    r->net = net_addr.s_addr & mask;
                    r->mask = mask;
                    r->prefixlen = (uint8_t)plen;
                    r->gw = gw_addr.s_addr;
                }
            }
        }
        item = strtok_r(NULL, ";", &saveptr);
    }
}

static int lookup_route4_gw(uint32_t dst_ip, uint32_t *out_gw) {
    int best_plen = -1;
    uint32_t best_gw = 0;
    for (int i = 0; i < g_routes4_count; i++) {
        struct custom_route4 *r = &g_routes4[i];
        if (r->valid && (dst_ip & r->mask) == r->net) {
            if ((int)r->prefixlen > best_plen) {
                best_plen = (int)r->prefixlen;
                best_gw = r->gw;
            }
        }
    }
    if (best_plen >= 0) {
        *out_gw = best_gw;
        return 1;
    }
    return 0;
}

static int build_arp_request(uint8_t *buf, const tuntap_dev *device, uint32_t target_ip_net) {
    memset(buf, 0, 42);
    memcpy(buf, BROADCAST_MAC, 6);
    memcpy(buf + 6, device->mac_addr, 6);
    buf[12] = 0x08; buf[13] = 0x06; /* ARP */
    buf[14] = 0x00; buf[15] = 0x01; /* Ethernet */
    buf[16] = 0x08; buf[17] = 0x00; /* IPv4 */
    buf[18] = 6; buf[19] = 4;       /* MAC len, IP len */
    buf[20] = 0x00; buf[21] = 0x01; /* Request */
    memcpy(buf + 22, device->mac_addr, 6);
    memcpy(buf + 28, &device->ip_addr, 4);
    memcpy(buf + 38, &target_ip_net, 4);
    return 42;
}

static int build_arp_reply(uint8_t *buf, const tuntap_dev *device,
                           const uint8_t dst_mac[6], uint32_t dst_ip_net) {
    memset(buf, 0, 42);
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, device->mac_addr, 6);
    buf[12] = 0x08; buf[13] = 0x06;
    buf[14] = 0x00; buf[15] = 0x01;
    buf[16] = 0x08; buf[17] = 0x00;
    buf[18] = 6; buf[19] = 4;
    buf[20] = 0x00; buf[21] = 0x02; /* Reply */
    memcpy(buf + 22, device->mac_addr, 6);
    memcpy(buf + 28, &device->ip_addr, 4);
    memcpy(buf + 32, dst_mac, 6);
    memcpy(buf + 38, &dst_ip_net, 4);
    return 42;
}

static uint16_t icmpv6_checksum(const uint8_t src[16], const uint8_t dst[16],
                                const uint8_t *icmp, int icmp_len) {
    uint32_t sum = 0;
    for (int i = 0; i < 16; i += 2) {
        sum += (uint32_t)((src[i] << 8) | src[i + 1]);
        sum += (uint32_t)((dst[i] << 8) | dst[i + 1]);
    }
    sum += (uint32_t)(icmp_len >> 16);
    sum += (uint32_t)(icmp_len & 0xFFFF);
    sum += 58; /* IPPROTO_ICMPV6 */
    for (int i = 0; i + 1 < icmp_len; i += 2) {
        if (i == 2) continue; /* skip checksum field */
        sum += (uint32_t)((icmp[i] << 8) | icmp[i + 1]);
    }
    if (icmp_len & 1) {
        sum += (uint32_t)(icmp[icmp_len - 1] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static int build_ndp_ns(uint8_t *buf, const tuntap_dev *device, const uint8_t target_ip6[16]) {
    uint8_t dst_ip6[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff,
                           target_ip6[13], target_ip6[14], target_ip6[15]};
    uint8_t dst_mac[6] = {0x33, 0x33, 0xff, target_ip6[13], target_ip6[14], target_ip6[15]};

    memset(buf, 0, 86);
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, device->mac_addr, 6);
    buf[12] = 0x86; buf[13] = 0xDD;

    /* IPv6 header (40 bytes) */
    uint8_t *ip6 = buf + 14;
    ip6[0] = 0x60;
    ip6[4] = 0x00; ip6[5] = 32; /* payload len */
    ip6[6] = 58;                /* ICMPv6 */
    ip6[7] = 255;               /* hop limit */
    memcpy(ip6 + 8, &device->ip6_addr, 16);
    memcpy(ip6 + 24, dst_ip6, 16);

    /* ICMPv6 NS (24 bytes) + Source Link-Layer Addr option (8 bytes) */
    uint8_t *icmp = ip6 + 40;
    icmp[0] = 135; /* Neighbor Solicitation */
    memcpy(icmp + 8, target_ip6, 16);
    icmp[24] = 1;  /* Option: Source Link-Layer Address */
    icmp[25] = 1;  /* Length: 8 bytes */
    memcpy(icmp + 26, device->mac_addr, 6);

    uint16_t csum = icmpv6_checksum(ip6 + 8, ip6 + 24, icmp, 32);
    icmp[2] = (uint8_t)(csum >> 8);
    icmp[3] = (uint8_t)(csum & 0xFF);
    return 86;
}

static int build_ndp_na(uint8_t *buf, const tuntap_dev *device,
                        const uint8_t dst_mac[6], const uint8_t dst_ip6[16],
                        const uint8_t target_ip6[16]) {
    memset(buf, 0, 86);
    memcpy(buf, dst_mac, 6);
    memcpy(buf + 6, device->mac_addr, 6);
    buf[12] = 0x86; buf[13] = 0xDD;

    uint8_t *ip6 = buf + 14;
    ip6[0] = 0x60;
    ip6[4] = 0x00; ip6[5] = 32;
    ip6[6] = 58;
    ip6[7] = 255;
    memcpy(ip6 + 8, target_ip6, 16);
    memcpy(ip6 + 24, dst_ip6, 16);

    uint8_t *icmp = ip6 + 40;
    icmp[0] = 136; /* Neighbor Advertisement */
    icmp[4] = 0x60; /* Solicited + Override */
    memcpy(icmp + 8, target_ip6, 16);
    icmp[24] = 2;  /* Option: Target Link-Layer Address */
    icmp[25] = 1;
    memcpy(icmp + 26, device->mac_addr, 6);

    uint16_t csum = icmpv6_checksum(ip6 + 8, ip6 + 24, icmp, 32);
    icmp[2] = (uint8_t)(csum >> 8);
    icmp[3] = (uint8_t)(csum & 0xFF);
    return 86;
}

int tuntap_open(tuntap_dev *device, struct tuntap_config *config) {
    if (!device || !config) {
        return -1;
    }

    int tun_fd = n2n_ohos_get_tun_fd();
    if (tun_fd < 0) {
        traceEvent(TRACE_ERROR, "OHOS tun_fd is invalid: %d", tun_fd);
        return -1;
    }

    memset(g_arp_cache, 0, sizeof(g_arp_cache));
    memset(g_ndp_cache, 0, sizeof(g_ndp_cache));
    g_last_arp_valid = 0;
    g_ctrl_head = g_ctrl_tail = 0;
    g_gw_prewarmed = 0;

    const n2n_ohos_config_t *ocfg = n2n_ohos_get_config();
    g_has_default_gw4 = 0;
    g_has_default_gw6 = 0;
    if (ocfg && ocfg->default_gw4[0] != '\0') {
        struct in_addr gw4;
        if (inet_pton(AF_INET, ocfg->default_gw4, &gw4) == 1) {
            g_default_gw4 = gw4.s_addr;
            g_has_default_gw4 = 1;
        }
    }
    if (ocfg && ocfg->default_gw6[0] != '\0') {
        if (inet_pton(AF_INET6, ocfg->default_gw6, g_default_gw6) == 1) {
            g_has_default_gw6 = 1;
        }
    }
    parse_custom_routes4(ocfg ? ocfg->routes : NULL);
    {
        char msg[192];
        char ipbuf[INET_ADDRSTRLEN] = {0};
        char gwbuf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &config->ip_addr, ipbuf, sizeof(ipbuf));
        if (g_has_default_gw4) {
            inet_ntop(AF_INET, &g_default_gw4, gwbuf, sizeof(gwbuf));
        } else {
            strncpy(gwbuf, "-", sizeof(gwbuf));
        }
        snprintf(msg, sizeof(msg), "[tun2tap] 初始化: ip=%s/%u default_gw=%s routes=%d",
                 ipbuf, config->ip_prefixlen, gwbuf, g_routes4_count);
        n2n_ohos_log(2, msg);
    }

    int flags = fcntl(tun_fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(tun_fd, F_SETFL, flags | O_NONBLOCK);
    }

    memset(device, 0, sizeof(tuntap_dev));
    device->fd = tun_fd;
    device->mtu = (uint32_t)(config->mtu > 0 ? config->mtu : 1380);
    device->ip_addr = config->ip_addr;
    device->ip_prefixlen = config->ip_prefixlen;
    device->ip6_addr = config->ip6_addr;
    device->ip6_prefixlen = config->ip6_prefixlen;
    strncpy(device->dev_name, config->if_name ? config->if_name : "ohos-tun", N2N_IFNAMSIZ - 1);

    memcpy(device->mac_addr, config->device_mac, 6);
    if ((device->mac_addr[0] | device->mac_addr[1] | device->mac_addr[2] |
         device->mac_addr[3] | device->mac_addr[4] | device->mac_addr[5]) == 0) {
        /* 若未指定 MAC，生成本地管理单播 MAC */
        srand((unsigned int)(time(NULL) ^ getpid()));
        device->mac_addr[0] = 0x02;
        for (int i = 1; i < 6; i++) {
            device->mac_addr[i] = (uint8_t)(rand() & 0xFF);
        }
    }

    return tun_fd;
}

ssize_t tuntap_read(struct tuntap_dev *tuntap, unsigned char *buf, size_t len) {
    if (!tuntap || !buf || len <= ETH_HDR_LEN) {
        return -1;
    }

    /* 优先发送待发出的 ARP / NDP 控制帧 */
    int ctrl_len = dequeue_ctrl_frame(buf, (int)len);
    if (ctrl_len > 0) {
        n2n_ohos_add_tx((uint64_t)ctrl_len);
        return (ssize_t)ctrl_len;
    }

    uint8_t ip_buf[FRAME_MAX_LEN];
    int max_ip = (int)len - ETH_HDR_LEN;
    if (max_ip > FRAME_MAX_LEN) {
        max_ip = FRAME_MAX_LEN;
    }

    ssize_t nread = read(tuntap->fd, ip_buf, (size_t)max_ip);
    if (nread <= 0) {
        return (int)nread;
    }

    uint8_t version = (uint8_t)(ip_buf[0] >> 4);
    uint8_t dst_mac[6];

    if (version == 4 && nread >= 20) {
        uint32_t dst_ip;
        memcpy(&dst_ip, ip_buf + 16, 4);

        uint32_t next_hop = dst_ip;
        int via_route = 0;
        if (tuntap->ip_addr != 0 && !is_same_ipv4_subnet(tuntap->ip_addr, dst_ip, tuntap->ip_prefixlen)) {
            uint32_t route_gw = 0;
            if (lookup_route4_gw(dst_ip, &route_gw)) {
                next_hop = route_gw;
                via_route = 1;
            } else if (g_has_default_gw4) {
                next_hop = g_default_gw4;
                via_route = 1;
            }
        }

        int arp_hit = arp_lookup(next_hop, dst_mac);
        if (!arp_hit) {
            /* 未知目标 MAC：限速发 ARP Request（由 edge 主循环 0ms 立即冲刷队列） */
            arp_probe_once_per_sec(tuntap, next_hop);
            memcpy(dst_mac, BROADCAST_MAC, 6);
        }
        if (via_route) {
            static time_t last_route_log = 0;
            time_t now = time(NULL);
            if (now - last_route_log >= 5) {
                last_route_log = now;
                char dstbuf[INET_ADDRSTRLEN] = {0};
                char nhbuf[INET_ADDRSTRLEN] = {0};
                char msg[192];
                inet_ntop(AF_INET, &dst_ip, dstbuf, sizeof(dstbuf));
                inet_ntop(AF_INET, &next_hop, nhbuf, sizeof(nhbuf));
                snprintf(msg, sizeof(msg), "[tun2tap] 路由发包 dst=%s -> next_hop=%s (arp=%s)",
                         dstbuf, nhbuf, arp_hit ? "HIT" : "MISS");
                n2n_ohos_log(2, msg);
            }
        }

        memcpy(buf, dst_mac, 6);
        memcpy(buf + 6, tuntap->mac_addr, 6);
        buf[12] = 0x08; buf[13] = 0x00;
        memcpy(buf + ETH_HDR_LEN, ip_buf, (size_t)nread);
        n2n_ohos_add_tx((uint64_t)(nread + ETH_HDR_LEN));
        return (int)nread + ETH_HDR_LEN;
    }

    if (version == 6 && nread >= 40) {
        const uint8_t *dst_ip6 = ip_buf + 24;
        const uint8_t *next_hop6 = dst_ip6;

        if (dst_ip6[0] == 0xff) {
            /* IPv6 组播转以太网组播 MAC */
            dst_mac[0] = 0x33; dst_mac[1] = 0x33;
            memcpy(dst_mac + 2, dst_ip6 + 12, 4);
        } else {
            if (g_has_default_gw6 && tuntap->ip6_prefixlen > 0 && tuntap->ip6_prefixlen <= 64) {
                int same = (memcmp(&tuntap->ip6_addr, dst_ip6, (size_t)(tuntap->ip6_prefixlen / 8)) == 0);
                if (!same) {
                    next_hop6 = g_default_gw6;
                }
            }
            if (!ndp_lookup(next_hop6, dst_mac)) {
                uint8_t ns[96];
                int ns_len = build_ndp_ns(ns, tuntap, next_hop6);
                enqueue_ctrl_frame(ns, ns_len);
                memcpy(dst_mac, BROADCAST_MAC, 6);
            }
        }

        memcpy(buf, dst_mac, 6);
        memcpy(buf + 6, tuntap->mac_addr, 6);
        buf[12] = 0x86; buf[13] = 0xDD;
        memcpy(buf + ETH_HDR_LEN, ip_buf, (size_t)nread);
        n2n_ohos_add_tx((uint64_t)(nread + ETH_HDR_LEN));
        return (int)nread + ETH_HDR_LEN;
    }

    return 0;
}

ssize_t tuntap_write(struct tuntap_dev *tuntap, unsigned char *buf, size_t len) {
    if (!tuntap || !buf || len < ETH_HDR_LEN) {
        return 0;
    }

    uint16_t eth_type = (uint16_t)((buf[12] << 8) | buf[13]);
    const uint8_t *src_mac = buf + 6;
    const uint8_t *payload = buf + ETH_HDR_LEN;
    int payload_len = (int)len - ETH_HDR_LEN;

    n2n_ohos_add_rx((uint64_t)len);

    if (eth_type == ETH_TYPE_ARP && payload_len >= 28) {
        uint16_t op = (uint16_t)((payload[6] << 8) | payload[7]);
        uint32_t sender_ip, target_ip;
        memcpy(&sender_ip, payload + 14, 4);
        memcpy(&target_ip, payload + 24, 4);
        arp_update(sender_ip, payload + 8);

        if (op == 1 && tuntap->ip_addr != 0 && target_ip == tuntap->ip_addr) {
            uint8_t reply[64];
            int rlen = build_arp_reply(reply, tuntap, payload + 8, sender_ip);
            enqueue_ctrl_frame(reply, rlen);
        }
        return len;
    }

    if (eth_type == ETH_TYPE_IPV4 && payload_len >= 20) {
        uint32_t src_ip;
        memcpy(&src_ip, payload + 12, 4);
        /* 仅用同子网 IP 更新 ARP 缓存，防止经网关转发的子网外 IP 冲爆并淘汰网关表项 */
        if (tuntap->ip_addr != 0 && is_same_ipv4_subnet(tuntap->ip_addr, src_ip, tuntap->ip_prefixlen)) {
            arp_update(src_ip, src_mac);
        }
        (void)write(tuntap->fd, payload, (size_t)payload_len);
        return len;
    }

    if (eth_type == ETH_TYPE_IPV6 && payload_len >= 40) {
        const uint8_t *src_ip6 = payload + 8;
        ndp_update(src_ip6, src_mac);

        /* 处理 ICMPv6 Neighbor Solicitation / Advertisement */
        if (payload[6] == 58 && payload_len >= 64) {
            const uint8_t *icmp = payload + 40;
            if (icmp[0] == 135) { /* NS */
                const uint8_t *target_ip6 = icmp + 8;
                if (memcmp(target_ip6, &tuntap->ip6_addr, 16) == 0) {
                    uint8_t na[96];
                    int nlen = build_ndp_na(na, tuntap, src_mac, src_ip6, target_ip6);
                    enqueue_ctrl_frame(na, nlen);
                }
                return len;
            } else if (icmp[0] == 136) { /* NA */
                ndp_update(icmp + 8, src_mac);
                return len;
            }
        }

        (void)write(tuntap->fd, payload, (size_t)payload_len);
        return len;
    }

    return len;
}

void tuntap_close(struct tuntap_dev *device) {
    /* tun_fd 由 ArkTS VpnExtensionAbility 统一管理关闭，这里不直接 close */
    if (device) {
        device->fd = -1;
    }
}

void tuntap_get_address(struct tuntap_dev *device) {
    /* 鸿蒙由 VpnExtensionAbility 配置 IP，这里保持当前值 */
    (void)device;
}

int set_ipaddress(const tuntap_dev *device, int static_address) {
    /* 鸿蒙由 VpnExtensionAbility 统一配置 IP，这里直接返回成功 */
    (void)device;
    (void)static_address;
    return 0;
}
