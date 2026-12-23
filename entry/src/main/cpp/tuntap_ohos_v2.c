/*
 * HarmonyOS TUN fd <-> n2n_v2 (cnn2n v2.8.2) L2 TAP adapter.
 * Features: ARP cache + 1-slot fast cache + gateway prewarm + LPM route next-hop.
 */

#include "n2n_v2/include/n2n.h"
#include "n2n_runner.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ETH_HDR_LEN        14
#define ETH_TYPE_IPV4      0x0800
#define ETH_TYPE_ARP       0x0806

#define ARP_CACHE_SIZE     64
#define TX_QUEUE_SIZE      16
#define FRAME_MAX_LEN      2048
#define MAX_CUSTOM_ROUTES  32

struct arp_entry {
    int valid;
    uint32_t ip;       /* network byte order */
    uint8_t mac[6];
    time_t updated;
};

struct queued_frame {
    int len;
    uint8_t data[FRAME_MAX_LEN];
};

struct custom_route4 {
    int valid;
    uint32_t net;      /* network byte order */
    uint32_t mask;     /* network byte order */
    uint8_t prefixlen;
    uint32_t gw;       /* network byte order */
};

static struct arp_entry g_arp_cache[ARP_CACHE_SIZE];
static int g_last_arp_valid = 0;
static uint32_t g_last_arp_ip = 0;
static uint8_t g_last_arp_mac[6];

static struct queued_frame g_ctrl_queue[TX_QUEUE_SIZE];
static int g_ctrl_head = 0;
static int g_ctrl_tail = 0;

static uint32_t g_default_gw4 = 0;
static int g_has_default_gw4 = 0;
static struct custom_route4 g_routes4[MAX_CUSTOM_ROUTES];
static int g_routes4_count = 0;
static int g_gw_prewarmed = 0;

static const uint8_t BROADCAST_MAC[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void enqueue_ctrl_frame(const uint8_t *frame, int len) {
    if (!frame || len <= 0 || len > FRAME_MAX_LEN) return;
    int next = (g_ctrl_tail + 1) % TX_QUEUE_SIZE;
    if (next == g_ctrl_head) return;
    memcpy(g_ctrl_queue[g_ctrl_tail].data, frame, (size_t)len);
    g_ctrl_queue[g_ctrl_tail].len = len;
    g_ctrl_tail = next;
}

static int dequeue_ctrl_frame(uint8_t *out, int out_max) {
    if (g_ctrl_head == g_ctrl_tail) return 0;
    struct queued_frame *qf = &g_ctrl_queue[g_ctrl_head];
    int len = qf->len <= out_max ? qf->len : 0;
    if (len > 0) memcpy(out, qf->data, (size_t)len);
    g_ctrl_head = (g_ctrl_head + 1) % TX_QUEUE_SIZE;
    return len;
}

int tuntap_has_pending_ctrl(void) {
    return (g_ctrl_head != g_ctrl_tail) ? 1 : 0;
}

static void arp_update(uint32_t ip_net, const uint8_t mac[6]) {
    if (ip_net == 0 || (mac[0] & 0x01)) return;
    if (g_last_arp_valid && g_last_arp_ip == ip_net) {
        memcpy(g_last_arp_mac, mac, 6);
    }
    time_t now = time(NULL);
    int free_idx = -1, oldest_idx = 0;
    for (int i = 0; i < ARP_CACHE_SIZE; i++) {
        if (g_arp_cache[i].valid && g_arp_cache[i].ip == ip_net) {
            memcpy(g_arp_cache[i].mac, mac, 6);
            g_arp_cache[i].updated = now;
            return;
        }
        if (!g_arp_cache[i].valid && free_idx < 0) free_idx = i;
        if (g_arp_cache[i].updated < g_arp_cache[oldest_idx].updated) oldest_idx = i;
    }
    int idx = free_idx >= 0 ? free_idx : oldest_idx;
    g_arp_cache[idx].valid = 1;
    g_arp_cache[idx].ip = ip_net;
    memcpy(g_arp_cache[idx].mac, mac, 6);
    g_arp_cache[idx].updated = now;

    int is_gw = (g_has_default_gw4 && ip_net == g_default_gw4);
    for (int i = 0; !is_gw && i < g_routes4_count; i++) {
        if (g_routes4[i].valid && g_routes4[i].gw == ip_net) is_gw = 1;
    }
    if (is_gw) {
        char ipbuf[INET_ADDRSTRLEN] = {0};
        char msg[160];
        inet_ntop(AF_INET, &ip_net, ipbuf, sizeof(ipbuf));
        snprintf(msg, sizeof(msg), "[v2-tun2tap] ARP 已学到网关 %s -> %02x:%02x:%02x:%02x:%02x:%02x",
                 ipbuf, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        n2n_ohos_log(2, msg);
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

static uint32_t prefix_to_mask_net(uint8_t prefixlen) {
    if (prefixlen == 0) return 0;
    if (prefixlen >= 32) return 0xFFFFFFFFU;
    return htonl(0xFFFFFFFFU << (32 - prefixlen));
}

static void parse_custom_routes4(const char *spec) {
    g_routes4_count = 0;
    memset(g_routes4, 0, sizeof(g_routes4));
    if (!spec || spec[0] == '\0') return;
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
            struct in_addr net_addr, gw_addr;
            if (inet_pton(AF_INET, item, &net_addr) == 1 &&
                inet_pton(AF_INET, comma + 1, &gw_addr) == 1) {
                int plen = atoi(slash + 1);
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
        if (r->valid && (dst_ip & r->mask) == r->net && (int)r->prefixlen > best_plen) {
            best_plen = (int)r->prefixlen;
            best_gw = r->gw;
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
    buf[12] = 0x08; buf[13] = 0x06;
    buf[14] = 0x00; buf[15] = 0x01;
    buf[16] = 0x08; buf[17] = 0x00;
    buf[18] = 6; buf[19] = 4;
    buf[20] = 0x00; buf[21] = 0x01;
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
    buf[20] = 0x00; buf[21] = 0x02;
    memcpy(buf + 22, device->mac_addr, 6);
    memcpy(buf + 28, &device->ip_addr, 4);
    memcpy(buf + 32, dst_mac, 6);
    memcpy(buf + 38, &dst_ip_net, 4);
    return 42;
}

static void arp_probe_once_per_sec(const tuntap_dev *tuntap, uint32_t target_ip_net) {
    static uint32_t last_ip = 0;
    static time_t last_time = 0;
    time_t now = time(NULL);
    if (last_ip == target_ip_net && (now - last_time) < 1) return;
    last_ip = target_ip_net;
    last_time = now;
    uint8_t req[64];
    int req_len = build_arp_request(req, tuntap, target_ip_net);
    enqueue_ctrl_frame(req, req_len);
}

void tuntap_prewarm_gateways(const tuntap_dev *device) {
    if (!device || device->ip_addr == 0 || g_gw_prewarmed) return;
    g_gw_prewarmed = 1;
    uint32_t sent[MAX_CUSTOM_ROUTES + 1];
    int sent_count = 0;
    if (g_has_default_gw4 && g_default_gw4 != 0) {
        uint8_t req[64];
        enqueue_ctrl_frame(req, build_arp_request(req, device, g_default_gw4));
        sent[sent_count++] = g_default_gw4;
    }
    for (int i = 0; i < g_routes4_count; i++) {
        if (!g_routes4[i].valid || g_routes4[i].gw == 0) continue;
        uint32_t gw = g_routes4[i].gw;
        int dup = 0;
        for (int j = 0; j < sent_count; j++) {
            if (sent[j] == gw) { dup = 1; break; }
        }
        if (!dup && sent_count < MAX_CUSTOM_ROUTES + 1) {
            uint8_t req[64];
            enqueue_ctrl_frame(req, build_arp_request(req, device, gw));
            sent[sent_count++] = gw;
        }
    }
}

int tuntap_open(tuntap_dev *device, char *dev, const char *address_mode, char *device_ip,
                char *device_mask, const char *device_mac, int mtu) {
    (void)address_mode;
    if (!device) return -1;
    int tun_fd = n2n_ohos_get_tun_fd();
    if (tun_fd < 0) return -1;

    memset(g_arp_cache, 0, sizeof(g_arp_cache));
    g_last_arp_valid = 0;
    g_ctrl_head = g_ctrl_tail = 0;
    g_gw_prewarmed = 0;

    const n2n_ohos_config_t *ocfg = n2n_ohos_get_config();
    g_has_default_gw4 = 0;
    if (ocfg && ocfg->default_gw4[0] != '\0') {
        struct in_addr gw4;
        if (inet_pton(AF_INET, ocfg->default_gw4, &gw4) == 1) {
            g_default_gw4 = gw4.s_addr;
            g_has_default_gw4 = 1;
        }
    }
    parse_custom_routes4(ocfg ? ocfg->routes : NULL);

    int flags = fcntl(tun_fd, F_GETFL, 0);
    if (flags >= 0) fcntl(tun_fd, F_SETFL, flags | O_NONBLOCK);

    char clean_ip[64] = {0};
    if (device_ip && device_ip[0] != '\0') {
        strncpy(clean_ip, device_ip, sizeof(clean_ip) - 1);
        char *slash = strchr(clean_ip, '/');
        if (slash) *slash = '\0';
    }

    memset(device, 0, sizeof(tuntap_dev));
    device->fd = tun_fd;
    device->mtu = (uint16_t)(mtu > 0 ? mtu : 1290);
    device->ip_addr = clean_ip[0] ? inet_addr(clean_ip) : 0;
    device->device_mask = device_mask ? inet_addr(device_mask) : htonl(0xFFFFFF00U);
    strncpy(device->dev_name, dev ? dev : "ohos-tun", N2N_IFNAMSIZ - 1);

    if (device_mac && device_mac[0] != '\0') {
        str2mac(device->mac_addr, device_mac);
    }
    if ((device->mac_addr[0] | device->mac_addr[1] | device->mac_addr[2] |
         device->mac_addr[3] | device->mac_addr[4] | device->mac_addr[5]) == 0) {
        srand((unsigned int)(time(NULL) ^ getpid()));
        device->mac_addr[0] = 0x02;
        for (int i = 1; i < 6; i++) device->mac_addr[i] = (uint8_t)(rand() & 0xFF);
    }

    char msg[192];
    snprintf(msg, sizeof(msg), "[v2-tun2tap] 初始化: ip=%s mask=%s routes=%d",
             clean_ip[0] ? clean_ip : "-", device_mask ? device_mask : "-", g_routes4_count);
    n2n_ohos_log(2, msg);
    return tun_fd;
}

int tuntap_read(struct tuntap_dev *tuntap, unsigned char *buf, int len) {
    if (!tuntap || !buf || len <= ETH_HDR_LEN) return -1;

    int ctrl_len = dequeue_ctrl_frame(buf, len);
    if (ctrl_len > 0) {
        n2n_ohos_add_tx((uint64_t)ctrl_len);
        return ctrl_len;
    }

    uint8_t ip_buf[FRAME_MAX_LEN];
    int max_ip = len - ETH_HDR_LEN;
    if (max_ip > FRAME_MAX_LEN) max_ip = FRAME_MAX_LEN;

    ssize_t nread = read(tuntap->fd, ip_buf, (size_t)max_ip);
    if (nread <= 0) return (int)nread;

    uint8_t version = (uint8_t)(ip_buf[0] >> 4);
    if (version == 4 && nread >= 20) {
        uint32_t dst_ip;
        uint8_t dst_mac[6];
        memcpy(&dst_ip, ip_buf + 16, 4);

        uint32_t next_hop = dst_ip;
        if (tuntap->ip_addr != 0 && (tuntap->ip_addr & tuntap->device_mask) != (dst_ip & tuntap->device_mask)) {
            uint32_t route_gw = 0;
            if (lookup_route4_gw(dst_ip, &route_gw)) {
                next_hop = route_gw;
            } else if (g_has_default_gw4) {
                next_hop = g_default_gw4;
            }
        }

        if (!arp_lookup(next_hop, dst_mac)) {
            arp_probe_once_per_sec(tuntap, next_hop);
            memcpy(dst_mac, BROADCAST_MAC, 6);
        }

        memcpy(buf, dst_mac, 6);
        memcpy(buf + 6, tuntap->mac_addr, 6);
        buf[12] = 0x08; buf[13] = 0x00;
        memcpy(buf + ETH_HDR_LEN, ip_buf, (size_t)nread);
        n2n_ohos_add_tx((uint64_t)(nread + ETH_HDR_LEN));
        return (int)nread + ETH_HDR_LEN;
    }

    return 0;
}

int tuntap_write(struct tuntap_dev *tuntap, unsigned char *buf, int len) {
    if (!tuntap || !buf || len < ETH_HDR_LEN) return 0;

    uint16_t eth_type = (uint16_t)((buf[12] << 8) | buf[13]);
    const uint8_t *src_mac = buf + 6;
    const uint8_t *payload = buf + ETH_HDR_LEN;
    int payload_len = len - ETH_HDR_LEN;
    n2n_ohos_add_rx((uint64_t)len);

    if (eth_type == ETH_TYPE_ARP && payload_len >= 28) {
        uint16_t op = (uint16_t)((payload[6] << 8) | payload[7]);
        uint32_t sender_ip, target_ip;
        memcpy(&sender_ip, payload + 14, 4);
        memcpy(&target_ip, payload + 24, 4);
        arp_update(sender_ip, payload + 8);
        if (op == 1 && tuntap->ip_addr != 0 && target_ip == tuntap->ip_addr) {
            uint8_t reply[64];
            enqueue_ctrl_frame(reply, build_arp_reply(reply, tuntap, payload + 8, sender_ip));
        }
        return len;
    }

    if (eth_type == ETH_TYPE_IPV4 && payload_len >= 20) {
        uint32_t src_ip;
        memcpy(&src_ip, payload + 12, 4);
        if (tuntap->ip_addr != 0 && (tuntap->ip_addr & tuntap->device_mask) == (src_ip & tuntap->device_mask)) {
            arp_update(src_ip, src_mac);
        }
        (void)write(tuntap->fd, payload, (size_t)payload_len);
        return len;
    }

    return len;
}

void tuntap_close(struct tuntap_dev *device) {
    if (device) device->fd = -1;
}

void tuntap_get_address(struct tuntap_dev *device) {
    (void)device;
}
