import { connection, vpnExtension, VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { commonEventManager, BusinessError } from '@kit.BasicServicesKit';
import { notificationManager } from '@kit.NotificationKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import n2nNative from 'libn2n_ohos.so';
import {
  N2nProfile,
  DEFAULT_PROFILE,
  buildRoutesFromProfile,
  formatIpv4Cidr,
  normalizeProfile,
  splitCidr
} from '../model/N2nProfile';

const DOMAIN = 0xFF00;
const TAG = 'N2N6_VPN';
const NOTIFY_ID = 2026;

export const EVENT_VPN_STATE = 'com.sinnerliu.n2n6hos.VPN_STATE';
export const EVENT_VPN_LOG = 'com.sinnerliu.n2n6hos.VPN_LOG';
export const EVENT_VPN_STATS = 'com.sinnerliu.n2n6hos.VPN_STATS';
export const EVENT_VPN_PEERS = 'com.sinnerliu.n2n6hos.VPN_PEERS';
export const EVENT_VPN_QUERY_PEERS = 'com.sinnerliu.n2n6hos.VPN_QUERY_PEERS';
export const EVENT_UI_VISIBILITY = 'com.sinnerliu.n2n6hos.UI_VISIBILITY';

function formatRate(bytesPerSec: number): string {
  if (bytesPerSec < 1024) {
    return `${Math.round(bytesPerSec)} B/s`;
  }
  if (bytesPerSec < 1024 * 1024) {
    return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  }
  return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
}

export default class N2nVpnExtAbility extends VpnExtensionAbility {
  private vpnConn: vpnExtension.VpnConnection | null = null;
  private tunFd: number = -1;
  private statsTimer: number = -1;
  private lastTxBytes: number = 0;
  private lastRxBytes: number = 0;
  private lastStatsTime: number = 0;
  private tickCount: number = 0;
  private currentProfileName: string = '默认配置';
  private currentVirtualIp: string = '';
  private connectedSince: number = 0;
  private isUiVisible: boolean = true;
  private isVpnRunning: boolean = false;
  private querySub: commonEventManager.CommonEventSubscriber | null = null;
  private visibilitySub: commonEventManager.CommonEventSubscriber | null = null;
  private netConn: connection.NetConnection | null = null;
  private lastNetType: string = '';

  onCreate(want: Want): void {
    hilog.info(DOMAIN, TAG, 'N2nVpnExtAbility onCreate');
    this.registerPeerQueryListener();
    this.registerVisibilityListener();
    this.registerNetWatcher();
    const profileJson = want.parameters?.['profile'] as string | undefined;
    let profile: N2nProfile = DEFAULT_PROFILE;
    if (profileJson) {
      try {
        profile = normalizeProfile(JSON.parse(profileJson) as Partial<N2nProfile>);
      } catch (e) {
        hilog.error(DOMAIN, TAG, '解析配置失败，使用默认配置');
      }
    }
    this.startVpn(profile);
  }

  private emitState(state: string, detail: string): void {
    commonEventManager.publish(EVENT_VPN_STATE, {
      parameters: {
        state: state,
        detail: detail
      }
    }, (err: BusinessError) => {
      if (err) {
        hilog.warn(DOMAIN, TAG, '发布状态事件失败: %{public}d', err.code);
      }
    });
  }

  private emitLog(level: number, msg: string): void {
    commonEventManager.publish(EVENT_VPN_LOG, {
      parameters: {
        level: level,
        msg: msg
      }
    }, (_err: BusinessError) => {
      // 忽略日志广播异常
    });
  }

  private emitStats(txSpeed: number, rxSpeed: number, txTotal: number, rxTotal: number, uptimeSec: number): void {
    commonEventManager.publish(EVENT_VPN_STATS, {
      parameters: {
        txSpeed: txSpeed,
        rxSpeed: rxSpeed,
        txTotal: txTotal,
        rxTotal: rxTotal,
        uptimeSec: uptimeSec
      }
    }, (_err: BusinessError) => {
      // 忽略统计广播异常
    });
  }

  private getNetTypeLabel(caps: connection.NetCapabilities): string {
    if (!caps.bearerTypes || caps.bearerTypes.length === 0) {
      return '未知网络';
    }
    const bt = caps.bearerTypes[0];
    if (bt === connection.NetBearType.BEARER_WIFI) {
      return 'Wi-Fi';
    }
    if (bt === connection.NetBearType.BEARER_CELLULAR) {
      return '蜂窝网络 (4G/5G)';
    }
    if (bt === connection.NetBearType.BEARER_ETHERNET) {
      return '以太网';
    }
    return '其他网络';
  }

  private registerNetWatcher(): void {
    try {
      this.netConn = connection.createNetConnection();
      this.netConn.on('netCapabilitiesChange', (info: connection.NetCapabilityInfo) => {
        const netLabel = this.getNetTypeLabel(info.netCap);
        if (this.lastNetType.length > 0 && this.lastNetType !== netLabel) {
          this.emitLog(2, `检测到网络切换：${this.lastNetType} → ${netLabel}，隧道将自动保活重注册`);
        }
        this.lastNetType = netLabel;
      });
      this.netConn.on('netLost', () => {
        this.emitLog(1, '当前物理网络已断开，等待网络恢复...');
      });
      this.netConn.on('netAvailable', () => {
        if (this.lastNetType.length > 0) {
          this.emitLog(2, `物理网络已就绪（${this.lastNetType}），保持 n2n6 隧道运行`);
        }
      });
      this.netConn.register((err: BusinessError) => {
        if (err) {
          hilog.warn(DOMAIN, TAG, '注册网络切换监听失败: %{public}d %{public}s', err.code, err.message);
        }
      });
    } catch (_err) {
      // 忽略监听注册异常
    }
  }

  private emitPeersFromMgmt(): void {
    try {
      const raw = n2nNative.queryMgmt();
      commonEventManager.publish(EVENT_VPN_PEERS, {
        parameters: {
          raw: raw
        }
      }, (_err: BusinessError) => {
        // 忽略设备列表广播异常
      });
    } catch (_err) {
      // 忽略查询异常
    }
  }

  private registerPeerQueryListener(): void {
    commonEventManager.createSubscriber({ events: [EVENT_VPN_QUERY_PEERS] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.querySub = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError) => {
        this.emitPeersFromMgmt();
      });
    });
  }

  private registerVisibilityListener(): void {
    commonEventManager.createSubscriber({ events: [EVENT_UI_VISIBILITY] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.visibilitySub = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError, data) => {
        const visible = (data.parameters?.['visible'] as boolean | undefined) ?? true;
        this.isUiVisible = visible;
        if (!this.isVpnRunning) {
          return;
        }
        if (visible) {
          this.startStatsLoop(false);
          this.emitPeersFromMgmt();
        } else {
          // 后台/息屏时停掉高频定时器与广播，仅保留底层隧道与静态常驻通知
          this.stopStatsLoop();
          this.publishStaticRunningNotification();
        }
      });
    });
  }

  private publishStaticRunningNotification(): void {
    const req: notificationManager.NotificationRequest = {
      id: NOTIFY_ID,
      notificationSlotType: notificationManager.SlotType.CONTENT_INFORMATION,
      isOngoing: true,
      content: {
        notificationContentType: notificationManager.ContentType.NOTIFICATION_CONTENT_BASIC_TEXT,
        normal: {
          title: `n2n6 运行中 · ${this.currentProfileName}`,
          text: '后台保活运行中',
          additionalText: this.currentVirtualIp
        }
      }
    };
    notificationManager.publish(req).catch((err: BusinessError) => {
      hilog.warn(DOMAIN, TAG, '更新后台静态通知失败: %{public}d', err.code);
    });
  }

  private publishRunningNotification(txSpeed: number, rxSpeed: number): void {
    const req: notificationManager.NotificationRequest = {
      id: NOTIFY_ID,
      notificationSlotType: notificationManager.SlotType.CONTENT_INFORMATION,
      isOngoing: true,
      content: {
        notificationContentType: notificationManager.ContentType.NOTIFICATION_CONTENT_BASIC_TEXT,
        normal: {
          title: `n2n6 运行中 · ${this.currentProfileName}`,
          text: `↑ ${formatRate(txSpeed)}   ↓ ${formatRate(rxSpeed)}`,
          additionalText: this.currentVirtualIp
        }
      }
    };
    notificationManager.publish(req).catch((err: BusinessError) => {
      hilog.warn(DOMAIN, TAG, '发布运行通知失败: %{public}d %{public}s', err.code, err.message);
    });
  }

  private cancelRunningNotification(): void {
    notificationManager.cancel(NOTIFY_ID).catch((err: BusinessError) => {
      hilog.warn(DOMAIN, TAG, '取消运行通知失败: %{public}d', err.code);
    });
  }

  private startStatsLoop(resetStartTime: boolean = true): void {
    this.stopStatsLoop();
    const initStats = n2nNative.getStats();
    this.lastTxBytes = initStats.txBytes;
    this.lastRxBytes = initStats.rxBytes;
    this.lastStatsTime = Date.now();
    if (resetStartTime || this.connectedSince === 0) {
      this.connectedSince = Date.now();
    }
    this.tickCount = 0;

    if (!this.isUiVisible) {
      this.publishStaticRunningNotification();
      return;
    }

    this.publishRunningNotification(0, 0);

    this.statsTimer = setInterval(() => {
      const now = Date.now();
      const dt = Math.max(0.2, (now - this.lastStatsTime) / 1000);
      const s = n2nNative.getStats();
      const txSpeed = Math.max(0, (s.txBytes - this.lastTxBytes) / dt);
      const rxSpeed = Math.max(0, (s.rxBytes - this.lastRxBytes) / dt);
      const uptimeSec = this.connectedSince > 0 ? Math.floor((now - this.connectedSince) / 1000) : 0;

      this.lastTxBytes = s.txBytes;
      this.lastRxBytes = s.rxBytes;
      this.lastStatsTime = now;
      this.tickCount++;

      this.emitStats(txSpeed, rxSpeed, s.txBytes, s.rxBytes, uptimeSec);

      // 每 3 秒更新一次通知栏和设备列表，兼顾保活提示与省电
      if (this.tickCount % 3 === 0) {
        this.publishRunningNotification(txSpeed, rxSpeed);
        this.emitPeersFromMgmt();
      }
    }, 1000);
  }

  private stopStatsLoop(): void {
    if (this.statsTimer !== -1) {
      clearInterval(this.statsTimer);
      this.statsTimer = -1;
    }
  }

  private startVpn(profile: N2nProfile): void {
    this.vpnConn = vpnExtension.createVpnConnection(this.context);

    const ipv4Cidr = formatIpv4Cidr(profile);
    this.currentProfileName = profile.name || '默认配置';
    this.currentVirtualIp = ipv4Cidr || profile.ipv6 || '';

    const addresses: vpnExtension.LinkAddress[] = [];
    const v4 = splitCidr(ipv4Cidr);
    if (v4) {
      addresses.push({
        address: { address: v4[0], family: 1 },
        prefixLength: v4[1]
      });
    }
    const v6 = splitCidr(profile.ipv6);
    if (v6) {
      addresses.push({
        address: { address: v6[0], family: 2 },
        prefixLength: v6[1]
      });
    }

    if (addresses.length === 0) {
      this.emitState('error', '请至少配置一个有效的 IPv4 或 IPv6 虚拟地址');
      return;
    }

    const parsedRoutes = buildRoutesFromProfile(profile);
    // 鸿蒙内核 RouteInfo 的 gateway 置空并设 hasGateway: false，确保所有匹配网段都稳定进入 vpn-tun；
    // 真正的 n2n 下一跳网关（含自定义子网 via 网关）通过 routes 参数传递给用户态 tuntap_ohos.c 处理。
    const routes: vpnExtension.RouteInfo[] = parsedRoutes.map((r) => {
      const info: vpnExtension.RouteInfo = {
        interface: 'vpn-tun',
        destination: {
          address: { address: r.address, family: r.family },
          prefixLength: r.prefixLength
        },
        gateway: { address: r.family === 2 ? '::' : '0.0.0.0', family: r.family },
        hasGateway: false,
        isDefaultRoute: r.isDefaultRoute
      };
      return info;
    });

    const routeSpecList: string[] = [];
    const routeLogList: string[] = [];
    for (let i = 0; i < parsedRoutes.length; i++) {
      const r = parsedRoutes[i];
      if (r.gateway.length > 0) {
        routeSpecList.push(`${r.address}/${r.prefixLength},${r.gateway}`);
        routeLogList.push(`${r.address}/${r.prefixLength} -> ${r.gateway}`);
      } else {
        routeLogList.push(`${r.address}/${r.prefixLength} -> tun`);
      }
    }
    const routeSpecs = routeSpecList.join(';');
    this.emitLog(2, `下发 VPN 路由(${routes.length}): ${routeLogList.join(', ') || '无'}`);

    const dnsList: string[] = [];
    if (profile.dnsServer.trim().length > 0) {
      const rawDns = profile.dnsServer.split(/[,，\s]+/);
      for (let i = 0; i < rawDns.length; i++) {
        const d = rawDns[i].trim();
        if (d.length > 0) {
          dnsList.push(d);
        }
      }
    }

    const config: vpnExtension.VpnConfig = {
      addresses: addresses,
      routes: routes,
      dnsAddresses: dnsList.length > 0 ? dnsList : undefined,
      mtu: profile.mtu > 0 ? profile.mtu : 1290
    };

    this.emitState('starting', '正在创建虚拟网卡...');
    this.vpnConn.create(config).then((fd: number) => {
      this.tunFd = fd;
      hilog.info(DOMAIN, TAG, 'TUN 创建成功 fd=%{public}d', fd);

      const rc = n2nNative.startEdge(
        {
          community: profile.community,
          key: profile.key,
          cipher: profile.cipher,
          supernode: profile.supernode,
          supernode2: profile.supernode2,
          ipv4: ipv4Cidr,
          ipv6: profile.ipv6,
          defaultGateway: profile.defaultGateway,
          defaultGateway6: profile.defaultGateway6,
          routes: routeSpecs,
          mac: profile.mac,
          ipFamily: profile.ipFamily,
          localPort: profile.localPort,
          traceLevel: profile.traceLevel,
          mtu: profile.mtu,
          enableMulticast: profile.enableMulticast,
          enableCompress: profile.enableCompress,
          enableRouting: profile.enableRouting
        },
        fd,
        {
          onProtectFd: (sockFd: number): boolean => {
            if (!this.vpnConn) {
              return false;
            }
            this.vpnConn.protect(sockFd).then(() => {
              hilog.info(DOMAIN, TAG, 'protect socket=%{public}d 成功', sockFd);
            }).catch((err: BusinessError) => {
              hilog.error(DOMAIN, TAG, 'protect socket=%{public}d 失败: %{public}s', sockFd, err.message);
            });
            return true;
          },
          onLog: (level: number, msg: string): void => {
            this.emitLog(level, msg);
          },
          onStateChange: (state: string, detail: string): void => {
            this.emitState(state, detail);
            if (state === 'running') {
              this.isVpnRunning = true;
              this.startStatsLoop(true);
            } else if (state === 'stopped' || state === 'error') {
              this.isVpnRunning = false;
              this.stopStatsLoop();
              this.cancelRunningNotification();
            }
          }
        }
      );

      if (rc !== 0) {
        this.emitState('error', `启动 n2n 核心失败，错误码: ${rc}`);
      }
    }).catch((err: BusinessError) => {
      hilog.error(DOMAIN, TAG, '创建 VPN 失败: %{public}s', JSON.stringify(err));
      this.emitState('error', `创建 VPN 失败: ${err.message}`);
    });
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'N2nVpnExtAbility onDestroy');
    this.isVpnRunning = false;
    this.stopStatsLoop();
    this.cancelRunningNotification();
    if (this.querySub) {
      commonEventManager.unsubscribe(this.querySub, () => {});
      this.querySub = null;
    }
    if (this.visibilitySub) {
      commonEventManager.unsubscribe(this.visibilitySub, () => {});
      this.visibilitySub = null;
    }
    if (this.netConn) {
      this.netConn.unregister(() => {});
      this.netConn = null;
    }
    n2nNative.stopEdge();
    if (this.vpnConn) {
      this.vpnConn.destroy().catch((err: BusinessError) => {
        hilog.warn(DOMAIN, TAG, '销毁 VPN 失败: %{public}s', err.message);
      });
      this.vpnConn = null;
    }
    this.tunFd = -1;
    this.connectedSince = 0;
    this.emitStats(0, 0, 0, 0, 0);
    this.emitState('stopped', '已断开连接');
  }
}
