import { vpnExtension, VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { commonEventManager, BusinessError } from '@kit.BasicServicesKit';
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

export const EVENT_VPN_STATE = 'com.sinnerliu.n2n6hos.VPN_STATE';
export const EVENT_VPN_LOG = 'com.sinnerliu.n2n6hos.VPN_LOG';

export default class N2nVpnExtAbility extends VpnExtensionAbility {
  private vpnConn: vpnExtension.VpnConnection | null = null;
  private tunFd: number = -1;

  onCreate(want: Want): void {
    hilog.info(DOMAIN, TAG, 'N2nVpnExtAbility onCreate');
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

  private startVpn(profile: N2nProfile): void {
    this.vpnConn = vpnExtension.createVpnConnection(this.context);

    const ipv4Cidr = formatIpv4Cidr(profile);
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
    n2nNative.stopEdge();
    if (this.vpnConn) {
      this.vpnConn.destroy().catch((err: BusinessError) => {
        hilog.warn(DOMAIN, TAG, '销毁 VPN 失败: %{public}s', err.message);
      });
      this.vpnConn = null;
    }
    this.tunFd = -1;
    this.emitState('stopped', '已断开连接');
  }
}
