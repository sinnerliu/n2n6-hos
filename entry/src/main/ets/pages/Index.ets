import { vpnExtension } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { commonEventManager, BusinessError } from '@kit.BasicServicesKit';
import { N2nProfile, DEFAULT_PROFILE } from '../model/N2nProfile';
import { EVENT_VPN_STATE, EVENT_VPN_LOG } from '../vpnability/N2nVpnExtAbility';

@Entry
@Component
struct Index {
  @State community: string = DEFAULT_PROFILE.community;
  @State keyStr: string = DEFAULT_PROFILE.key;
  @State cipher: string = DEFAULT_PROFILE.cipher;
  @State supernode: string = DEFAULT_PROFILE.supernode;
  @State ipv4: string = DEFAULT_PROFILE.ipv4;
  @State ipv6: string = DEFAULT_PROFILE.ipv6;
  @State defaultGateway: string = DEFAULT_PROFILE.defaultGateway;
  @State defaultGateway6: string = DEFAULT_PROFILE.defaultGateway6;
  @State enableDefaultRoute: boolean = DEFAULT_PROFILE.enableDefaultRoute;
  @State customRoutes: string = DEFAULT_PROFILE.customRoutes;
  @State mtuStr: string = `${DEFAULT_PROFILE.mtu}`;

  @State statusText: string = '未连接';
  @State statusDetail: string = '';
  @State isConnected: boolean = false;
  @State logs: string[] = [];

  private stateSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private logSubscriber: commonEventManager.CommonEventSubscriber | null = null;

  aboutToAppear(): void {
    this.subscribeEvents();
  }

  aboutToDisappear(): void {
    if (this.stateSubscriber) {
      commonEventManager.unsubscribe(this.stateSubscriber, () => {});
      this.stateSubscriber = null;
    }
    if (this.logSubscriber) {
      commonEventManager.unsubscribe(this.logSubscriber, () => {});
      this.logSubscriber = null;
    }
  }

  private subscribeEvents(): void {
    commonEventManager.createSubscriber({ events: [EVENT_VPN_STATE] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.stateSubscriber = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError, data) => {
        const state = data.parameters?.['state'] as string | undefined;
        const detail = data.parameters?.['detail'] as string | undefined;
        if (state === 'running') {
          this.isConnected = true;
          this.statusText = '已连接';
        } else if (state === 'starting') {
          this.statusText = '连接中...';
        } else if (state === 'error') {
          this.isConnected = false;
          this.statusText = '连接异常';
        } else {
          this.isConnected = false;
          this.statusText = '未连接';
        }
        this.statusDetail = detail ?? '';
      });
    });

    commonEventManager.createSubscriber({ events: [EVENT_VPN_LOG] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.logSubscriber = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError, data) => {
        const msg = data.parameters?.['msg'] as string | undefined;
        if (msg) {
          this.logs.unshift(msg);
          if (this.logs.length > 80) {
            this.logs.pop();
          }
        }
      });
    });
  }

  private buildProfile(): N2nProfile {
    const mtuVal = Number.parseInt(this.mtuStr, 10);
    return {
      community: this.community.trim(),
      key: this.keyStr,
      cipher: this.cipher.trim() || 'aes',
      supernode: this.supernode.trim(),
      ipv4: this.ipv4.trim(),
      ipv6: this.ipv6.trim(),
      defaultGateway: this.defaultGateway.trim(),
      defaultGateway6: this.defaultGateway6.trim(),
      enableDefaultRoute: this.enableDefaultRoute,
      customRoutes: this.customRoutes,
      mtu: Number.isNaN(mtuVal) || mtuVal <= 0 ? 1380 : mtuVal,
      enableMulticast: false,
      enableCompress: false,
      enableRouting: false
    };
  }

  private toggleVpn(): void {
    const want: Want = {
      bundleName: 'com.sinnerliu.n2n6hos',
      abilityName: 'N2nVpnExtAbility',
      parameters: {
        profile: JSON.stringify(this.buildProfile())
      }
    };

    if (!this.isConnected) {
      this.statusText = '正在启动...';
      vpnExtension.startVpnExtensionAbility(want).catch((err: BusinessError) => {
        this.statusText = '启动失败';
        this.statusDetail = err.message;
      });
    } else {
      this.statusText = '正在断开...';
      vpnExtension.stopVpnExtensionAbility(want).then(() => {
        this.isConnected = false;
        this.statusText = '未连接';
      }).catch((err: BusinessError) => {
        this.statusDetail = err.message;
      });
    }
  }

  build() {
    Scroll() {
      Column({ space: 12 }) {
        Row() {
          Column({ space: 4 }) {
            Text('n2n6 鸿蒙客户端')
              .fontSize(22)
              .fontWeight(FontWeight.Bold)
            Text(`${this.statusText}${this.statusDetail ? ' · ' + this.statusDetail : ''}`)
              .fontSize(13)
              .fontColor(this.isConnected ? '#1677FF' : '#666666')
          }
          .alignItems(HorizontalAlign.Start)
          Blank()
          Button(this.isConnected ? '断开' : '连接')
            .backgroundColor(this.isConnected ? '#E5484D' : '#1677FF')
            .onClick(() => this.toggleVpn())
        }
        .width('100%')
        .padding(16)
        .backgroundColor('#F5F7FA')
        .borderRadius(12)

        Column({ space: 10 }) {
          Text('基础连接').fontSize(15).fontWeight(FontWeight.Medium).alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '中心节点 host:port', text: this.supernode })
            .onChange((v) => { this.supernode = v; })
          TextInput({ placeholder: '社区名称 (community)', text: this.community })
            .onChange((v) => { this.community = v; })
          TextInput({ placeholder: '加密密钥（可留空）', text: this.keyStr })
            .type(InputType.Password)
            .onChange((v) => { this.keyStr = v; })
          Row({ space: 8 }) {
            TextInput({ placeholder: '加密: aes/cc20/tf/none', text: this.cipher })
              .layoutWeight(1)
              .onChange((v) => { this.cipher = v; })
            TextInput({ placeholder: 'MTU', text: this.mtuStr })
              .width(96)
              .type(InputType.Number)
              .onChange((v) => { this.mtuStr = v; })
          }
        }
        .width('100%')
        .padding(14)
        .backgroundColor('#FFFFFF')
        .borderRadius(12)

        Column({ space: 10 }) {
          Text('虚拟地址与路由').fontSize(15).fontWeight(FontWeight.Medium).alignSelf(ItemAlign.Start)
          TextInput({ placeholder: 'IPv4 地址，例 192.168.254.10/24', text: this.ipv4 })
            .onChange((v) => { this.ipv4 = v; })
          TextInput({ placeholder: 'IPv6 地址（可选），例 fd00::10/64', text: this.ipv6 })
            .onChange((v) => { this.ipv6 = v; })
          TextInput({ placeholder: '默认 IPv4 网关，例 192.168.254.1', text: this.defaultGateway })
            .onChange((v) => { this.defaultGateway = v; })
          TextInput({ placeholder: '默认 IPv6 网关（可选）', text: this.defaultGateway6 })
            .onChange((v) => { this.defaultGateway6 = v; })
          Row() {
            Text('默认网段(0.0.0.0/0)走指定网关').fontSize(14)
            Blank()
            Toggle({ type: ToggleType.Switch, isOn: this.enableDefaultRoute })
              .onChange((isOn: boolean) => { this.enableDefaultRoute = isOn; })
          }
          .width('100%')
          TextArea({
            placeholder: '自定义子网路由（每行一条），例如：\n192.168.1.0/24\n10.10.0.0/16 via 192.168.254.2',
            text: this.customRoutes
          })
            .height(88)
            .onChange((v) => { this.customRoutes = v; })
        }
        .width('100%')
        .padding(14)
        .backgroundColor('#FFFFFF')
        .borderRadius(12)

        Column({ space: 6 }) {
          Text('运行日志').fontSize(15).fontWeight(FontWeight.Medium).alignSelf(ItemAlign.Start)
          if (this.logs.length === 0) {
            Text('暂无日志').fontSize(12).fontColor('#999999').alignSelf(ItemAlign.Start)
          } else {
            ForEach(this.logs, (line: string, idx: number) => {
              Text(line)
                .fontSize(11)
                .fontColor('#333333')
                .width('100%')
            }, (line: string, idx: number) => `${idx}_${line}`)
          }
        }
        .width('100%')
        .padding(14)
        .backgroundColor('#F5F7FA')
        .borderRadius(12)
      }
      .padding(16)
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#ECEFF4')
  }
}
