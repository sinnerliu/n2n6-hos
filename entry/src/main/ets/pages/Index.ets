import { vpnExtension } from '@kit.NetworkKit';
import { common, Want } from '@kit.AbilityKit';
import { commonEventManager, pasteboard, BusinessError } from '@kit.BasicServicesKit';
import { notificationManager } from '@kit.NotificationKit';
import {
  N2nProfile,
  CIPHER_OPTIONS,
  TRACE_LEVEL_OPTIONS,
  DEFAULT_PROFILE,
  cloneProfile,
  createEmptyProfile,
  formatIpv4Cidr,
  generateRandomMac,
  getCipherOption,
  getTraceLevelLabel
} from '../model/N2nProfile';
import { loadProfiles, saveProfiles } from '../model/ProfileStore';
import { EVENT_VPN_STATE, EVENT_VPN_LOG, EVENT_VPN_STATS } from '../vpnability/N2nVpnExtAbility';

const OHOS_BLUE = '#0A59F7';
const OHOS_BLUE_SOFT = '#E5EEFF';
const OHOS_BG = '#F1F3F5';
const OHOS_CARD = '#FFFFFF';
const OHOS_DANGER = '#E84026';
const OHOS_TEXT_PRIMARY = '#182431';
const OHOS_TEXT_SECONDARY = '#667085';

const CIPHER_SELECT_OPTIONS: SelectOption[] = CIPHER_OPTIONS.map((opt): SelectOption => {
  return { value: opt.label };
});
const TRACE_SELECT_OPTIONS: SelectOption[] = TRACE_LEVEL_OPTIONS.map((opt): SelectOption => {
  return { value: opt.label };
});

@Entry
@Component
struct Index {
  @State currentTab: number = 0;

  // 多配置列表与当前选中项
  @State profiles: N2nProfile[] = [cloneProfile(DEFAULT_PROFILE)];
  @State activeProfileId: string = DEFAULT_PROFILE.id;

  // 编辑态
  @State isEditing: boolean = false;
  @State isCreating: boolean = false;
  @State showMoreSettings: boolean = false;
  @State editId: string = '';
  @State editName: string = '';
  @State editSupernode: string = '';
  @State editSupernode2: string = '';
  @State editCommunity: string = '';
  @State editKey: string = '';
  @State editIpv4: string = '';
  @State editNetmask: string = '255.255.255.0';
  @State editCipherIndex: number = 0;
  @State editMtuStr: string = '1290';
  @State editIpv6: string = '';
  @State editIpFamily: number = 0; // 0 自动 / 4 IPv4 / 6 IPv6
  @State editLocalPortStr: string = '0';
  @State editDefaultGateway: string = '';
  @State editDefaultGateway6: string = '';
  @State editDnsServer: string = '';
  @State editMac: string = '';
  @State editEnableDefaultRoute: boolean = false;
  @State editCustomRoutes: string = '';
  @State editEnableRouting: boolean = true;
  @State editEnableMulticast: boolean = false;
  @State editTraceLevelIndex: number = 2;
  @State editTip: string = '';

  // 运行状态与日志
  @State statusText: string = '未连接';
  @State statusDetail: string = '点击上方按钮启动 n2n6 隧道';
  @State isConnected: boolean = false;
  @State logs: string[] = [];
  @State copyTip: string = '';

  // 实时网速与累计流量
  @State txSpeedText: string = '0 B/s';
  @State rxSpeedText: string = '0 B/s';
  @State txTotalText: string = '0 B';
  @State rxTotalText: string = '0 B';

  private stateSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private logSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private statsSubscriber: commonEventManager.CommonEventSubscriber | null = null;

  aboutToAppear(): void {
    this.initProfiles();
    this.subscribeEvents();
    this.requestNotificationPermission();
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
    if (this.statsSubscriber) {
      commonEventManager.unsubscribe(this.statsSubscriber, () => {});
      this.statsSubscriber = null;
    }
  }

  private requestNotificationPermission(): void {
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      notificationManager.isNotificationEnabled().then((enabled: boolean) => {
        if (!enabled) {
          notificationManager.requestEnableNotification(ctx).catch((_e: BusinessError) => {
            // 用户拒绝时忽略
          });
        }
      }).catch((_e: BusinessError) => {});
    } catch (_err) {
      // 忽略通知权限检查异常
    }
  }

  private formatSpeed(bytesPerSec: number): string {
    if (bytesPerSec < 1024) {
      return `${Math.round(bytesPerSec)} B/s`;
    }
    if (bytesPerSec < 1024 * 1024) {
      return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
    }
    return `${(bytesPerSec / (1024 * 1024)).toFixed(2)} MB/s`;
  }

  private formatBytes(bytes: number): string {
    if (bytes < 1024) {
      return `${Math.round(bytes)} B`;
    }
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(1)} KB`;
    }
    if (bytes < 1024 * 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  private async initProfiles(): Promise<void> {
    const ctx = getContext(this) as common.UIAbilityContext;
    const data = await loadProfiles(ctx);
    this.profiles = data.profiles;
    this.activeProfileId = data.activeId;
  }

  private async persistProfiles(): Promise<void> {
    const ctx = getContext(this) as common.UIAbilityContext;
    await saveProfiles(ctx, this.profiles, this.activeProfileId);
  }

  private getActiveProfile(): N2nProfile {
    for (let i = 0; i < this.profiles.length; i++) {
      if (this.profiles[i].id === this.activeProfileId) {
        return this.profiles[i];
      }
    }
    return this.profiles[0];
  }

  private getCipherIndex(cipher: string): number {
    for (let i = 0; i < CIPHER_OPTIONS.length; i++) {
      if (CIPHER_OPTIONS[i].value === cipher) {
        return i;
      }
    }
    return 0;
  }

  private getTraceIndex(level: number): number {
    for (let i = 0; i < TRACE_LEVEL_OPTIONS.length; i++) {
      if (TRACE_LEVEL_OPTIONS[i].value === level) {
        return i;
      }
    }
    return 2;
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
          this.txSpeedText = '0 B/s';
          this.rxSpeedText = '0 B/s';
        }
        this.statusDetail = detail ?? '';
      });
    });

    commonEventManager.createSubscriber({ events: [EVENT_VPN_STATS] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.statsSubscriber = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError, data) => {
        const txSpeed = (data.parameters?.['txSpeed'] as number | undefined) ?? 0;
        const rxSpeed = (data.parameters?.['rxSpeed'] as number | undefined) ?? 0;
        const txTotal = (data.parameters?.['txTotal'] as number | undefined) ?? 0;
        const rxTotal = (data.parameters?.['rxTotal'] as number | undefined) ?? 0;
        this.txSpeedText = this.formatSpeed(txSpeed);
        this.rxSpeedText = this.formatSpeed(rxSpeed);
        this.txTotalText = this.formatBytes(txTotal);
        this.rxTotalText = this.formatBytes(rxTotal);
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
          if (this.logs.length > 150) {
            this.logs.pop();
          }
        }
      });
    });
  }

  private openEditor(profile: N2nProfile | null): void {
    const target = profile ? cloneProfile(profile) : createEmptyProfile(this.profiles.length + 1);
    this.isCreating = profile === null;
    this.showMoreSettings = false;
    this.editId = target.id;
    this.editName = target.name;
    this.editSupernode = target.supernode;
    this.editSupernode2 = target.supernode2;
    this.editCommunity = target.community;
    this.editKey = target.key;
    this.editIpv4 = target.ipv4;
    this.editNetmask = target.netmask;
    this.editCipherIndex = this.getCipherIndex(target.cipher);
    this.editMtuStr = `${target.mtu}`;
    this.editIpv6 = target.ipv6;
    this.editIpFamily = target.ipFamily;
    this.editLocalPortStr = `${target.localPort}`;
    this.editDefaultGateway = target.defaultGateway;
    this.editDefaultGateway6 = target.defaultGateway6;
    this.editDnsServer = target.dnsServer;
    this.editMac = target.mac;
    this.editEnableDefaultRoute = target.enableDefaultRoute;
    this.editCustomRoutes = target.customRoutes;
    this.editEnableRouting = target.enableRouting;
    this.editEnableMulticast = target.enableMulticast;
    this.editTraceLevelIndex = this.getTraceIndex(target.traceLevel);
    this.editTip = '';
    this.isEditing = true;
  }

  private saveEditor(): void {
    const name = this.editName.trim();
    const supernode = this.editSupernode.trim();
    const community = this.editCommunity.trim();
    const cipherOpt = CIPHER_OPTIONS[this.editCipherIndex];
    const mtuVal = Number.parseInt(this.editMtuStr, 10);
    const localPortVal = Number.parseInt(this.editLocalPortStr, 10);

    if (!name) {
      this.editTip = '请填写配置名称';
      return;
    }
    if (!supernode) {
      this.editTip = '请填写中心节点地址 (host:port)';
      return;
    }
    if (!community) {
      this.editTip = '请填写组名 (community)';
      return;
    }
    if (cipherOpt.requireKey && this.editKey.length === 0) {
      this.editTip = `加密方式 ${cipherOpt.label} 需要填写密钥`;
      return;
    }

    const updated: N2nProfile = {
      id: this.editId,
      name: name,
      community: community,
      key: this.editKey,
      cipher: cipherOpt.value,
      supernode: supernode,
      supernode2: this.editSupernode2.trim(),
      ipv4: this.editIpv4.trim(),
      netmask: this.editNetmask.trim() || '255.255.255.0',
      ipv6: this.editIpv6.trim(),
      defaultGateway: this.editDefaultGateway.trim(),
      defaultGateway6: this.editDefaultGateway6.trim(),
      dnsServer: this.editDnsServer.trim(),
      mac: this.editMac.trim().length > 0 ? this.editMac.trim() : generateRandomMac(),
      ipFamily: this.editIpFamily,
      localPort: Number.isNaN(localPortVal) || localPortVal < 0 ? 0 : localPortVal,
      traceLevel: TRACE_LEVEL_OPTIONS[this.editTraceLevelIndex].value,
      enableDefaultRoute: this.editEnableDefaultRoute,
      customRoutes: this.editCustomRoutes,
      mtu: Number.isNaN(mtuVal) || mtuVal <= 0 ? 1290 : mtuVal,
      enableMulticast: this.editEnableMulticast,
      enableCompress: false,
      enableRouting: this.editEnableRouting
    };

    if (this.isCreating) {
      this.profiles = this.profiles.concat([updated]);
      this.activeProfileId = updated.id;
    } else {
      const next: N2nProfile[] = [];
      for (let i = 0; i < this.profiles.length; i++) {
        next.push(this.profiles[i].id === updated.id ? updated : this.profiles[i]);
      }
      this.profiles = next;
    }

    this.isEditing = false;
    this.editTip = '';
    this.persistProfiles();
  }

  private selectProfile(id: string): void {
    this.activeProfileId = id;
    this.persistProfiles();
  }

  private deleteProfile(id: string): void {
    if (this.profiles.length <= 1) {
      return;
    }
    const next: N2nProfile[] = this.profiles.filter((p) => p.id !== id);
    this.profiles = next;
    if (this.activeProfileId === id) {
      this.activeProfileId = next[0].id;
    }
    this.persistProfiles();
  }

  private copyLogs(): void {
    if (this.logs.length === 0) {
      return;
    }
    try {
      const text = this.logs.slice().reverse().join('\n');
      const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
      pasteboard.getSystemPasteboard().setData(data);
      this.copyTip = '已复制';
      setTimeout(() => {
        this.copyTip = '';
      }, 1500);
    } catch (_err) {
      this.copyTip = '复制失败';
    }
  }

  private toggleVpn(): void {
    const active = this.getActiveProfile();
    const cipherOpt = getCipherOption(active.cipher);

    const want: Want = {
      bundleName: 'com.sinnerliu.n2n6hos',
      abilityName: 'N2nVpnExtAbility',
      parameters: {
        profile: JSON.stringify(active)
      }
    };

    if (!this.isConnected) {
      if (!active.supernode.trim()) {
        this.statusText = '配置不完整';
        this.statusDetail = '请先在“连接配置”中填写中心节点';
        return;
      }
      if (cipherOpt.requireKey && active.key.length === 0) {
        this.statusText = '配置不完整';
        this.statusDetail = `${cipherOpt.label} 必须填写密钥`;
        return;
      }
      this.statusText = '连接中...';
      this.statusDetail = `正在启动 ${active.name}（${cipherOpt.label}）`;
      vpnExtension.startVpnExtensionAbility(want).catch((err: BusinessError) => {
        this.statusText = '启动失败';
        this.statusDetail = err.message;
      });
    } else {
      this.statusText = '断开中...';
      vpnExtension.stopVpnExtensionAbility(want).then(() => {
        this.isConnected = false;
        this.statusText = '未连接';
        this.statusDetail = '已断开 n2n6 隧道';
      }).catch((err: BusinessError) => {
        this.statusDetail = err.message;
      });
    }
  }

  @Builder
  StatusTab() {
    Column({ space: 12 }) {
      // 顶部紧凑标题栏 + 连接状态徽章
      Row() {
        Text('n2n6')
          .fontSize(24)
          .fontWeight(FontWeight.Bold)
          .fontColor(OHOS_TEXT_PRIMARY)
        Row({ space: 5 }) {
          Row()
            .width(7)
            .height(7)
            .borderRadius(4)
            .backgroundColor(this.isConnected ? '#12B76A' : '#98A2B3')
          Text(this.statusText)
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.isConnected ? '#027A48' : OHOS_TEXT_SECONDARY)
        }
        .padding({ left: 9, right: 10, top: 4, bottom: 4 })
        .backgroundColor(this.isConnected ? '#ECFDF3' : '#E5E7EB')
        .borderRadius(12)
        .margin({ left: 10 })

        Blank()
        Text('+ 新建')
          .fontSize(14)
          .fontColor(OHOS_BLUE)
          .fontWeight(FontWeight.Medium)
          .onClick(() => {
            this.currentTab = 1;
            this.openEditor(null);
          })
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 14, bottom: 2 })

      // 上部主视野：运行日志卡片（占据最大空间）
      Column({ space: 8 }) {
        Row() {
          Text('运行日志')
            .fontSize(15)
            .fontWeight(FontWeight.Medium)
            .fontColor(OHOS_TEXT_PRIMARY)
          if (this.statusDetail.length > 0) {
            Text(`· ${this.statusDetail}`)
              .fontSize(11)
              .fontColor(OHOS_TEXT_SECONDARY)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .layoutWeight(1)
              .margin({ left: 6, right: 8 })
          } else {
            Blank()
          }
          if (this.copyTip.length > 0) {
            Text(this.copyTip)
              .fontSize(12)
              .fontColor(OHOS_BLUE)
              .margin({ right: 10 })
          }
          Text('复制')
            .fontSize(13)
            .fontColor(OHOS_BLUE)
            .margin({ right: 14 })
            .onClick(() => this.copyLogs())
          Text('清空')
            .fontSize(13)
            .fontColor(OHOS_TEXT_SECONDARY)
            .onClick(() => {
              this.logs = [];
            })
        }
        .width('100%')
        .padding({ left: 4, right: 4 })

        Scroll() {
          Column({ space: 4 }) {
            if (this.logs.length === 0) {
              Text('暂无日志，点击下方“连接”后将显示启动参数与实时连接日志')
                .fontSize(12)
                .fontColor('#98A2B3')
                .width('100%')
            } else {
              ForEach(this.logs, (line: string, idx: number) => {
                Text(line)
                  .fontSize(11)
                  .fontFamily('monospace')
                  .fontColor('#E4E7EC')
                  .width('100%')
              }, (line: string, idx: number) => `${idx}_${line}`)
            }
          }
          .alignItems(HorizontalAlign.Start)
          .width('100%')
        }
        .layoutWeight(1)
        .width('100%')
        .padding(12)
        .backgroundColor('#181A20')
        .borderRadius(14)
      }
      .layoutWeight(1)
      .width('calc(100% - 32vp)')
      .padding(12)
      .backgroundColor(OHOS_CARD)
      .borderRadius(20)

      // 中部：当前配置摘要卡片（点击跳转配置列表）
      Row() {
        Column({ space: 4 }) {
          Row({ space: 6 }) {
            Text('当前配置')
              .fontSize(11)
              .fontColor(OHOS_BLUE)
              .backgroundColor(OHOS_BLUE_SOFT)
              .padding({ left: 6, right: 6, top: 2, bottom: 2 })
              .borderRadius(6)
            Text(this.getActiveProfile().name)
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
              .fontColor(OHOS_TEXT_PRIMARY)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          Text(`${this.getActiveProfile().supernode || '未填写中心节点'}  ·  ${formatIpv4Cidr(this.getActiveProfile()) || '未配 IPv4'}`)
            .fontSize(12)
            .fontColor(OHOS_TEXT_SECONDARY)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
          Text(`${getCipherOption(this.getActiveProfile().cipher).label}  ·  ${this.getActiveProfile().enableDefaultRoute ? '默认网段走指定网关' : '虚拟网段 / 自定义路由'}`)
            .fontSize(12)
            .fontColor(OHOS_TEXT_SECONDARY)
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)

        Text('切换 ›')
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .fontColor(OHOS_BLUE)
          .margin({ left: 8 })
      }
      .width('calc(100% - 32vp)')
      .padding({ left: 16, right: 16, top: 13, bottom: 13 })
      .backgroundColor(OHOS_CARD)
      .borderRadius(20)
      .onClick(() => {
        this.currentTab = 1;
      })

      // 底部拇指热区：左“连接/停止”按钮 + 右“实时速度”卡片
      Row({ space: 12 }) {
        Button({ type: ButtonType.Normal }) {
          Column({ space: 4 }) {
            Text(this.isConnected ? '停止连接' : '连接')
              .fontSize(19)
              .fontWeight(FontWeight.Bold)
              .fontColor('#FFFFFF')
            Text(this.isConnected ? '点击断开隧道' : '点击启动隧道')
              .fontSize(11)
              .fontColor('#E6EEFF')
          }
        }
        .layoutWeight(5)
        .height(86)
        .borderRadius(20)
        .backgroundColor(this.isConnected ? OHOS_DANGER : OHOS_BLUE)
        .shadow({
          radius: 14,
          color: this.isConnected ? '#33E84026' : '#330A59F7',
          offsetY: 5
        })
        .onClick(() => this.toggleVpn())

        Column({ space: 8 }) {
          Row() {
            Text('↑ 上传')
              .fontSize(12)
              .fontColor(OHOS_TEXT_SECONDARY)
            Blank()
            Text(this.txSpeedText)
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(OHOS_TEXT_PRIMARY)
          }
          .width('100%')

          Divider().color('#ECEFF3')

          Row() {
            Text('↓ 下载')
              .fontSize(12)
              .fontColor(OHOS_TEXT_SECONDARY)
            Blank()
            Text(this.rxSpeedText)
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(OHOS_TEXT_PRIMARY)
          }
          .width('100%')

          Text(`累计 ↑${this.txTotalText} / ↓${this.rxTotalText}`)
            .fontSize(10)
            .fontColor('#98A2B3')
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
            .width('100%')
        }
        .layoutWeight(6)
        .height(86)
        .justifyContent(FlexAlign.Center)
        .padding({ left: 14, right: 14, top: 8, bottom: 8 })
        .backgroundColor(OHOS_CARD)
        .borderRadius(20)
      }
      .width('calc(100% - 32vp)')
      .margin({ bottom: 12 })
    }
    .width('100%')
    .height('100%')
    .backgroundColor(OHOS_BG)
  }

  @Builder
  FormField(label: string, placeholder: string, value: string, onChanged: (v: string) => void,
            inputType: InputType = InputType.Normal) {
    Column({ space: 6 }) {
      Text(label)
        .fontSize(12)
        .fontColor(OHOS_TEXT_SECONDARY)
        .alignSelf(ItemAlign.Start)
      TextInput({ placeholder: placeholder, text: value })
        .type(inputType)
        .backgroundColor('#F5F7FA')
        .borderRadius(12)
        .height(42)
        .onChange(onChanged)
    }
    .width('100%')
  }

  @Builder
  ProfileEditor() {
    Column() {
      // 顶部栏
      Row() {
        Button('取消')
          .height(34)
          .fontSize(14)
          .fontColor(OHOS_TEXT_SECONDARY)
          .backgroundColor('#E5E7EB')
          .borderRadius(17)
          .onClick(() => {
            this.isEditing = false;
          })
        Blank()
        Text(this.isCreating ? '新增配置' : '更新配置')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(OHOS_TEXT_PRIMARY)
        Blank()
        Button('保存')
          .height(34)
          .fontSize(14)
          .fontColor('#FFFFFF')
          .backgroundColor(OHOS_BLUE)
          .borderRadius(17)
          .onClick(() => this.saveEditor())
      }
      .width('100%')
      .padding({ left: 16, right: 16, top: 12, bottom: 10 })

      Scroll() {
        Column({ space: 12 }) {
          if (this.editTip.length > 0) {
            Text(this.editTip)
              .fontSize(13)
              .fontColor(OHOS_DANGER)
              .width('100%')
              .padding({ left: 14, right: 14, top: 10, bottom: 10 })
              .backgroundColor('#FEECEB')
              .borderRadius(12)
          }

          // 基础连接分组卡片（仅 n2n6，无需版本选择）
          Column({ space: 12 }) {
            Text('基础连接 (n2n6)')
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor(OHOS_BLUE)
              .alignSelf(ItemAlign.Start)

            this.FormField('配置名称', '例如：家里 / 公司', this.editName, (v) => { this.editName = v; })
            this.FormField('中心节点', 'host:port，例如 1.2.3.4:10084', this.editSupernode,
              (v) => { this.editSupernode = v; })
            this.FormField('组名 (community)', '请输入组名', this.editCommunity,
              (v) => { this.editCommunity = v; })
            this.FormField('密钥', '选“不加密”时可留空', this.editKey,
              (v) => { this.editKey = v; }, InputType.Password)

            Row({ space: 10 }) {
              Column({ space: 6 }) {
                Text('IP 地址').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                TextInput({ placeholder: '192.168.163.12', text: this.editIpv4 })
                  .backgroundColor('#F5F7FA')
                  .borderRadius(12)
                  .height(42)
                  .onChange((v) => { this.editIpv4 = v; })
              }
              .layoutWeight(1)

              Column({ space: 6 }) {
                Text('子网掩码').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                TextInput({ placeholder: '255.255.255.0', text: this.editNetmask })
                  .backgroundColor('#F5F7FA')
                  .borderRadius(12)
                  .height(42)
                  .onChange((v) => { this.editNetmask = v; })
              }
              .layoutWeight(1)
            }
            .width('100%')
          }
          .width('100%')
          .padding(16)
          .backgroundColor(OHOS_CARD)
          .borderRadius(20)

          // 可折叠“更多设置”卡片
          Column({ space: 12 }) {
            Row() {
              Text('更多设置')
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor(OHOS_TEXT_PRIMARY)
              Blank()
              Text(this.showMoreSettings ? '收起 ▲' : '展开 ▼')
                .fontSize(13)
                .fontColor(OHOS_BLUE)
            }
            .width('100%')
            .onClick(() => {
              this.showMoreSettings = !this.showMoreSettings;
            })

            if (this.showMoreSettings) {
              Column({ space: 6 }) {
                Text('加密方式').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                Select(CIPHER_SELECT_OPTIONS)
                  .selected(this.editCipherIndex)
                  .value(CIPHER_OPTIONS[this.editCipherIndex].label)
                  .width('100%')
                  .height(42)
                  .backgroundColor('#F5F7FA')
                  .borderRadius(12)
                  .onSelect((index: number) => {
                    this.editCipherIndex = index;
                  })
              }
              .width('100%')

              this.FormField('中心节点 2（备用）', '可选 host:port', this.editSupernode2,
                (v) => { this.editSupernode2 = v; })

              Row({ space: 10 }) {
                Column({ space: 6 }) {
                  Text('MTU').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                  TextInput({ placeholder: '1290', text: this.editMtuStr })
                    .type(InputType.Number)
                    .backgroundColor('#F5F7FA')
                    .borderRadius(12)
                    .height(42)
                    .onChange((v) => { this.editMtuStr = v; })
                }
                .layoutWeight(1)

                Column({ space: 6 }) {
                  Text('本地端口').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                  TextInput({ placeholder: '0 (随机)', text: this.editLocalPortStr })
                    .type(InputType.Number)
                    .backgroundColor('#F5F7FA')
                    .borderRadius(12)
                    .height(42)
                    .onChange((v) => { this.editLocalPortStr = v; })
                }
                .layoutWeight(1)
              }
              .width('100%')

              this.FormField('IPv6 地址/前缀（可选）', '例如 fd00::10/64', this.editIpv6,
                (v) => { this.editIpv6 = v; })

              // 中心节点 DNS 地址族（鸿蒙分段单选风格）
              Column({ space: 6 }) {
                Text('中心节点 DNS 地址族')
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .alignSelf(ItemAlign.Start)
                Row({ space: 8 }) {
                  Button('自动')
                    .layoutWeight(1)
                    .height(34)
                    .fontSize(13)
                    .fontColor(this.editIpFamily === 0 ? '#FFFFFF' : OHOS_TEXT_PRIMARY)
                    .backgroundColor(this.editIpFamily === 0 ? OHOS_BLUE : '#F1F3F5')
                    .onClick(() => { this.editIpFamily = 0; })
                  Button('IPv4')
                    .layoutWeight(1)
                    .height(34)
                    .fontSize(13)
                    .fontColor(this.editIpFamily === 4 ? '#FFFFFF' : OHOS_TEXT_PRIMARY)
                    .backgroundColor(this.editIpFamily === 4 ? OHOS_BLUE : '#F1F3F5')
                    .onClick(() => { this.editIpFamily = 4; })
                  Button('IPv6')
                    .layoutWeight(1)
                    .height(34)
                    .fontSize(13)
                    .fontColor(this.editIpFamily === 6 ? '#FFFFFF' : OHOS_TEXT_PRIMARY)
                    .backgroundColor(this.editIpFamily === 6 ? OHOS_BLUE : '#F1F3F5')
                    .onClick(() => { this.editIpFamily = 6; })
                }
                .width('100%')
              }
              .width('100%')

              this.FormField('网关 IP', '例如 192.168.163.8', this.editDefaultGateway,
                (v) => { this.editDefaultGateway = v; })
              this.FormField('IPv6 网关（可选）', '例如 fd00::1', this.editDefaultGateway6,
                (v) => { this.editDefaultGateway6 = v; })
              this.FormField('DNS 服务器 IP（可选）', '多个用逗号分隔', this.editDnsServer,
                (v) => { this.editDnsServer = v; })
              Column({ space: 6 }) {
                Text('MAC 地址').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                Row({ space: 8 }) {
                  TextInput({ placeholder: '例如 02:3a:9f:a4:b3:eb', text: this.editMac })
                    .backgroundColor('#F5F7FA')
                    .borderRadius(12)
                    .height(42)
                    .layoutWeight(1)
                    .onChange((v) => { this.editMac = v; })
                  Button('随机')
                    .height(42)
                    .fontSize(13)
                    .fontColor(OHOS_BLUE)
                    .backgroundColor(OHOS_BLUE_SOFT)
                    .borderRadius(12)
                    .onClick(() => {
                      this.editMac = generateRandomMac();
                    })
                }
                .width('100%')
              }
              .width('100%')

              Row() {
                Text('默认网段走指定网关').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                Blank()
                Toggle({ type: ToggleType.Switch, isOn: this.editEnableDefaultRoute })
                  .selectedColor(OHOS_BLUE)
                  .onChange((isOn: boolean) => { this.editEnableDefaultRoute = isOn; })
              }
              .width('100%')

              Column({ space: 6 }) {
                Text('自定义子网路由（每行一条）')
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .alignSelf(ItemAlign.Start)
                TextArea({
                  placeholder: '例如：\n192.168.1.0/24\n10.10.0.0/16 via 192.168.163.8',
                  text: this.editCustomRoutes
                })
                  .backgroundColor('#F5F7FA')
                  .borderRadius(12)
                  .height(84)
                  .onChange((v) => { this.editCustomRoutes = v; })
              }
              .width('100%')

              Row() {
                Text('允许转发 (-r)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                Blank()
                Toggle({ type: ToggleType.Switch, isOn: this.editEnableRouting })
                  .selectedColor(OHOS_BLUE)
                  .onChange((isOn: boolean) => { this.editEnableRouting = isOn; })
              }
              .width('100%')

              Row() {
                Text('接受多播 MAC 地址 (-E)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                Blank()
                Toggle({ type: ToggleType.Switch, isOn: this.editEnableMulticast })
                  .selectedColor(OHOS_BLUE)
                  .onChange((isOn: boolean) => { this.editEnableMulticast = isOn; })
              }
              .width('100%')

              Column({ space: 6 }) {
                Text('消息级别').fontSize(12).fontColor(OHOS_TEXT_SECONDARY).alignSelf(ItemAlign.Start)
                Select(TRACE_SELECT_OPTIONS)
                  .selected(this.editTraceLevelIndex)
                  .value(TRACE_LEVEL_OPTIONS[this.editTraceLevelIndex].label)
                  .width('100%')
                  .height(42)
                  .backgroundColor('#F5F7FA')
                  .borderRadius(12)
                  .onSelect((index: number) => {
                    this.editTraceLevelIndex = index;
                  })
              }
              .width('100%')
            }
          }
          .width('100%')
          .padding(16)
          .backgroundColor(OHOS_CARD)
          .borderRadius(20)
        }
        .padding({ left: 16, right: 16, bottom: 24 })
      }
      .layoutWeight(1)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(OHOS_BG)
  }

  @Builder
  ConfigTab() {
    if (this.isEditing) {
      this.ProfileEditor()
    } else {
      Column({ space: 12 }) {
        Row() {
          Text('连接配置')
            .fontSize(24)
            .fontWeight(FontWeight.Bold)
            .fontColor(OHOS_TEXT_PRIMARY)
          Blank()
          Button('+ 新增')
            .height(34)
            .fontSize(13)
            .fontColor('#FFFFFF')
            .backgroundColor(OHOS_BLUE)
            .borderRadius(17)
            .onClick(() => this.openEditor(null))
        }
        .width('100%')
        .padding({ left: 20, right: 20, top: 14, bottom: 4 })

        Scroll() {
          Column({ space: 12 }) {
            ForEach(this.profiles, (item: N2nProfile) => {
              Column({ space: 8 }) {
                Row() {
                  Row({ space: 10 }) {
                    Row()
                      .width(22)
                      .height(22)
                      .borderRadius(11)
                      .backgroundColor(item.id === this.activeProfileId ? OHOS_BLUE : '#FFFFFF')
                      .border({
                        width: 2,
                        color: item.id === this.activeProfileId ? OHOS_BLUE : '#C0C6D0'
                      })
                    Column({ space: 2 }) {
                      Text(item.name)
                        .fontSize(16)
                        .fontWeight(FontWeight.Medium)
                        .fontColor(OHOS_TEXT_PRIMARY)
                      Text(item.id === this.activeProfileId ? '当前选中配置' : '点击选中此配置')
                        .fontSize(11)
                        .fontColor(item.id === this.activeProfileId ? OHOS_BLUE : '#98A2B3')
                    }
                    .alignItems(HorizontalAlign.Start)
                  }
                  .layoutWeight(1)
                  .onClick(() => this.selectProfile(item.id))

                  Row({ space: 8 }) {
                    Button('编辑')
                      .height(30)
                      .fontSize(12)
                      .fontColor(OHOS_BLUE)
                      .backgroundColor(OHOS_BLUE_SOFT)
                      .borderRadius(15)
                      .onClick(() => this.openEditor(item))
                    if (this.profiles.length > 1) {
                      Button('删除')
                        .height(30)
                        .fontSize(12)
                        .fontColor(OHOS_DANGER)
                        .backgroundColor('#FEECEB')
                        .borderRadius(15)
                        .onClick(() => this.deleteProfile(item.id))
                    }
                  }
                }
                .width('100%')

                Text(`节点：${item.supernode || '未填写'}  ·  组名：${item.community}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')
                Text(`加密：${getCipherOption(item.cipher).label}  ·  IP：${formatIpv4Cidr(item) || '未配置'}  ·  日志：${getTraceLevelLabel(item.traceLevel)}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')
              }
              .width('100%')
              .padding(16)
              .backgroundColor(OHOS_CARD)
              .borderRadius(20)
              .border({
                width: item.id === this.activeProfileId ? 1.5 : 0,
                color: OHOS_BLUE
              })
            }, (item: N2nProfile) => `${item.id}_${item.name}_${item.cipher}_${item.supernode}_${item.ipv4}_${item.netmask}_${item.traceLevel}_${item.id === this.activeProfileId}`)
          }
          .padding({ left: 16, right: 16, bottom: 20 })
        }
        .layoutWeight(1)
      }
      .width('100%')
      .height('100%')
      .backgroundColor(OHOS_BG)
    }
  }

  build() {
    Tabs({ barPosition: BarPosition.End, index: this.currentTab }) {
      TabContent() {
        this.StatusTab()
      }
      .tabBar('运行状态')

      TabContent() {
        this.ConfigTab()
      }
      .tabBar('连接配置')
    }
    .barMode(BarMode.Fixed)
    .barBackgroundColor('#FFFFFF')
    .onChange((index: number) => {
      this.currentTab = index;
    })
    .width('100%')
    .height('100%')
    .backgroundColor(OHOS_BG)
  }
}
