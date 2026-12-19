import { vpnExtension } from '@kit.NetworkKit';
import { common, Want } from '@kit.AbilityKit';
import { commonEventManager, BusinessError } from '@kit.BasicServicesKit';
import {
  N2nProfile,
  CIPHER_OPTIONS,
  DEFAULT_PROFILE,
  cloneProfile,
  createEmptyProfile,
  getCipherOption
} from '../model/N2nProfile';
import { loadProfiles, saveProfiles } from '../model/ProfileStore';
import { EVENT_VPN_STATE, EVENT_VPN_LOG } from '../vpnability/N2nVpnExtAbility';

@Entry
@Component
struct Index {
  @State currentTab: number = 0;

  // 多配置列表与当前选中项
  @State profiles: N2nProfile[] = [cloneProfile(DEFAULT_PROFILE)];
  @State activeProfileId: string = DEFAULT_PROFILE.id;

  // 编辑态状态
  @State isEditing: boolean = false;
  @State isCreating: boolean = false;
  @State editId: string = '';
  @State editName: string = '';
  @State editCommunity: string = '';
  @State editKey: string = '';
  @State editCipherIndex: number = 0;
  @State editSupernode: string = '';
  @State editIpv4: string = '';
  @State editIpv6: string = '';
  @State editDefaultGateway: string = '';
  @State editDefaultGateway6: string = '';
  @State editEnableDefaultRoute: boolean = false;
  @State editCustomRoutes: string = '';
  @State editMtuStr: string = '1380';
  @State editTip: string = '';

  // VPN 运行状态与日志
  @State statusText: string = '未连接';
  @State statusDetail: string = '';
  @State isConnected: boolean = false;
  @State logs: string[] = [];

  private stateSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private logSubscriber: commonEventManager.CommonEventSubscriber | null = null;

  aboutToAppear(): void {
    this.initProfiles();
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
          if (this.logs.length > 100) {
            this.logs.pop();
          }
        }
      });
    });
  }

  private openEditor(profile: N2nProfile | null): void {
    const target = profile ? cloneProfile(profile) : createEmptyProfile(this.profiles.length + 1);
    this.isCreating = profile === null;
    this.editId = target.id;
    this.editName = target.name;
    this.editCommunity = target.community;
    this.editKey = target.key;
    this.editCipherIndex = this.getCipherIndex(target.cipher);
    this.editSupernode = target.supernode;
    this.editIpv4 = target.ipv4;
    this.editIpv6 = target.ipv6;
    this.editDefaultGateway = target.defaultGateway;
    this.editDefaultGateway6 = target.defaultGateway6;
    this.editEnableDefaultRoute = target.enableDefaultRoute;
    this.editCustomRoutes = target.customRoutes;
    this.editMtuStr = `${target.mtu}`;
    this.editTip = '';
    this.isEditing = true;
  }

  private saveEditor(): void {
    const name = this.editName.trim();
    const supernode = this.editSupernode.trim();
    const community = this.editCommunity.trim();
    const cipherOpt = CIPHER_OPTIONS[this.editCipherIndex];
    const mtuVal = Number.parseInt(this.editMtuStr, 10);

    if (!name) {
      this.editTip = '请填写配置名称';
      return;
    }
    if (!supernode) {
      this.editTip = '请填写中心节点地址 (host:port)';
      return;
    }
    if (!community) {
      this.editTip = '请填写社区名称';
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
      ipv4: this.editIpv4.trim(),
      ipv6: this.editIpv6.trim(),
      defaultGateway: this.editDefaultGateway.trim(),
      defaultGateway6: this.editDefaultGateway6.trim(),
      enableDefaultRoute: this.editEnableDefaultRoute,
      customRoutes: this.editCustomRoutes,
      mtu: Number.isNaN(mtuVal) || mtuVal <= 0 ? 1380 : mtuVal,
      enableMulticast: false,
      enableCompress: false,
      enableRouting: false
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
      this.statusText = '正在启动...';
      this.statusDetail = `配置：${active.name}（${cipherOpt.label}）`;
      vpnExtension.startVpnExtensionAbility(want).catch((err: BusinessError) => {
        this.statusText = '启动失败';
        this.statusDetail = err.message;
      });
    } else {
      this.statusText = '正在断开...';
      vpnExtension.stopVpnExtensionAbility(want).then(() => {
        this.isConnected = false;
        this.statusText = '未连接';
        this.statusDetail = '';
      }).catch((err: BusinessError) => {
        this.statusDetail = err.message;
      });
    }
  }

  @Builder
  StatusTab() {
    Scroll() {
      Column({ space: 12 }) {
        // 顶部状态与一键启停卡片
        Column({ space: 12 }) {
          Row() {
            Column({ space: 4 }) {
              Text('n2n6 运行状态')
                .fontSize(20)
                .fontWeight(FontWeight.Bold)
              Text(this.statusText)
                .fontSize(15)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.isConnected ? '#1677FF' : '#666666')
            }
            .alignItems(HorizontalAlign.Start)
            Blank()
            Button(this.isConnected ? '断开连接' : '启动连接')
              .backgroundColor(this.isConnected ? '#E5484D' : '#1677FF')
              .onClick(() => this.toggleVpn())
          }
          .width('100%')

          if (this.statusDetail.length > 0) {
            Text(this.statusDetail)
              .fontSize(12)
              .fontColor('#666666')
              .width('100%')
          }
        }
        .width('100%')
        .padding(16)
        .backgroundColor('#FFFFFF')
        .borderRadius(12)

        // 当前选中配置摘要
        Column({ space: 8 }) {
          Row() {
            Text('当前运行配置')
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
            Blank()
            Text('切换配置 >')
              .fontSize(13)
              .fontColor('#1677FF')
              .onClick(() => {
                this.currentTab = 1;
              })
          }
          .width('100%')

          Text(`名称：${this.getActiveProfile().name}`)
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .width('100%')
          Text(`中心节点：${this.getActiveProfile().supernode || '未填写'}`)
            .fontSize(13)
            .fontColor('#555555')
            .width('100%')
          Text(`社区：${this.getActiveProfile().community || '未填写'}`)
            .fontSize(13)
            .fontColor('#555555')
            .width('100%')
          Text(`加密方式：${getCipherOption(this.getActiveProfile().cipher).label}`)
            .fontSize(13)
            .fontColor('#555555')
            .width('100%')
          Text(`虚拟 IPv4：${this.getActiveProfile().ipv4 || '未配置'}`)
            .fontSize(13)
            .fontColor('#555555')
            .width('100%')
          if (this.getActiveProfile().ipv6.length > 0) {
            Text(`虚拟 IPv6：${this.getActiveProfile().ipv6}`)
              .fontSize(13)
              .fontColor('#555555')
              .width('100%')
          }
          Text(`路由模式：${this.getActiveProfile().enableDefaultRoute ? '默认网段走指定网关' : '仅虚拟网段'}`)
            .fontSize(13)
            .fontColor('#555555')
            .width('100%')
        }
        .width('100%')
        .padding(14)
        .backgroundColor('#FFFFFF')
        .borderRadius(12)

        // 运行日志
        Column({ space: 8 }) {
          Row() {
            Text('运行日志')
              .fontSize(15)
              .fontWeight(FontWeight.Medium)
            Blank()
            Text('清空')
              .fontSize(13)
              .fontColor('#888888')
              .onClick(() => {
                this.logs = [];
              })
          }
          .width('100%')

          if (this.logs.length === 0) {
            Text('暂无日志，启动连接后这里会显示实际启动参数与运行状态')
              .fontSize(12)
              .fontColor('#999999')
              .width('100%')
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
        .backgroundColor('#FFFFFF')
        .borderRadius(12)
      }
      .padding(16)
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#ECEFF4')
  }

  @Builder
  ProfileEditor() {
    Scroll() {
      Column({ space: 12 }) {
        Row() {
          Text(this.isCreating ? '新增连接配置' : '编辑连接配置')
            .fontSize(18)
            .fontWeight(FontWeight.Bold)
          Blank()
          Button('取消')
            .type(ButtonType.Normal)
            .fontColor('#555555')
            .backgroundColor('#E5E7EB')
            .borderRadius(8)
            .onClick(() => {
              this.isEditing = false;
            })
        }
        .width('100%')

        Column({ space: 10 }) {
          Text('配置名称').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '例如：家里 / 公司', text: this.editName })
            .onChange((v) => { this.editName = v; })

          Text('中心节点 (host:port)').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '例如：1.2.3.4:7654', text: this.editSupernode })
            .onChange((v) => { this.editSupernode = v; })

          Text('社区名称 (community)').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '社区名称', text: this.editCommunity })
            .onChange((v) => { this.editCommunity = v; })

          Text('加密方式').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          Select(CIPHER_OPTIONS.map((opt) => ({ value: opt.label })))
            .selected(this.editCipherIndex)
            .value(CIPHER_OPTIONS[this.editCipherIndex].label)
            .width('100%')
            .onSelect((index: number) => {
              this.editCipherIndex = index;
            })

          Text('加密密钥').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '选“不加密”时可留空', text: this.editKey })
            .type(InputType.Password)
            .onChange((v) => { this.editKey = v; })

          Row({ space: 8 }) {
            Column({ space: 4 }) {
              Text('虚拟 IPv4').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
              TextInput({ placeholder: '192.168.254.10/24', text: this.editIpv4 })
                .onChange((v) => { this.editIpv4 = v; })
            }
            .layoutWeight(1)

            Column({ space: 4 }) {
              Text('MTU').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
              TextInput({ placeholder: '1380', text: this.editMtuStr })
                .type(InputType.Number)
                .onChange((v) => { this.editMtuStr = v; })
            }
            .width(96)
          }

          Text('虚拟 IPv6（可选）').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '例 fd00::10/64', text: this.editIpv6 })
            .onChange((v) => { this.editIpv6 = v; })

          Text('默认 IPv4 网关').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '例 192.168.254.1', text: this.editDefaultGateway })
            .onChange((v) => { this.editDefaultGateway = v; })

          Text('默认 IPv6 网关（可选）').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextInput({ placeholder: '例 fd00::1', text: this.editDefaultGateway6 })
            .onChange((v) => { this.editDefaultGateway6 = v; })

          Row() {
            Text('默认网段(0.0.0.0/0)走指定网关').fontSize(14)
            Blank()
            Toggle({ type: ToggleType.Switch, isOn: this.editEnableDefaultRoute })
              .onChange((isOn: boolean) => { this.editEnableDefaultRoute = isOn; })
          }
          .width('100%')

          Text('自定义子网路由（每行一条）').fontSize(13).fontColor('#666666').alignSelf(ItemAlign.Start)
          TextArea({
            placeholder: '例如：\n192.168.1.0/24\n10.10.0.0/16 via 192.168.254.2',
            text: this.editCustomRoutes
          })
            .height(84)
            .onChange((v) => { this.editCustomRoutes = v; })

          if (this.editTip.length > 0) {
            Text(this.editTip)
              .fontSize(12)
              .fontColor('#E5484D')
              .width('100%')
          }

          Button('保存配置')
            .width('100%')
            .backgroundColor('#1677FF')
            .onClick(() => this.saveEditor())
        }
        .width('100%')
        .padding(14)
        .backgroundColor('#FFFFFF')
        .borderRadius(12)
      }
      .padding(16)
    }
    .width('100%')
    .height('100%')
    .backgroundColor('#ECEFF4')
  }

  @Builder
  ConfigTab() {
    if (this.isEditing) {
      this.ProfileEditor()
    } else {
      Scroll() {
        Column({ space: 12 }) {
          Row() {
            Text('VPN 连接配置')
              .fontSize(20)
              .fontWeight(FontWeight.Bold)
            Blank()
            Button('+ 新增')
              .height(34)
              .fontSize(13)
              .backgroundColor('#1677FF')
              .onClick(() => this.openEditor(null))
          }
          .width('100%')

          ForEach(this.profiles, (item: N2nProfile) => {
            Column({ space: 8 }) {
              Row() {
                Row({ space: 8 }) {
                  Radio({ value: item.id, group: 'activeProfileGroup' })
                    .checked(item.id === this.activeProfileId)
                    .onChange((isChecked: boolean) => {
                      if (isChecked) {
                        this.selectProfile(item.id);
                      }
                    })
                  Column({ space: 2 }) {
                    Text(item.name)
                      .fontSize(16)
                      .fontWeight(FontWeight.Medium)
                    Text(item.id === this.activeProfileId ? '当前选中' : '点击设为当前')
                      .fontSize(11)
                      .fontColor(item.id === this.activeProfileId ? '#1677FF' : '#999999')
                  }
                  .alignItems(HorizontalAlign.Start)
                }
                .onClick(() => this.selectProfile(item.id))

                Blank()

                Row({ space: 8 }) {
                  Button('编辑')
                    .height(30)
                    .fontSize(12)
                    .fontColor('#1677FF')
                    .backgroundColor('#EBF3FF')
                    .onClick(() => this.openEditor(item))
                  if (this.profiles.length > 1) {
                    Button('删除')
                      .height(30)
                      .fontSize(12)
                      .fontColor('#E5484D')
                      .backgroundColor('#FDECEC')
                      .onClick(() => this.deleteProfile(item.id))
                  }
                }
              }
              .width('100%')

              Text(`节点：${item.supernode || '未填写'}  |  社区：${item.community}`)
                .fontSize(12)
                .fontColor('#555555')
                .width('100%')
              Text(`加密：${getCipherOption(item.cipher).label}  |  IPv4：${item.ipv4 || '未配置'}`)
                .fontSize(12)
                .fontColor('#555555')
                .width('100%')
            }
            .width('100%')
            .padding(14)
            .backgroundColor('#FFFFFF')
            .borderRadius(12)
            .border({
              width: item.id === this.activeProfileId ? 1.5 : 0,
              color: '#1677FF'
            })
          }, (item: N2nProfile) => `${item.id}_${item.name}_${item.cipher}_${item.supernode}_${item.ipv4}_${item.id === this.activeProfileId}`)
        }
        .padding(16)
      }
      .width('100%')
      .height('100%')
      .backgroundColor('#ECEFF4')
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
    .onChange((index: number) => {
      this.currentTab = index;
    })
    .width('100%')
    .height('100%')
  }
}
