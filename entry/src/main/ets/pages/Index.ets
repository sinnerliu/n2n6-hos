import { connection, vpnExtension } from '@kit.NetworkKit';
import { common, Want } from '@kit.AbilityKit';
import { commonEventManager, pasteboard, BusinessError } from '@kit.BasicServicesKit';
import { notificationManager } from '@kit.NotificationKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import {
  N2nProfile,
  CIPHER_OPTIONS,
  TRACE_LEVEL_OPTIONS,
  RELAY_STANCE_OPTIONS,
  DEFAULT_PROFILE,
  cloneProfile,
  createEmptyProfile,
  formatIpv4Cidr,
  generateRandomMac,
  getCipherOption,
  parseEdgeConfToProfile
} from '../model/N2nProfile';
import { loadProfiles, saveProfiles } from '../model/ProfileStore';
import {
  EVENT_VPN_STATE,
  EVENT_VPN_LOG,
  EVENT_VPN_STATS,
  EVENT_VPN_PEERS,
  EVENT_VPN_QUERY_PEERS
} from '../vpnability/N2nVpnExtAbility';

const OHOS_BLUE = '#0A59F7';
const OHOS_BLUE_SOFT = '#E5EEFF';
const OHOS_BG = '#F1F3F5';
const OHOS_CARD = '#FFFFFF';
const OHOS_DANGER = '#E84026';
const OHOS_GREEN = '#12B76A';
const OHOS_CYAN = '#06AED4';
const OHOS_TEXT_PRIMARY = '#182431';
const OHOS_TEXT_SECONDARY = '#667085';

const CIPHER_SELECT_OPTIONS: SelectOption[] = CIPHER_OPTIONS.map((opt): SelectOption => {
  return { value: opt.label };
});
const TRACE_SELECT_OPTIONS: SelectOption[] = TRACE_LEVEL_OPTIONS.map((opt): SelectOption => {
  return { value: opt.label };
});
const RELAY_STANCE_SELECT_OPTIONS: SelectOption[] = RELAY_STANCE_OPTIONS.map((opt): SelectOption => {
  return { value: opt.label };
});

interface PeerItem {
  id: string;
  mac: string;
  virtIp: string;
  wanIp: string;
  version: string;
  osName: string;
  nat: string;
  mode: string; // 'P2P' | 'PsP' | 'Relay'
}

interface SupernodeItem {
  id: string;
  active: boolean;
  mac: string;
  host: string;
  version: string;
  tokenStatus: string;
  hasBrother: boolean;
}

interface ParsedMgmtInfo {
  peers: PeerItem[];
  p2pCount: number;
  pspCount: number;
  supernodeInfo: string;
  supernodes: SupernodeItem[];
}

function cleanWanIp(rawWan: string): string {
  if (!rawWan) {
    return '-';
  }
  const segs = rawWan.split('/');
  const valid: string[] = [];
  for (let i = 0; i < segs.length; i++) {
    const s = segs[i].trim();
    if (!s || s.startsWith('unknown_af(') || s.startsWith('unkown_af(')) {
      continue;
    }
    valid.push(s);
  }
  return valid.length > 0 ? valid.join(' / ') : rawWan;
}

function parseMgmtOutput(raw: string, version: string = 'v26'): ParsedMgmtInfo {
  const result: ParsedMgmtInfo = {
    peers: [],
    p2pCount: 0,
    pspCount: 0,
    supernodeInfo: '',
    supernodes: []
  };
  if (!raw || raw.trim().length === 0) {
    return result;
  }

  let section = '';
  const lines = raw.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) {
      continue;
    }
    if (line.startsWith('PsP_with:')) {
      section = 'PsP';
      continue;
    }
    if (line.startsWith('P2P_with:')) {
      section = 'P2P';
      continue;
    }
    if (line.startsWith('Relay:')) {
      section = 'Relay';
      continue;
    }
    if (line.startsWith('Supernodes')) {
      section = 'SN';
      continue;
    }
    if (line.startsWith('community:') || line.startsWith('id ') || line.startsWith('---') ||
        line.startsWith('uptime ') || line.startsWith('transop ') || line.startsWith('Tx/rx:') ||
        line.includes('pend/known_peers') || line.startsWith('Type "help"')) {
      continue;
    }

    if (section === 'SN') {
      if (line.includes('|')) {
        const cleaned = line.replace(/^l\*\s*\|\s*/, '').trim();
        result.supernodeInfo = cleaned;
        result.supernodes.push({
          id: `sn_${result.supernodes.length}`,
          active: line.includes('*'),
          mac: '-',
          host: cleaned,
          version: '-',
          tokenStatus: '-',
          hasBrother: false
        });
      } else {
        // v2.3_7.8 新格式: " *  <mac>  <sn_host>  <ver>  <Pass|NoTok>  <-b>"
        const snParts = line.split(/\s+/);
        if (snParts.length >= 3) {
          const isActive = snParts[0] === '*';
          const snMac = snParts[1];
          const snHost = snParts[2];
          const snVer = snParts.length >= 4 && snParts[3] !== '-' ? snParts[3] : '';
          const tokStatus = snParts.length >= 5 && snParts[4] !== '-' ? snParts[4] : '';
          const hasBrother = snParts.length >= 6 && snParts[5] === '-b';
          result.supernodes.push({
            id: `sn_${result.supernodes.length}_${snHost}`,
            active: isActive,
            mac: snMac,
            host: snHost,
            version: snVer,
            tokenStatus: tokStatus,
            hasBrother: hasBrother
          });
          if (isActive || result.supernodeInfo.length === 0) {
            result.supernodeInfo = snVer.length > 0 ? `${snHost} (${snVer})` : snHost;
          }
        }
      }
      continue;
    }

    if (section === 'P2P' || section === 'PsP' || section === 'Relay') {
      const parts = line.split(/\s+/);
      if (parts.length >= 4) {
        const mac = parts[1];
        const virtIp = parts[2];
        const wanIp = cleanWanIp(parts[3]);
        let verStr = '-';
        let osName = '-';
        let natStr = '';
        if (version === 'v2') {
          verStr = 'v2.8.2';
          osName = parts.length >= 5 ? `lseen ${parts[4]}s` : '-';
        } else {
          verStr = parts.length >= 5 ? parts[4] : '-';
          osName = parts.length >= 6 ? parts[5] : '-';
          natStr = parts.length >= 7 ? parts.slice(6).join(' ') : '';
        }
        result.peers.push({
          id: `${section}_${mac}_${virtIp}`,
          mac: mac,
          virtIp: virtIp,
          wanIp: wanIp,
          version: verStr,
          osName: osName,
          nat: natStr,
          mode: section
        });
        if (section === 'P2P') {
          result.p2pCount++;
        } else {
          result.pspCount++;
        }
      }
    }
  }
  return result;
}

@CustomDialog
struct AboutDialog {
  controller?: CustomDialogController;

  build() {
    Column({ space: 12 }) {
      Text('关于 n2nbox')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(OHOS_TEXT_PRIMARY)
        .width('100%')
        .textAlign(TextAlign.Start)

      Text('版本：v1.1.1')
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor('#027A48')
        .backgroundColor('#ECFDF3')
        .padding({ left: 8, right: 8, top: 3, bottom: 3 })
        .borderRadius(8)
        .alignSelf(ItemAlign.Start)

      Text('基于 HarmonyOS 的轻量级 n2n 组网客户端，支持 v26（双栈）与 v2（v2.8.2）双内核切换、ARM64 硬件 AES 加速、自定义子网路由、实时网速与设备列表查看。')
        .fontSize(14)
        .lineHeight(22)
        .fontColor(OHOS_TEXT_PRIMARY)
        .width('100%')
        .textAlign(TextAlign.Start)

      Column({ space: 6 }) {
        Text('内核来源：')
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor(OHOS_TEXT_PRIMARY)
          .width('100%')
          .textAlign(TextAlign.Start)
        Text('• v26：https://github.com/sinnerliu/n2n6')
          .fontSize(12)
          .fontColor(OHOS_TEXT_SECONDARY)
          .width('100%')
          .textAlign(TextAlign.Start)
        Text('• v2：https://github.com/lucktu/cnn2n/tree/v2.8.2_r558_7e32ff0')
          .fontSize(12)
          .fontColor(OHOS_TEXT_SECONDARY)
          .width('100%')
          .textAlign(TextAlign.Start)
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)

      Button('知道了')
        .width('100%')
        .height(40)
        .fontSize(15)
        .fontColor('#FFFFFF')
        .backgroundColor(OHOS_BLUE)
        .borderRadius(20)
        .margin({ top: 4 })
        .onClick(() => {
          this.controller?.close();
        })
    }
    .width('100%')
    .padding(20)
    .backgroundColor(OHOS_CARD)
    .borderRadius(20)
    .alignItems(HorizontalAlign.Start)
  }
}

@Entry
@Component
struct Index {
  @State currentTab: number = 0; // 0: 仪表盘, 1: 设备, 2: 日志, 3: 配置

  // 多配置列表与当前选中项
  @State profiles: N2nProfile[] = [cloneProfile(DEFAULT_PROFILE)];
  @State activeProfileId: string = DEFAULT_PROFILE.id;

  // 编辑态
  @State isEditing: boolean = false;
  @State isCreating: boolean = false;
  @State showMoreSettings: boolean = false;
  @State editId: string = '';
  @State editName: string = '';
  @State editVersion: string = 'v26';
  @State editSupernode: string = '';
  @State editSupernode2: string = '';
  @State editCommunity: string = '';
  @State editKey: string = '';
  @State editIpv4: string = '';
  @State editNetmask: string = '255.255.255.0';
  @State editCipherIndex: number = 0;
  @State editMtuStr: string = '1290';
  @State editIpv6: string = '';
  @State editIpFamily: number = 0;
  @State editLocalPortStr: string = '0';
  @State editDefaultGateway: string = '';
  @State editDefaultGateway6: string = '';
  @State editDnsServer: string = '';
  @State editMac: string = '';
  @State editEnableDefaultRoute: boolean = false;
  @State editCustomRoutes: string = '';
  @State editEnableRouting: boolean = true;
  @State editEnableMulticast: boolean = false;
  @State editHeaderEncryption: boolean = false;
  @State editEnableCompress: boolean = false;
  @State editTraceLevelIndex: number = 2;
  @State editToken: string = '';
  @State editEnableWebSocket: boolean = false;
  @State editEnableGamingMode: boolean = false;
  @State editRelayStanceIndex: number = 0;
  @State editTip: string = '';

  // 运行状态与日志
  @State statusText: string = '未连接';
  @State statusDetail: string = '';
  @State isConnected: boolean = false;
  @State logs: string[] = [];
  @State copyTip: string = '';
  @State exportTip: string = '';

  // 实时网速与流量
  @State txSpeedText: string = '0 B/s';
  @State rxSpeedText: string = '0 B/s';
  @State txTotalBytes: number = 0;
  @State rxTotalBytes: number = 0;
  @State txTotalText: string = '0 B';
  @State rxTotalText: string = '0 B';
  @State uptimeText: string = '00:00:00';
  @State txHistory: number[] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  @State rxHistory: number[] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  private chartSettings: RenderingContextSettings = new RenderingContextSettings(true);
  private chartCtx: CanvasRenderingContext2D = new CanvasRenderingContext2D(this.chartSettings);
  private chartWidth: number = 0;
  private chartHeight: number = 0;

  // 设备列表（来自管理端口 127.0.0.1:5664）
  @State peers: PeerItem[] = [];
  @State p2pCount: number = 0;
  @State pspCount: number = 0;
  @State supernodeRuntimeInfo: string = '';
  @State supernodes: SupernodeItem[] = [];

  private stateSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private logSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private statsSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private peersSubscriber: commonEventManager.CommonEventSubscriber | null = null;
  private logScroller: Scroller = new Scroller();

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
    if (this.peersSubscriber) {
      commonEventManager.unsubscribe(this.peersSubscriber, () => {});
      this.peersSubscriber = null;
    }
  }

  private requestNotificationPermission(): void {
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      notificationManager.isNotificationEnabled().then((enabled: boolean) => {
        if (!enabled) {
          notificationManager.requestEnableNotification(ctx).catch((_e: BusinessError) => {});
        }
      }).catch((_e: BusinessError) => {});
    } catch (_err) {
      // 忽略通知权限检查异常
    }
  }

  private getDisplayVirtualIp(profile: N2nProfile): string {
    const rawIp = profile.ipv4.trim() || profile.ipv6.trim();
    if (!rawIp) {
      return '-';
    }
    const slashIdx = rawIp.indexOf('/');
    return slashIdx > 0 ? rawIp.substring(0, slashIdx).trim() : rawIp;
  }

  private getBrotherSupernode(primary: string, backup: string): string {
    if (!this.isConnected || this.supernodes.length === 0) {
      return '';
    }
    let primaryHasBrother = false;
    for (let i = 0; i < this.supernodes.length; i++) {
      if (this.supernodes[i].hasBrother) {
        primaryHasBrother = true;
        break;
      }
    }
    for (let i = 0; i < this.supernodes.length; i++) {
      const sn = this.supernodes[i];
      const h = sn.host.trim();
      if (!h || h === '-') {
        continue;
      }
      const isConfiguredPrimary = primary.length > 0 && h === primary;
      const isConfiguredBackup = backup.length > 0 && h === backup;
      const isAckRow = sn.mac === '-' && sn.version.length === 0 && sn.tokenStatus.length === 0;
      if (!isConfiguredPrimary && (isAckRow || (primaryHasBrother && !isConfiguredBackup))) {
        return h;
      }
    }
    return '';
  }

  private getPrimaryNodeText(): string {
    const profile = this.getActiveProfile();
    const primary = profile.supernode.trim();
    const backup = profile.supernode2.trim();
    if (!primary) {
      return '未配置';
    }
    const brother = this.getBrotherSupernode(primary, backup);
    return brother.length > 0 ? `${primary}(${brother})` : primary;
  }

  private getBackupNodeText(): string {
    const backup = this.getActiveProfile().supernode2.trim();
    return backup.length > 0 ? backup : '-';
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

  private formatUptime(totalSec: number): string {
    const sec = Math.max(0, Math.floor(totalSec));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    return `${h.toString().padStart(2, '0')}:${m.toString().padStart(2, '0')}:${s.toString().padStart(2, '0')}`;
  }

  private getTxRatioPercent(): number {
    const total = this.txTotalBytes + this.rxTotalBytes;
    if (total <= 0) {
      return 50;
    }
    return Math.round((this.txTotalBytes / total) * 100);
  }

  private drawSmoothLine(pts: number[], maxVal: number, strokeColor: string, fillTop: string, fillBottom: string): void {
    const ctx = this.chartCtx;
    const w = this.chartWidth;
    const h = this.chartHeight;
    const padTop = 8;
    const padBottom = 4;
    const plotH = Math.max(10, h - padTop - padBottom);
    const n = pts.length;
    if (n < 2) {
      return;
    }

    const stepX = w / (n - 1);
    const xs: number[] = [];
    const ys: number[] = [];
    for (let i = 0; i < n; i++) {
      const ratio = Math.max(0, Math.min(1, pts[i] / maxVal));
      xs.push(i * stepX);
      ys.push(padTop + plotH * (1 - ratio));
    }

    // 绘制平滑曲线路径
    ctx.beginPath();
    ctx.moveTo(xs[0], ys[0]);
    for (let i = 1; i < n; i++) {
      const prevX = xs[i - 1];
      const prevY = ys[i - 1];
      const currX = xs[i];
      const currY = ys[i];
      const midX = (prevX + currX) / 2;
      const midY = (prevY + currY) / 2;
      if (i === 1) {
        ctx.lineTo(midX, midY);
      } else {
        ctx.quadraticCurveTo(prevX, prevY, midX, midY);
      }
    }
    ctx.lineTo(xs[n - 1], ys[n - 1]);

    // 先描边再填充下方渐变区域
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();

    ctx.lineTo(xs[n - 1], h - padBottom);
    ctx.lineTo(xs[0], h - padBottom);
    ctx.closePath();

    const grad = ctx.createLinearGradient(0, padTop, 0, h - padBottom);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, fillBottom);
    ctx.fillStyle = grad;
    ctx.fill();
  }

  private drawSpeedChart(): void {
    const w = this.chartWidth;
    const h = this.chartHeight;
    if (w <= 0 || h <= 0) {
      return;
    }
    const ctx = this.chartCtx;
    ctx.clearRect(0, 0, w, h);

    // 参考网格线
    const padTop = 8;
    const padBottom = 4;
    const plotH = Math.max(10, h - padTop - padBottom);
    ctx.strokeStyle = '#EEF0F4';
    ctx.lineWidth = 1;
    for (let i = 0; i < 3; i++) {
      const y = padTop + (plotH * i) / 2;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    // 计算自适应纵轴最大值
    let maxVal = 1024;
    for (let i = 0; i < this.txHistory.length; i++) {
      if (this.txHistory[i] > maxVal) {
        maxVal = this.txHistory[i];
      }
    }
    for (let i = 0; i < this.rxHistory.length; i++) {
      if (this.rxHistory[i] > maxVal) {
        maxVal = this.rxHistory[i];
      }
    }
    maxVal = maxVal * 1.15;

    // 先画下载（蓝色），再画上传（青色）
    this.drawSmoothLine(this.rxHistory, maxVal, OHOS_BLUE, 'rgba(10, 89, 247, 0.16)', 'rgba(10, 89, 247, 0.0)');
    this.drawSmoothLine(this.txHistory, maxVal, OHOS_CYAN, 'rgba(6, 174, 212, 0.14)', 'rgba(6, 174, 212, 0.0)');

    // 底部基线
    ctx.strokeStyle = '#E4E7EC';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, h - padBottom);
    ctx.lineTo(w, h - padBottom);
    ctx.stroke();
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

  private getRelayStanceIndex(stance: number): number {
    for (let i = 0; i < RELAY_STANCE_OPTIONS.length; i++) {
      if (RELAY_STANCE_OPTIONS[i].value === stance) {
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
          this.refreshPeers();
        } else if (state === 'starting') {
          this.statusText = '连接中...';
        } else if (state === 'error') {
          this.isConnected = false;
          this.statusText = '连接异常';
          this.showAlert('连接失败', detail ?? '启动 VPN 隧道失败，请检查配置或是否开启了其他 VPN');
        } else {
          this.isConnected = false;
          this.statusText = '未连接';
          this.txSpeedText = '0 B/s';
          this.rxSpeedText = '0 B/s';
          this.uptimeText = '00:00:00';
          this.txHistory = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
          this.rxHistory = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
          this.drawSpeedChart();
          this.peers = [];
          this.p2pCount = 0;
          this.pspCount = 0;
          this.supernodeRuntimeInfo = '';
          this.supernodes = [];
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
        const uptimeSec = (data.parameters?.['uptimeSec'] as number | undefined) ?? 0;
        this.txSpeedText = this.formatSpeed(txSpeed);
        this.rxSpeedText = this.formatSpeed(rxSpeed);
        this.txTotalBytes = txTotal;
        this.rxTotalBytes = rxTotal;
        this.txTotalText = this.formatBytes(txTotal);
        this.rxTotalText = this.formatBytes(rxTotal);
        this.uptimeText = this.formatUptime(uptimeSec);

        const nextTx = this.txHistory.slice(1);
        nextTx.push(txSpeed);
        this.txHistory = nextTx;
        const nextRx = this.rxHistory.slice(1);
        nextRx.push(rxSpeed);
        this.rxHistory = nextRx;
        this.drawSpeedChart();
      });
    });

    commonEventManager.createSubscriber({ events: [EVENT_VPN_PEERS] }, (err: BusinessError, sub) => {
      if (err || !sub) {
        return;
      }
      this.peersSubscriber = sub;
      commonEventManager.subscribe(sub, (_e: BusinessError, data) => {
        const raw = (data.parameters?.['raw'] as string | undefined) ?? '';
        const ver = (data.parameters?.['version'] as string | undefined) ?? this.getActiveProfile().version;
        const parsed = parseMgmtOutput(raw, ver);
        this.peers = parsed.peers;
        this.p2pCount = parsed.p2pCount;
        this.pspCount = parsed.pspCount;
        this.supernodeRuntimeInfo = parsed.supernodeInfo;
        this.supernodes = parsed.supernodes;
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
          this.logs.push(msg);
          if (this.logs.length > 150) {
            this.logs.shift();
          }
          if (this.currentTab === 2) {
            this.logScroller.scrollEdge(Edge.Bottom);
          }
        }
      });
    });
  }

  private refreshPeers(): void {
    if (!this.isConnected) {
      return;
    }
    commonEventManager.publish(EVENT_VPN_QUERY_PEERS, {}, (_err: BusinessError) => {});
  }

  private openEditor(profile: N2nProfile | null): void {
    const target = profile ? cloneProfile(profile) : createEmptyProfile(this.profiles.length + 1);
    this.isCreating = profile === null;
    this.showMoreSettings = false;
    this.editId = target.id;
    this.editName = target.name;
    this.editVersion = target.version === 'v2' ? 'v2' : 'v26';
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
    this.editHeaderEncryption = target.headerEncryption;
    this.editEnableCompress = target.enableCompress;
    this.editTraceLevelIndex = this.getTraceIndex(target.traceLevel);
    this.editToken = target.token;
    this.editEnableWebSocket = target.enableWebSocket;
    this.editEnableGamingMode = target.enableGamingMode;
    this.editRelayStanceIndex = this.getRelayStanceIndex(target.relayStance);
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
      version: this.editVersion === 'v2' ? 'v2' : 'v26',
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
      enableCompress: this.editEnableCompress,
      enableRouting: this.editEnableRouting,
      headerEncryption: this.editHeaderEncryption,
      token: this.editToken.trim(),
      enableWebSocket: this.editEnableWebSocket,
      enableGamingMode: this.editEnableGamingMode,
      relayStance: RELAY_STANCE_OPTIONS[this.editRelayStanceIndex].value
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

  private confirmDeleteProfile(item: N2nProfile): void {
    AlertDialog.show({
      title: '确认删除配置',
      message: `确定要删除“${item.name}”吗？删除后无法恢复。`,
      autoCancel: true,
      primaryButton: {
        value: '取消',
        action: () => {}
      },
      secondaryButton: {
        value: '删除',
        fontColor: OHOS_DANGER,
        action: () => {
          this.deleteProfile(item.id);
        }
      }
    });
  }

  private duplicateProfile(item: N2nProfile): void {
    const copy = cloneProfile(item);
    copy.id = `profile-${Date.now()}-${this.profiles.length + 1}`;
    copy.name = `${item.name} 副本`;
    copy.mac = generateRandomMac(); // 避免复制后与原配置 MAC 冲突
    this.profiles = this.profiles.concat([copy]);
    this.activeProfileId = copy.id;
    this.persistProfiles();
    this.showExportTip(`已复制为“${copy.name}”（已分配新 MAC）`);
  }

  private async importProfile(): Promise<void> {
    let text = '';
    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      const docPicker = new picker.DocumentViewPicker(ctx);
      const opt = new picker.DocumentSelectOptions();
      opt.maxSelectNumber = 1;
      opt.fileSuffixFilters = ['.conf', '.txt'];
      const uris = await docPicker.select(opt);
      if (uris && uris.length > 0) {
        const file = fs.openSync(uris[0], fs.OpenMode.READ_ONLY);
        const stat = fs.statSync(file.fd);
        const buf = new ArrayBuffer(Math.min(stat.size, 65536));
        const readLen = fs.readSync(file.fd, buf);
        fs.closeSync(file);
        const bytes = new Uint8Array(buf, 0, readLen);
        let decoded = '';
        for (let i = 0; i < bytes.length; i++) {
          decoded += String.fromCharCode(bytes[i]);
        }
        text = decodeURIComponent(escape(decoded));
      }
    } catch (_err) {
      // 文件选择器不可用时回退从剪贴板读取
    }

    if (!text) {
      try {
        const pData = await pasteboard.getSystemPasteboard().getData();
        text = pData.getPrimaryText() ?? '';
      } catch (_e2) {
        text = '';
      }
    }

    if (!text.trim()) {
      this.showExportTip('未选择文件且剪贴板为空');
      return;
    }

    const parsed = parseEdgeConfToProfile(text, this.profiles.length + 1);
    if (!parsed) {
      this.showExportTip('未识别到有效的 n2n6 配置参数');
      return;
    }

    this.profiles = this.profiles.concat([parsed]);
    this.activeProfileId = parsed.id;
    this.persistProfiles();
    this.showExportTip(`已导入“${parsed.name}”`);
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

  private buildEdgeConfText(profile: N2nProfile): string {
    const lines: string[] = [];
    const cipherOpt = getCipherOption(profile.cipher);
    lines.push(`# n2n 配置文件: ${profile.name}`);
    lines.push(`# n2n_version: ${profile.version === 'v2' ? 'v2' : 'v26'}`);
    lines.push('-f');
    lines.push(`-c=${profile.community}`);
    if (profile.key.length > 0) {
      lines.push(`-k=${profile.key}`);
    }
    lines.push(`-A=${cipherOpt.flag.replace('-A', '')}`);
    lines.push(`-l=${profile.supernode}`);
    if (profile.supernode2.trim().length > 0) {
      lines.push(`-l=${profile.supernode2.trim()}`);
    }
    const ipv4Cidr = formatIpv4Cidr(profile);
    if (ipv4Cidr.length > 0) {
      if (ipv4Cidr === 'dhcp') {
        if (profile.version === 'v2') {
          lines.push('-a=dhcp:0.0.0.0');
        }
      } else if (profile.version === 'v2') {
        lines.push(`-a=static:${ipv4Cidr}`);
      } else {
        lines.push(`-a=${ipv4Cidr}`);
      }
    }
    if (profile.ipv6.trim().length > 0) {
      lines.push(`-a=${profile.ipv6.trim()}`);
    }
    if (profile.mac.trim().length > 0) {
      lines.push(`-m=${profile.mac.trim()}`);
    }
    lines.push(`-M=${profile.mtu > 0 ? profile.mtu : 1290}`);
    if (profile.localPort > 0) {
      lines.push(`-p=${profile.localPort}`);
    }
    if (profile.ipFamily === 4) {
      lines.push('-4');
    } else if (profile.ipFamily === 6) {
      lines.push('-6');
    }
    if (profile.enableRouting) {
      lines.push('-r');
    }
    if (profile.enableMulticast) {
      lines.push('-E');
    }
    if (profile.version === 'v2' && profile.headerEncryption) {
      lines.push('-H');
    }
    if (profile.version === 'v2' && profile.enableCompress) {
      lines.push('-z1');
    }
    if (profile.version === 'v26' && profile.token.trim().length > 0) {
      lines.push(`-T=${profile.token.trim()}`);
    }
    if (profile.version === 'v26' && profile.enableWebSocket) {
      lines.push('-w');
    }
    if (profile.version === 'v26' && profile.enableGamingMode) {
      lines.push('-G');
    }
    if (profile.version === 'v26' && profile.relayStance !== 1) {
      lines.push(`-Z=${profile.relayStance}`);
    }
    if (profile.defaultGateway.trim().length > 0 && profile.enableDefaultRoute) {
      lines.push(`-R=0.0.0.0/1,${profile.defaultGateway.trim()}`);
      lines.push(`-R=128.0.0.0/1,${profile.defaultGateway.trim()}`);
    }
    const customLines = profile.customRoutes.split('\n');
    for (let i = 0; i < customLines.length; i++) {
      const raw = customLines[i].trim();
      if (!raw || raw.startsWith('#')) {
        continue;
      }
      const viaParts = raw.split(/\s+via\s+/i);
      const cidr = viaParts[0].trim();
      const gw = viaParts.length > 1 ? viaParts[1].trim() : profile.defaultGateway.trim();
      if (cidr.length > 0 && gw.length > 0) {
        lines.push(`-R=${cidr},${gw}`);
      }
    }
    return lines.join('\n') + '\n';
  }

  private showExportTip(msg: string): void {
    this.exportTip = msg;
    setTimeout(() => {
      this.exportTip = '';
    }, 2500);
  }

  private async exportProfileToFile(profile: N2nProfile): Promise<void> {
    const content = this.buildEdgeConfText(profile);
    const safeName = (profile.name || 'n2n6').replace(/[\\/:*?"<>|\s]+/g, '_');
    const fileName = `${safeName}.conf`;

    try {
      const ctx = getContext(this) as common.UIAbilityContext;
      const docPicker = new picker.DocumentViewPicker(ctx);
      const saveOpt = new picker.DocumentSaveOptions();
      saveOpt.newFileNames = [fileName];
      saveOpt.fileSuffixChoices = ['.conf', '.txt'];

      const uris = await docPicker.save(saveOpt);
      if (uris && uris.length > 0) {
        const file = fs.openSync(uris[0], fs.OpenMode.READ_WRITE | fs.OpenMode.CREATE | fs.OpenMode.TRUNC);
        fs.writeSync(file.fd, content);
        fs.closeSync(file);
        this.showExportTip(`已导出 ${fileName}`);
      }
    } catch (_err) {
      // 文件选择器不可用或失败时回退为复制到剪贴板
      try {
        const data = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, content);
        pasteboard.getSystemPasteboard().setData(data);
        this.showExportTip('已复制配置文本到剪贴板');
      } catch (_e2) {
        this.showExportTip('导出失败');
      }
    }
  }

  private copyLogs(): void {
    if (this.logs.length === 0) {
      return;
    }
    try {
      const text = this.logs.join('\n');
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

  private showAlert(title: string, message: string): void {
    AlertDialog.show({
      title: title,
      message: message,
      autoCancel: true,
      confirm: {
        value: '知道了',
        action: () => {}
      }
    });
  }

  private async hasOtherActiveVpn(): Promise<boolean> {
    if (this.isConnected) {
      return false;
    }
    try {
      const nets = await connection.getAllNets();
      for (let i = 0; i < nets.length; i++) {
        const caps = await connection.getNetCapabilities(nets[i]);
        if (caps.bearerTypes && caps.bearerTypes.includes(connection.NetBearType.BEARER_VPN)) {
          return true;
        }
      }
    } catch (_err) {
      // 网络状态查询异常时不阻断，交由启动流程兜底报错
    }
    return false;
  }

  private async toggleVpn(): Promise<void> {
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
        this.statusDetail = '请先在“配置”中填写中心节点';
        this.showAlert('配置不完整', this.statusDetail);
        return;
      }
      if (cipherOpt.requireKey && active.key.length === 0) {
        this.statusText = '配置不完整';
        this.statusDetail = `${cipherOpt.label} 必须填写密钥`;
        this.showAlert('配置不完整', this.statusDetail);
        return;
      }

      const otherVpnActive = await this.hasOtherActiveVpn();
      if (otherVpnActive) {
        this.statusText = '检测到其他 VPN';
        this.statusDetail = '检测到当前已有其他 VPN 正在运行，HarmonyOS 不支持同时开启多个 VPN，请先断开其他 VPN 后再试。';
        this.showAlert('无法连接', this.statusDetail);
        return;
      }

      this.logs = [];
      this.statusText = '连接中...';
      this.statusDetail = `正在启动 ${active.name}（${cipherOpt.label}）`;
      vpnExtension.startVpnExtensionAbility(want).catch((err: BusinessError) => {
        this.statusText = '启动失败';
        this.statusDetail = err.message || `错误码: ${err.code}`;
        this.showAlert('启动失败', this.statusDetail);
      });
    } else {
      this.statusText = '断开中...';
      vpnExtension.stopVpnExtensionAbility(want).then(() => {
        this.isConnected = false;
        this.statusText = '未连接';
        this.statusDetail = '';
        this.peers = [];
        this.p2pCount = 0;
        this.pspCount = 0;
        this.supernodeRuntimeInfo = '';
        this.supernodes = [];
      }).catch((err: BusinessError) => {
        this.statusDetail = err.message;
        this.showAlert('断开失败', err.message || `错误码: ${err.code}`);
      });
    }
  }

  private aboutDialogController: CustomDialogController = new CustomDialogController({
    builder: AboutDialog(),
    autoCancel: true,
    alignment: DialogAlignment.Center
  });

  private showAboutDialog(): void {
    this.aboutDialogController.open();
  }

  @Builder
  DashboardTab() {
    Column() {
      // 顶部标题栏
      Row() {
        Text('n2nbox')
          .fontSize(24)
          .fontWeight(FontWeight.Bold)
          .fontColor(OHOS_TEXT_PRIMARY)
        Blank()
        Button('关于')
          .height(30)
          .fontSize(12)
          .fontColor(OHOS_BLUE)
          .backgroundColor(OHOS_BLUE_SOFT)
          .borderRadius(15)
          .onClick(() => { this.showAboutDialog(); })
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 14, bottom: 8 })

      // 中部可滚动仪表盘卡片区
      Scroll() {
        Column({ space: 12 }) {
          // 卡片 1：网络速度 + 实时双曲线图
          Column({ space: 10 }) {
            Row() {
              Text('网络速度')
                .fontSize(15)
                .fontWeight(FontWeight.Medium)
                .fontColor(OHOS_TEXT_PRIMARY)
              Blank()
            }
            .width('100%')

            // 实时平滑双曲线图（蓝色下载 / 青色上传）
            Canvas(this.chartCtx)
              .width('100%')
              .height(68)
              .onAreaChange((_oldArea: Area, newArea: Area) => {
                this.chartWidth = Number(newArea.width);
                this.chartHeight = Number(newArea.height);
                this.drawSpeedChart();
              })
              .onReady(() => {
                this.drawSpeedChart();
              })

            Row() {
              Row({ space: 6 }) {
                Row()
                  .width(8)
                  .height(8)
                  .borderRadius(4)
                  .backgroundColor(OHOS_CYAN)
                Text(`↑ 上传：${this.txSpeedText}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
              }
              Blank()
              Row({ space: 6 }) {
                Row()
                  .width(8)
                  .height(8)
                  .borderRadius(4)
                  .backgroundColor(OHOS_BLUE)
                Text(`↓ 下载：${this.rxSpeedText}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
              }
            }
            .width('100%')
          }
          .width('100%')
          .padding(16)
          .backgroundColor(OHOS_CARD)
          .borderRadius(20)

          // 卡片 2：双列（流量统计 / 连接设备）
          Row({ space: 12 }) {
            Column({ space: 8 }) {
              Text('流量统计')
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor(OHOS_TEXT_PRIMARY)
                .width('100%')

              // 比例进度条（青色上传 / 蓝色下载）
              Row() {
                Row()
                  .width(`${this.getTxRatioPercent()}%`)
                  .height(8)
                  .backgroundColor(OHOS_CYAN)
                Row()
                  .layoutWeight(1)
                  .height(8)
                  .backgroundColor(OHOS_BLUE)
              }
              .width('100%')
              .clip(true)
              .borderRadius(4)

              Text(`↑ 上传：${this.txTotalText}`)
                .fontSize(12)
                .fontColor(OHOS_TEXT_SECONDARY)
                .width('100%')
              Text(`↓ 下载：${this.rxTotalText}`)
                .fontSize(12)
                .fontColor(OHOS_TEXT_SECONDARY)
                .width('100%')
            }
            .layoutWeight(1)
            .padding(14)
            .backgroundColor(OHOS_CARD)
            .borderRadius(20)

            Column({ space: 6 }) {
              Row() {
                Text('连接设备')
                  .fontSize(14)
                  .fontWeight(FontWeight.Medium)
                  .fontColor(OHOS_TEXT_PRIMARY)
                Blank()
                Text('›').fontSize(16).fontColor(OHOS_TEXT_SECONDARY)
              }
              .width('100%')

              Text(`${this.peers.length} 台`)
                .fontSize(22)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.isConnected ? OHOS_TEXT_PRIMARY : '#98A2B3')
                .width('100%')

              Text(`${this.p2pCount} 直连 / ${this.pspCount} 中继`)
                .fontSize(12)
                .fontColor(OHOS_TEXT_SECONDARY)
                .width('100%')
            }
            .layoutWeight(1)
            .padding(14)
            .backgroundColor(OHOS_CARD)
            .borderRadius(20)
            .onClick(() => {
              this.currentTab = 1;
              this.refreshPeers();
            })
          }
          .width('100%')

          // 卡片 3：双列（当前配置 / 虚拟 IP）
          Row({ space: 12 }) {
            Column({ space: 6 }) {
              Text('当前配置')
                .fontSize(13)
                .fontColor(OHOS_TEXT_SECONDARY)
                .width('100%')
              Text(this.getActiveProfile().name)
                .fontSize(16)
                .fontWeight(FontWeight.Bold)
                .fontColor(OHOS_TEXT_PRIMARY)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .width('100%')
              Row() {
                Text(`${this.getActiveProfile().version.toUpperCase()} · ${getCipherOption(this.getActiveProfile().cipher).label}`)
                  .fontSize(11)
                  .fontWeight(FontWeight.Medium)
                  .fontColor('#027A48')
                  .backgroundColor('#ECFDF3')
                  .padding({ left: 8, right: 8, top: 3, bottom: 3 })
                  .borderRadius(8)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
              }
              .width('100%')
              .justifyContent(FlexAlign.Start)
            }
            .layoutWeight(1)
            .padding(14)
            .backgroundColor(OHOS_CARD)
            .borderRadius(20)
            .onClick(() => {
              this.currentTab = 3;
            })

            Column({ space: 6 }) {
              Text('虚拟 IP')
                .fontSize(13)
                .fontColor(OHOS_TEXT_SECONDARY)
                .width('100%')
              Text(this.isConnected ? this.getDisplayVirtualIp(this.getActiveProfile()) : '未连接')
                .fontSize(15)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.isConnected ? OHOS_TEXT_PRIMARY : '#98A2B3')
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .width('100%')
              Text(this.getActiveProfile().enableDefaultRoute ? '默认网段走指定网关' : '虚拟网段 / 自定义')
                .fontSize(11)
                .fontColor(OHOS_TEXT_SECONDARY)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .width('100%')
            }
            .layoutWeight(1)
            .padding(14)
            .backgroundColor(OHOS_CARD)
            .borderRadius(20)
          }
          .width('100%')

          // 卡片 4：中心节点
          Column({ space: 6 }) {
            Row() {
              Text('中心节点')
                .fontSize(13)
                .fontColor(OHOS_TEXT_SECONDARY)
              Blank()
              if (this.isConnected) {
                Text(`运行时长 ${this.uptimeText}`)
                  .fontSize(11)
                  .fontColor(OHOS_BLUE)
              }
            }
            .width('100%')

            Text(`主节点：${this.getPrimaryNodeText()}`)
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor(OHOS_TEXT_PRIMARY)
              .maxLines(2)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .width('100%')

            Text(`备节点：${this.getBackupNodeText()}`)
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor(this.getActiveProfile().supernode2.trim().length > 0 ? OHOS_TEXT_PRIMARY : OHOS_TEXT_SECONDARY)
              .maxLines(2)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .width('100%')
          }
          .width('100%')
          .padding(14)
          .backgroundColor(OHOS_CARD)
          .borderRadius(20)
        }
        .padding({ left: 16, right: 16, bottom: 12 })
      }
      .align(Alignment.Top)
      .layoutWeight(1)

      // 最底部固定一行：单手操作大按钮（连接 / 停止连接）
      Column() {
        Button(this.isConnected ? '停止连接' : '连接')
          .width('100%')
          .height(50)
          .fontSize(17)
          .fontWeight(FontWeight.Bold)
          .fontColor('#FFFFFF')
          .backgroundColor(this.isConnected ? OHOS_DANGER : OHOS_BLUE)
          .borderRadius(25)
          .shadow({
            radius: 12,
            color: this.isConnected ? '#33E84026' : '#330A59F7',
            offsetY: 4
          })
          .onClick(() => this.toggleVpn())
      }
      .width('100%')
      .padding({ left: 16, right: 16, top: 8, bottom: 10 })
      .backgroundColor('#F8F9FB')
    }
    .width('100%')
    .height('100%')
    .backgroundColor(OHOS_BG)
  }

  @Builder
  DevicesTab() {
    Column() {
      Row() {
        Column({ space: 2 }) {
          Text('设备')
            .fontSize(24)
            .fontWeight(FontWeight.Bold)
            .fontColor(OHOS_TEXT_PRIMARY)
          Text(this.isConnected
            ? `在线 ${this.peers.length} 台 · ${this.p2pCount} 直连 / ${this.pspCount} 中继`
            : '未连接')
            .fontSize(12)
            .fontColor(OHOS_TEXT_SECONDARY)
        }
        .alignItems(HorizontalAlign.Start)
        Blank()
        if (this.isConnected) {
          Button('刷新')
            .height(34)
            .fontSize(13)
            .fontColor(OHOS_BLUE)
            .backgroundColor(OHOS_BLUE_SOFT)
            .borderRadius(17)
            .onClick(() => this.refreshPeers())
        }
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 14, bottom: 10 })

      if (!this.isConnected) {
        Column({ space: 12 }) {
          Column() {
            Text('⦸')
              .fontSize(34)
              .fontColor('#F59E0B')
          }
          .width(76)
          .height(76)
          .borderRadius(20)
          .backgroundColor('#FEF3C7')
          .justifyContent(FlexAlign.Center)

          Text('未加入任何组网')
            .fontSize(18)
            .fontWeight(FontWeight.Bold)
            .fontColor(OHOS_TEXT_PRIMARY)
          Text('请先在“仪表盘”页面点击底部“连接”')
            .fontSize(13)
            .fontColor(OHOS_TEXT_SECONDARY)
        }
        .layoutWeight(1)
        .width('100%')
        .justifyContent(FlexAlign.Center)
      } else if (this.peers.length === 0 && this.supernodes.length === 0) {
        Column({ space: 10 }) {
          Text('暂未发现其他在线设备')
            .fontSize(16)
            .fontWeight(FontWeight.Medium)
            .fontColor(OHOS_TEXT_PRIMARY)
          Text(`已通过管理端口 ${this.getActiveProfile().version === 'v2' ? '5644' : '5664'} 查询，稍后点“刷新”重试`)
            .fontSize(12)
            .fontColor(OHOS_TEXT_SECONDARY)
        }
        .layoutWeight(1)
        .width('100%')
        .justifyContent(FlexAlign.Center)
      } else {
        Scroll() {
          Column({ space: 10 }) {
            if (this.supernodes.length > 0) {
              Column({ space: 8 }) {
                Text('中心节点 / 兄弟节点')
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                ForEach(this.supernodes, (sn: SupernodeItem) => {
                  Column({ space: 3 }) {
                    Row({ space: 6 }) {
                      Text(sn.host)
                        .fontSize(12)
                        .fontFamily('monospace')
                        .fontColor(sn.active ? OHOS_BLUE : OHOS_TEXT_PRIMARY)
                        .layoutWeight(1)
                      if (sn.active) {
                        Text('活跃')
                          .fontSize(10)
                          .fontColor('#027A48')
                          .backgroundColor('#ECFDF3')
                          .padding({ left: 6, right: 6, top: 2, bottom: 2 })
                          .borderRadius(8)
                      } else {
                        Text('兄弟/备用')
                          .fontSize(10)
                          .fontColor('#175CD3')
                          .backgroundColor('#EFF8FF')
                          .padding({ left: 6, right: 6, top: 2, bottom: 2 })
                          .borderRadius(8)
                      }
                      if (sn.hasBrother) {
                        Text('-b')
                          .fontSize(10)
                          .fontColor('#B54708')
                          .backgroundColor('#FEF3C7')
                          .padding({ left: 6, right: 6, top: 2, bottom: 2 })
                          .borderRadius(8)
                      }
                    }
                    .width('100%')
                    if (sn.mac !== '-' || sn.version.length > 0 || sn.tokenStatus.length > 0) {
                      Text([
                        sn.mac !== '-' ? `MAC: ${sn.mac}` : '',
                        sn.version.length > 0 ? `版本: ${sn.version}` : '',
                        sn.tokenStatus.length > 0 ? sn.tokenStatus : ''
                      ].filter((v: string) => v.length > 0).join('  ·  '))
                        .fontSize(11)
                        .fontColor(OHOS_TEXT_SECONDARY)
                        .width('100%')
                    }
                  }
                  .width('100%')
                }, (sn: SupernodeItem) => sn.id)
              }
              .width('100%')
              .padding(12)
              .backgroundColor(OHOS_BLUE_SOFT)
              .borderRadius(14)
              .alignItems(HorizontalAlign.Start)
            } else if (this.supernodeRuntimeInfo.length > 0) {
              Column({ space: 4 }) {
                Text('当前中心节点')
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                Text(this.supernodeRuntimeInfo)
                  .fontSize(12)
                  .fontFamily('monospace')
                  .fontColor(OHOS_BLUE)
              }
              .width('100%')
              .padding(12)
              .backgroundColor(OHOS_BLUE_SOFT)
              .borderRadius(14)
              .alignItems(HorizontalAlign.Start)
            }

            ForEach(this.peers, (peer: PeerItem) => {
              Column({ space: 6 }) {
                Row() {
                  Text(peer.virtIp === '-' ? '待识别虚拟 IP' : peer.virtIp)
                    .fontSize(16)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(OHOS_TEXT_PRIMARY)
                  Blank()
                  Text(peer.mode === 'P2P' ? 'P2P 直连' : (peer.mode === 'Relay' ? 'Relay 中继' : 'PsP 中继'))
                    .fontSize(11)
                    .fontWeight(FontWeight.Medium)
                    .fontColor(peer.mode === 'P2P' ? '#027A48' : (peer.mode === 'Relay' ? '#175CD3' : '#B54708'))
                    .backgroundColor(peer.mode === 'P2P' ? '#ECFDF3' : (peer.mode === 'Relay' ? '#EFF8FF' : '#FEF3C7'))
                    .padding({ left: 8, right: 8, top: 3, bottom: 3 })
                    .borderRadius(10)
                }
                .width('100%')

                Text(`MAC：${peer.mac}`)
                  .fontSize(12)
                  .fontFamily('monospace')
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')
                Text(`WAN：${peer.wanIp}`)
                  .fontSize(12)
                  .fontFamily('monospace')
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')
                Text(peer.nat.length > 0 && peer.nat !== '-'
                  ? `版本：${peer.version}  ·  系统：${peer.osName}  ·  NAT：${peer.nat}`
                  : `版本：${peer.version}  ·  系统：${peer.osName}`)
                  .fontSize(11)
                  .fontColor('#98A2B3')
                  .width('100%')
              }
              .width('100%')
              .padding(14)
              .backgroundColor(OHOS_CARD)
              .borderRadius(18)
            }, (peer: PeerItem) => `${peer.id}_${peer.wanIp}`)
          }
          .padding({ left: 16, right: 16, bottom: 20 })
        }
        .align(Alignment.Top)
        .layoutWeight(1)
      }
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
      Row() {
        Button('取消')
          .height(34)
          .fontSize(14)
          .fontColor(OHOS_TEXT_SECONDARY)
          .backgroundColor('#E5E7EB')
          .borderRadius(17)
          .onClick(() => { this.isEditing = false; })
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

          Column({ space: 12 }) {
            Text('基础连接')
              .fontSize(14)
              .fontWeight(FontWeight.Medium)
              .fontColor(OHOS_BLUE)
              .alignSelf(ItemAlign.Start)

            Column({ space: 6 }) {
              Text('内核版本')
                .fontSize(12)
                .fontColor(OHOS_TEXT_SECONDARY)
                .alignSelf(ItemAlign.Start)
              Row({ space: 8 }) {
                Button('v26 (n2n6 双栈)')
                  .layoutWeight(1)
                  .height(36)
                  .fontSize(13)
                  .fontColor(this.editVersion === 'v26' ? '#FFFFFF' : OHOS_TEXT_PRIMARY)
                  .backgroundColor(this.editVersion === 'v26' ? OHOS_BLUE : '#F1F3F5')
                  .onClick(() => { this.editVersion = 'v26'; })
                Button('v2 (v2.8.2)')
                  .layoutWeight(1)
                  .height(36)
                  .fontSize(13)
                  .fontColor(this.editVersion === 'v2' ? '#FFFFFF' : OHOS_TEXT_PRIMARY)
                  .backgroundColor(this.editVersion === 'v2' ? OHOS_BLUE : '#F1F3F5')
                  .onClick(() => { this.editVersion = 'v2'; })
              }
              .width('100%')
            }
            .width('100%')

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
            .onClick(() => { this.showMoreSettings = !this.showMoreSettings; })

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
                  .onSelect((index: number) => { this.editCipherIndex = index; })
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

              if (this.editVersion === 'v26') {
                this.FormField('IPv6 地址/前缀（可选）', '例如 fd00::10/64', this.editIpv6,
                  (v) => { this.editIpv6 = v; })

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

                this.FormField('认证令牌 (-T，可选)', 'Supernode 注册令牌（ASCII，最长 32 位）', this.editToken,
                  (v) => { this.editToken = v.length > 32 ? v.substring(0, 32) : v; })

                Row() {
                  Text('WebSocket 中继模式 (-w)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                  Blank()
                  Toggle({ type: ToggleType.Switch, isOn: this.editEnableWebSocket })
                    .selectedColor(OHOS_BLUE)
                    .onChange((isOn: boolean) => { this.editEnableWebSocket = isOn; })
                }
                .width('100%')

                Row() {
                  Text('游戏模式主动探测 (-G)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                  Blank()
                  Toggle({ type: ToggleType.Switch, isOn: this.editEnableGamingMode })
                    .selectedColor(OHOS_BLUE)
                    .onChange((isOn: boolean) => { this.editEnableGamingMode = isOn; })
                }
                .width('100%')

                Column({ space: 6 }) {
                  Text('中继姿态 (-Z)')
                    .fontSize(12)
                    .fontColor(OHOS_TEXT_SECONDARY)
                    .alignSelf(ItemAlign.Start)
                  Select(RELAY_STANCE_SELECT_OPTIONS)
                    .selected(this.editRelayStanceIndex)
                    .value(RELAY_STANCE_OPTIONS[this.editRelayStanceIndex].label)
                    .font({ size: 14 })
                    .fontColor(OHOS_TEXT_PRIMARY)
                    .selectedOptionBgColor(OHOS_BLUE_SOFT)
                    .selectedOptionFontColor(OHOS_BLUE)
                    .onSelect((index: number) => { this.editRelayStanceIndex = index; })
                    .width('100%')
                }
                .width('100%')
              } else {
                Row() {
                  Text('报头加密 (-H)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                  Blank()
                  Toggle({ type: ToggleType.Switch, isOn: this.editHeaderEncryption })
                    .selectedColor(OHOS_BLUE)
                    .onChange((isOn: boolean) => { this.editHeaderEncryption = isOn; })
                }
                .width('100%')

                Row() {
                  Text('LZO 压缩 (-z1)').fontSize(14).fontColor(OHOS_TEXT_PRIMARY)
                  Blank()
                  Toggle({ type: ToggleType.Switch, isOn: this.editEnableCompress })
                    .selectedColor(OHOS_BLUE)
                    .onChange((isOn: boolean) => { this.editEnableCompress = isOn; })
                }
                .width('100%')
              }

              this.FormField('网关 IP', '例如 192.168.163.8', this.editDefaultGateway,
                (v) => { this.editDefaultGateway = v; })
              if (this.editVersion === 'v26') {
                this.FormField('IPv6 网关（可选）', '例如 fd00::1', this.editDefaultGateway6,
                  (v) => { this.editDefaultGateway6 = v; })
              }
              this.FormField('DNS 服务器 IP（可选）', '隧道内 DNS，留空则沿用系统 DNS', this.editDnsServer,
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
                    .onClick(() => { this.editMac = generateRandomMac(); })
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
                  placeholder: '例如：\n192.168.1.0/24 via 192.168.163.8',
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
                  .onSelect((index: number) => { this.editTraceLevelIndex = index; })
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
      .align(Alignment.Top)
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
          Text('配置')
            .fontSize(24)
            .fontWeight(FontWeight.Bold)
            .fontColor(OHOS_TEXT_PRIMARY)
          Blank()
          Button('导入')
            .height(34)
            .fontSize(13)
            .fontColor(OHOS_BLUE)
            .backgroundColor(OHOS_BLUE_SOFT)
            .borderRadius(17)
            .margin({ right: 8 })
            .onClick(() => { this.importProfile(); })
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

        if (this.exportTip.length > 0) {
          Text(this.exportTip)
            .fontSize(12)
            .fontColor(OHOS_BLUE)
            .width('calc(100% - 32vp)')
            .padding({ left: 12, right: 12, top: 8, bottom: 8 })
            .backgroundColor(OHOS_BLUE_SOFT)
            .borderRadius(10)
        }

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
                      Row({ space: 6 }) {
                        Text(item.name)
                          .fontSize(16)
                          .fontWeight(FontWeight.Medium)
                          .fontColor(OHOS_TEXT_PRIMARY)
                        Text(item.version === 'v2' ? 'v2' : 'v26')
                          .fontSize(10)
                          .fontWeight(FontWeight.Medium)
                          .fontColor(item.version === 'v2' ? '#027A48' : OHOS_BLUE)
                          .backgroundColor(item.version === 'v2' ? '#ECFDF3' : OHOS_BLUE_SOFT)
                          .padding({ left: 6, right: 6, top: 2, bottom: 2 })
                          .borderRadius(6)
                      }
                      Text(item.id === this.activeProfileId ? '当前选中配置' : '点击选中此配置')
                        .fontSize(11)
                        .fontColor(item.id === this.activeProfileId ? OHOS_BLUE : '#98A2B3')
                    }
                    .alignItems(HorizontalAlign.Start)
                  }
                  .layoutWeight(1)
                  .onClick(() => this.selectProfile(item.id))
                }
                .width('100%')

                Text(`节点：${item.supernode || '未填写'}  ·  组名：${item.community}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')
                Text(`加密：${getCipherOption(item.cipher).label}  ·  IP：${formatIpv4Cidr(item) || '未配置'}`)
                  .fontSize(12)
                  .fontColor(OHOS_TEXT_SECONDARY)
                  .width('100%')

                Row({ space: 8 }) {
                  Blank()
                  Button('复制')
                    .height(30)
                    .fontSize(12)
                    .fontColor(OHOS_TEXT_PRIMARY)
                    .backgroundColor('#F1F3F5')
                    .borderRadius(15)
                    .onClick(() => { this.duplicateProfile(item); })
                  Button('导出')
                    .height(30)
                    .fontSize(12)
                    .fontColor('#027A48')
                    .backgroundColor('#ECFDF3')
                    .borderRadius(15)
                    .onClick(() => { this.exportProfileToFile(item); })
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
                      .onClick(() => this.confirmDeleteProfile(item))
                  }
                }
                .width('100%')
                .padding({ top: 4 })
              }
              .width('100%')
              .padding(16)
              .backgroundColor(OHOS_CARD)
              .borderRadius(20)
              .border({
                width: item.id === this.activeProfileId ? 1.5 : 0,
                color: OHOS_BLUE
              })
            }, (item: N2nProfile) => `${item.id}_${item.version}_${item.name}_${item.cipher}_${item.supernode}_${item.ipv4}_${item.netmask}_${item.traceLevel}_${item.id === this.activeProfileId}`)
          }
          .padding({ left: 16, right: 16, bottom: 20 })
        }
        .align(Alignment.Top)
        .layoutWeight(1)
      }
      .width('100%')
      .height('100%')
      .justifyContent(FlexAlign.Start)
      .backgroundColor(OHOS_BG)
    }
  }

  @Builder
  LogsTab() {
    Column({ space: 10 }) {
      Row() {
        Column({ space: 2 }) {
          Text('日志')
            .fontSize(24)
            .fontWeight(FontWeight.Bold)
            .fontColor(OHOS_TEXT_PRIMARY)
          Text(`共 ${this.logs.length} 条记录`)
            .fontSize(12)
            .fontColor(OHOS_TEXT_SECONDARY)
        }
        .alignItems(HorizontalAlign.Start)

        Blank()

        if (this.copyTip.length > 0) {
          Text(this.copyTip)
            .fontSize(12)
            .fontColor(OHOS_BLUE)
            .margin({ right: 10 })
        }
        Button('复制')
          .height(34)
          .fontSize(13)
          .fontColor(OHOS_BLUE)
          .backgroundColor(OHOS_BLUE_SOFT)
          .borderRadius(17)
          .margin({ right: 8 })
          .onClick(() => this.copyLogs())
        Button('清空')
          .height(34)
          .fontSize(13)
          .fontColor(OHOS_TEXT_SECONDARY)
          .backgroundColor('#E5E7EB')
          .borderRadius(17)
          .onClick(() => { this.logs = []; })
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 14, bottom: 2 })

      Scroll(this.logScroller) {
        Column({ space: 4 }) {
          if (this.logs.length === 0) {
            Text('暂无日志，在“仪表盘”点击连接后这里会显示启动参数与实时运行日志')
              .fontSize(13)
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
      .align(Alignment.Top)
      .layoutWeight(1)
      .width('calc(100% - 32vp)')
      .padding(14)
      .margin({ bottom: 12 })
      .backgroundColor('#181A20')
      .borderRadius(18)
    }
    .width('100%')
    .height('100%')
    .justifyContent(FlexAlign.Start)
    .backgroundColor(OHOS_BG)
  }

  build() {
    Tabs({ barPosition: BarPosition.End, index: this.currentTab }) {
      TabContent() {
        this.DashboardTab()
      }
      .tabBar('仪表盘')

      TabContent() {
        this.DevicesTab()
      }
      .tabBar('设备')

      TabContent() {
        this.LogsTab()
      }
      .tabBar('日志')

      TabContent() {
        this.ConfigTab()
      }
      .tabBar('配置')
    }
    .barMode(BarMode.Fixed)
    .barBackgroundColor('#FFFFFF')
    .onChange((index: number) => {
      this.currentTab = index;
      if (index !== 3 && this.isEditing) {
        this.isEditing = false;
        this.editTip = '';
      }
      if (index === 0) {
        setTimeout(() => {
          this.drawSpeedChart();
        }, 50);
      }
      if (index === 1) {
        this.refreshPeers();
      }
      if (index === 2) {
        setTimeout(() => {
          this.logScroller.scrollEdge(Edge.Bottom);
        }, 50);
      }
    })
    .width('100%')
    .height('100%')
    .backgroundColor(OHOS_BG)
  }
}
