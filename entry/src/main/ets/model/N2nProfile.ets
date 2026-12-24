export interface N2nProfile {
  id: string;
  name: string;
  version: string;     // 'v26' | 'v2'
  community: string;
  key: string;
  cipher: string;
  supernode: string;
  supernode2: string;
  ipv4: string;        // 支持纯 IP（配合 netmask）或 CIDR
  netmask: string;     // 例如 255.255.255.0
  ipv6: string;        // 例如 fd00::10/64 (仅 v26)
  defaultGateway: string;
  defaultGateway6: string;
  dnsServer: string;   // DNS 服务器 IP（可选，支持逗号分隔多个）
  mac: string;         // 固定 MAC（可选）
  ipFamily: number;    // 0: 自动, 4: IPv4, 6: IPv6 (仅 v26)
  localPort: number;   // 0: 随机
  traceLevel: number;  // 0: 错误, 1: 警告, 2: 常规, 3: 信息, 4: 调试
  enableDefaultRoute: boolean;
  customRoutes: string;
  mtu: number;
  enableMulticast: boolean;
  enableCompress: boolean;   // v2: -z1 LZO 压缩
  enableRouting: boolean;
  headerEncryption: boolean; // v2: -H 报头加密
  token: string;             // v26: -T 认证令牌 (ASCII, 最长 32)
  enableWebSocket: boolean;  // v26: -w WebSocket 中继模式
  enableGamingMode: boolean; // v26: -G 游戏模式主动探测
  relayStance: number;       // v26: -Z 中继姿态 (0:拒绝, 1:默认, 2:愿意, 3:强制)
}

export interface CipherOption {
  value: string;
  label: string;
  flag: string;
  requireKey: boolean;
}

export interface TraceLevelOption {
  value: number;
  label: string;
}

export interface RelayStanceOption {
  value: number;
  label: string;
}

export const RELAY_STANCE_OPTIONS: RelayStanceOption[] = [
  { value: 1, label: '1 - 默认 (Default)' },
  { value: 0, label: '0 - 拒绝 (Refuse)' },
  { value: 2, label: '2 - 愿意 (Willing)' },
  { value: 3, label: '3 - 强制 (Force)' }
];

export const CIPHER_OPTIONS: CipherOption[] = [
  { value: 'cc20', label: 'ChaCha20', flag: '-A4', requireKey: true },
  { value: 'aes', label: 'AES-CBC', flag: '-A3', requireKey: true },
  { value: 'tf', label: 'Twofish', flag: '-A2', requireKey: false },
  { value: 'speck', label: 'Speck', flag: '-A5', requireKey: true },
  { value: 'none', label: '不加密', flag: '-A1', requireKey: false }
];

export const TRACE_LEVEL_OPTIONS: TraceLevelOption[] = [
  { value: 0, label: '错误 (ERROR)' },
  { value: 1, label: '警告 (WARNING)' },
  { value: 2, label: '常规 (NORMAL)' },
  { value: 3, label: '信息 (INFO)' },
  { value: 4, label: '调试 (DEBUG)' }
];

export function getCipherOption(cipher: string): CipherOption {
  for (let i = 0; i < CIPHER_OPTIONS.length; i++) {
    if (CIPHER_OPTIONS[i].value === cipher) {
      return CIPHER_OPTIONS[i];
    }
  }
  return CIPHER_OPTIONS[0];
}

export function getTraceLevelLabel(level: number): string {
  for (let i = 0; i < TRACE_LEVEL_OPTIONS.length; i++) {
    if (TRACE_LEVEL_OPTIONS[i].value === level) {
      return TRACE_LEVEL_OPTIONS[i].label;
    }
  }
  return TRACE_LEVEL_OPTIONS[2].label;
}

export interface ParsedRoute {
  address: string;
  prefixLength: number;
  family: number; // 1: IPv4, 2: IPv6
  gateway: string;
  isDefaultRoute: boolean;
}

export function generateRandomMac(): string {
  const bytes: string[] = ['02'];
  for (let i = 1; i < 6; i++) {
    const val = Math.floor(Math.random() * 256);
    bytes.push(val.toString(16).padStart(2, '0'));
  }
  return bytes.join(':');
}

export const DEFAULT_PROFILE: N2nProfile = {
  id: 'default-profile',
  name: '默认配置',
  version: 'v26',
  community: 'mynetwork',
  key: '',
  cipher: 'cc20',
  supernode: '127.0.0.1:7654',
  supernode2: '',
  ipv4: '192.168.254.10',
  netmask: '255.255.255.0',
  ipv6: '',
  defaultGateway: '192.168.254.1',
  defaultGateway6: '',
  dnsServer: '',
  mac: generateRandomMac(),
  ipFamily: 0,
  localPort: 0,
  traceLevel: 2,
  enableDefaultRoute: false,
  customRoutes: '',
  mtu: 1290,
  enableMulticast: false,
  enableCompress: false,
  enableRouting: true,
  headerEncryption: false,
  token: '',
  enableWebSocket: false,
  enableGamingMode: false,
  relayStance: 1
};

export function createEmptyProfile(seq: number): N2nProfile {
  return {
    id: `profile-${Date.now()}-${seq}`,
    name: `新配置 ${seq}`,
    version: 'v26',
    community: 'mynetwork',
    key: '',
    cipher: 'cc20',
    supernode: '',
    supernode2: '',
    ipv4: '192.168.254.10',
    netmask: '255.255.255.0',
    ipv6: '',
    defaultGateway: '192.168.254.1',
    defaultGateway6: '',
    dnsServer: '',
    mac: generateRandomMac(),
    ipFamily: 0,
    localPort: 0,
    traceLevel: 2,
    enableDefaultRoute: false,
    customRoutes: '',
    mtu: 1290,
    enableMulticast: false,
    enableCompress: false,
    enableRouting: true,
    headerEncryption: false,
    token: '',
    enableWebSocket: false,
    enableGamingMode: false,
    relayStance: 1
  };
}

export function normalizeProfile(raw: Partial<N2nProfile>): N2nProfile {
  let ipv4 = (raw.ipv4 ?? DEFAULT_PROFILE.ipv4).trim();
  let netmask = (raw.netmask ?? DEFAULT_PROFILE.netmask).trim();
  // 兼容旧格式 ipv4="192.168.1.10/24"
  if (ipv4.includes('/')) {
    const parts = ipv4.split('/');
    ipv4 = parts[0].trim();
    const prefix = Number.parseInt(parts[1].trim(), 10);
    if (!Number.isNaN(prefix) && prefix >= 0 && prefix <= 32) {
      netmask = prefixToNetmask(prefix);
    }
  }
  return {
    id: raw.id ?? `profile-${Date.now()}`,
    name: raw.name ?? '未命名配置',
    version: raw.version === 'v2' ? 'v2' : 'v26',
    community: raw.community ?? 'mynetwork',
    key: raw.key ?? '',
    cipher: raw.cipher ?? 'cc20',
    supernode: raw.supernode ?? '',
    supernode2: raw.supernode2 ?? '',
    ipv4: ipv4,
    netmask: netmask || '255.255.255.0',
    ipv6: raw.ipv6 ?? '',
    defaultGateway: raw.defaultGateway ?? '',
    defaultGateway6: raw.defaultGateway6 ?? '',
    dnsServer: raw.dnsServer ?? '',
    mac: (raw.mac ?? '').trim().length > 0 ? (raw.mac ?? '').trim() : generateRandomMac(),
    ipFamily: raw.ipFamily ?? 0,
    localPort: raw.localPort ?? 0,
    traceLevel: raw.traceLevel ?? 2,
    enableDefaultRoute: raw.enableDefaultRoute ?? false,
    customRoutes: raw.customRoutes ?? '',
    mtu: raw.mtu && raw.mtu > 0 ? raw.mtu : 1290,
    enableMulticast: raw.enableMulticast ?? false,
    enableCompress: raw.enableCompress ?? false,
    enableRouting: raw.enableRouting ?? true,
    headerEncryption: raw.headerEncryption ?? false,
    token: (raw.token ?? '').trim(),
    enableWebSocket: raw.enableWebSocket ?? false,
    enableGamingMode: raw.enableGamingMode ?? false,
    relayStance: (raw.relayStance !== undefined && raw.relayStance >= 0 && raw.relayStance <= 3) ? raw.relayStance : 1
  };
}

export function cloneProfile(src: N2nProfile): N2nProfile {
  return normalizeProfile(src);
}

export function netmaskToPrefix(mask: string): number {
  const parts = mask.trim().split('.');
  if (parts.length !== 4) {
    return 24;
  }
  let bits = 0;
  for (let i = 0; i < 4; i++) {
    let octet = Number.parseInt(parts[i], 10);
    if (Number.isNaN(octet) || octet < 0 || octet > 255) {
      return 24;
    }
    for (let b = 7; b >= 0; b--) {
      if ((octet & (1 << b)) !== 0) {
        bits++;
      } else {
        return bits;
      }
    }
  }
  return bits;
}

export function prefixToNetmask(prefix: number): string {
  const p = Math.max(0, Math.min(32, prefix));
  const out: number[] = [0, 0, 0, 0];
  let rem = p;
  for (let i = 0; i < 4; i++) {
    if (rem >= 8) {
      out[i] = 255;
      rem -= 8;
    } else if (rem > 0) {
      out[i] = (0xFF << (8 - rem)) & 0xFF;
      rem = 0;
    }
  }
  return `${out[0]}.${out[1]}.${out[2]}.${out[3]}`;
}

export function formatIpv4Cidr(profile: N2nProfile): string {
  const ip = profile.ipv4.trim();
  if (!ip) {
    return '';
  }
  if (ip === 'dhcp' || ip.includes('/')) {
    return ip;
  }
  const prefix = netmaskToPrefix(profile.netmask || '255.255.255.0');
  return `${ip}/${prefix}`;
}

export function splitCidr(cidr: string): [string, number] | null {
  const trimmed = cidr.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx <= 0) {
    return null;
  }
  const addr = trimmed.substring(0, slashIdx).trim();
  const prefixStr = trimmed.substring(slashIdx + 1).trim();
  const prefix = Number.parseInt(prefixStr, 10);
  if (!addr || Number.isNaN(prefix)) {
    return null;
  }
  const isV6 = addr.includes(':');
  if (isV6 && (prefix < 0 || prefix > 128)) {
    return null;
  }
  if (!isV6 && (prefix < 0 || prefix > 32)) {
    return null;
  }
  return [addr, prefix];
}

export function normalizeIpv4Network(ip: string, prefix: number): string {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) {
    return ip.trim();
  }
  const octets: number[] = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    const v = Number.parseInt(parts[i], 10);
    if (Number.isNaN(v) || v < 0 || v > 255) {
      return ip.trim();
    }
    octets[i] = v;
  }
  const p = Math.max(0, Math.min(32, prefix));
  const mask = p === 0 ? 0 : (0xFFFFFFFF << (32 - p)) >>> 0;
  const addrNum = (((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0);
  const netNum = (addrNum & mask) >>> 0;
  return `${(netNum >>> 24) & 0xFF}.${(netNum >>> 16) & 0xFF}.${(netNum >>> 8) & 0xFF}.${netNum & 0xFF}`;
}

export function buildRoutesFromProfile(profile: N2nProfile): ParsedRoute[] {
  const routes: ParsedRoute[] = [];

  if (profile.enableDefaultRoute && profile.defaultGateway.trim().length > 0) {
    const gw4 = profile.defaultGateway.trim();
    // 使用双半网段避免覆盖部分系统默认路由判断
    routes.push({
      address: '0.0.0.0',
      prefixLength: 1,
      family: 1,
      gateway: gw4,
      isDefaultRoute: true
    });
    routes.push({
      address: '128.0.0.0',
      prefixLength: 1,
      family: 1,
      gateway: gw4,
      isDefaultRoute: true
    });
    if (profile.defaultGateway6.trim().length > 0) {
      routes.push({
        address: '::',
        prefixLength: 0,
        family: 2,
        gateway: profile.defaultGateway6.trim(),
        isDefaultRoute: true
      });
    }
  } else {
    const v4 = splitCidr(formatIpv4Cidr(profile));
    if (v4) {
      routes.push({
        address: normalizeIpv4Network(v4[0], v4[1]),
        prefixLength: v4[1],
        family: 1,
        gateway: profile.defaultGateway.trim(),
        isDefaultRoute: false
      });
    }
    const v6 = splitCidr(profile.ipv6);
    if (v6) {
      routes.push({
        address: v6[0],
        prefixLength: v6[1],
        family: 2,
        gateway: profile.defaultGateway6.trim(),
        isDefaultRoute: false
      });
    }
  }

  // 解析自定义子网路由，每行支持 "CIDR" 或 "CIDR via GATEWAY"
  const lines = profile.customRoutes.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw || raw.startsWith('#')) {
      continue;
    }
    const viaParts = raw.split(/\s+via\s+/i);
    const cidrPart = viaParts[0].trim();
    const parsed = splitCidr(cidrPart);
    if (!parsed) {
      continue;
    }
    const isV6 = parsed[0].includes(':');
    const customGw = viaParts.length > 1 ? viaParts[1].trim() : '';
    const fallbackGw = isV6 ? profile.defaultGateway6.trim() : profile.defaultGateway.trim();
    routes.push({
      address: isV6 ? parsed[0] : normalizeIpv4Network(parsed[0], parsed[1]),
      prefixLength: parsed[1],
      family: isV6 ? 2 : 1,
      gateway: customGw.length > 0 ? customGw : fallbackGw,
      isDefaultRoute: parsed[1] === 0
    });
  }

  return routes;
}

export function parseEdgeConfToProfile(confText: string, seq: number): N2nProfile | null {
  if (!confText || confText.trim().length === 0) {
    return null;
  }
  const p = createEmptyProfile(seq);
  p.name = `导入配置 ${seq}`;
  p.enableRouting = false;
  p.enableMulticast = false;
  const customRouteLines: string[] = [];
  let hasHalfDefault0 = false;
  let hasHalfDefault128 = false;
  let snCount = 0;

  // 先提取注释里的配置名
  const lines = confText.split(/\r?\n/);
  const tokens: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) {
      continue;
    }
    if (line.startsWith('#')) {
      const m = line.match(/配置文件\s*[:：]\s*(.+)$/);
      if (m && m[1].trim().length > 0) {
        p.name = m[1].trim();
      }
      const vm = line.match(/n2n_version\s*[:：]\s*(v26|v2)/i);
      if (vm) {
        p.version = vm[1].toLowerCase() === 'v2' ? 'v2' : 'v26';
      }
      continue;
    }
    const parts = line.split(/\s+/);
    for (let j = 0; j < parts.length; j++) {
      if (parts[j].length > 0) {
        tokens.push(parts[j]);
      }
    }
  }

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '-f' || tok === '--foreground') {
      continue;
    } else if (tok === '-r') {
      p.enableRouting = true;
    } else if (tok === '-H') {
      p.headerEncryption = true;
      p.version = 'v2';
    } else if (tok === '-z' || tok === '-z1') {
      p.enableCompress = true;
    } else if (tok === '-E') {
      p.enableMulticast = true;
    } else if (tok === '-w') {
      p.enableWebSocket = true;
    } else if (tok === '-G') {
      p.enableGamingMode = true;
    } else if (tok.startsWith('-T=')) {
      p.token = tok.substring(3).trim();
    } else if (tok === '-T' && i + 1 < tokens.length) {
      p.token = tokens[++i].trim();
    } else if (tok.startsWith('-Z=') || (tok === '-Z' && i + 1 < tokens.length)) {
      const zval = Number.parseInt(tok.startsWith('-Z=') ? tok.substring(3) : tokens[++i], 10);
      if (!Number.isNaN(zval) && zval >= 0 && zval <= 3) {
        p.relayStance = zval;
      }
    } else if (tok === '-4') {
      p.ipFamily = 4;
    } else if (tok === '-6') {
      p.ipFamily = 6;
    } else if (tok.startsWith('-c=')) {
      p.community = tok.substring(3);
    } else if (tok === '-c' && i + 1 < tokens.length) {
      p.community = tokens[++i];
    } else if (tok.startsWith('-k=')) {
      p.key = tok.substring(3);
    } else if (tok === '-k' && i + 1 < tokens.length) {
      p.key = tokens[++i];
    } else if (tok.startsWith('-l=')) {
      const sn = tok.substring(3);
      if (snCount === 0) p.supernode = sn;
      else if (snCount === 1) p.supernode2 = sn;
      snCount++;
    } else if (tok === '-l' && i + 1 < tokens.length) {
      const sn = tokens[++i];
      if (snCount === 0) p.supernode = sn;
      else if (snCount === 1) p.supernode2 = sn;
      snCount++;
    } else if (tok.startsWith('-a=') || (tok === '-a' && i + 1 < tokens.length)) {
      const val = tok.startsWith('-a=') ? tok.substring(3) : tokens[++i];
      const cleaned = val.replace(/^static:/i, '').replace(/^dhcp:/i, 'dhcp');
      if (cleaned.includes(':')) {
        p.ipv6 = cleaned.trim();
      } else if (cleaned.includes('/')) {
        const seg = cleaned.split('/');
        p.ipv4 = seg[0].trim();
        const plen = Number.parseInt(seg[1].trim(), 10);
        if (!Number.isNaN(plen) && plen >= 0 && plen <= 32) {
          p.netmask = prefixToNetmask(plen);
        }
      } else {
        p.ipv4 = cleaned.trim();
      }
    } else if (tok.startsWith('-y=') || (tok === '-y' && i + 1 < tokens.length)) {
      p.ipv6 = tok.startsWith('-y=') ? tok.substring(3) : tokens[++i];
    } else if (tok.startsWith('-m=') || (tok === '-m' && i + 1 < tokens.length)) {
      p.mac = tok.startsWith('-m=') ? tok.substring(3) : tokens[++i];
    } else if (tok.startsWith('-M=') || (tok === '-M' && i + 1 < tokens.length)) {
      const mtu = Number.parseInt(tok.startsWith('-M=') ? tok.substring(3) : tokens[++i], 10);
      if (!Number.isNaN(mtu) && mtu > 0) p.mtu = mtu;
    } else if (tok.startsWith('-p=') || (tok === '-p' && i + 1 < tokens.length)) {
      const port = Number.parseInt(tok.startsWith('-p=') ? tok.substring(3) : tokens[++i], 10);
      if (!Number.isNaN(port) && port >= 0) p.localPort = port;
    } else if (tok.startsWith('-A') || (tok === '-A' && i + 1 < tokens.length)) {
      let modeStr = '';
      if (tok.startsWith('-A=')) {
        modeStr = tok.substring(3);
      } else if (tok === '-A' && i + 1 < tokens.length) {
        modeStr = tokens[++i];
      } else {
        modeStr = tok.substring(2);
      }
      modeStr = modeStr.replace(/^[Aa]/, '');
      const modeNum = Number.parseInt(modeStr, 10);
      if (modeNum === 1) p.cipher = 'none';
      else if (modeNum === 2) p.cipher = 'tf';
      else if (modeNum === 3) p.cipher = 'aes';
      else if (modeNum === 4) p.cipher = 'cc20';
      else if (modeNum === 5) p.cipher = 'speck';
    } else if (tok.startsWith('-R=') || (tok === '-R' && i + 1 < tokens.length)) {
      const rval = tok.startsWith('-R=') ? tok.substring(3) : tokens[++i];
      const comma = rval.indexOf(',');
      if (comma > 0) {
        const cidr = rval.substring(0, comma).trim();
        const gw = rval.substring(comma + 1).trim();
        if (cidr === '0.0.0.0/1') {
          hasHalfDefault0 = true;
          p.defaultGateway = gw;
        } else if (cidr === '128.0.0.0/1') {
          hasHalfDefault128 = true;
          if (!p.defaultGateway) p.defaultGateway = gw;
        } else {
          customRouteLines.push(`${cidr} via ${gw}`);
        }
      }
    }
  }

  if (hasHalfDefault0 && hasHalfDefault128) {
    p.enableDefaultRoute = true;
  }
  p.customRoutes = customRouteLines.join('\n');

  if (!p.supernode && !p.community) {
    return null;
  }
  return p;
}
