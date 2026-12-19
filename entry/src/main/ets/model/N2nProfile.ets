export interface N2nProfile {
  id: string;
  name: string;
  community: string;
  key: string;
  cipher: string;
  supernode: string;
  ipv4: string;
  ipv6: string;
  defaultGateway: string;
  defaultGateway6: string;
  enableDefaultRoute: boolean;
  customRoutes: string;
  mtu: number;
  enableMulticast: boolean;
  enableCompress: boolean;
  enableRouting: boolean;
}

export interface CipherOption {
  value: string;
  label: string;
  flag: string;
  requireKey: boolean;
}

export const CIPHER_OPTIONS: CipherOption[] = [
  { value: 'cc20', label: 'ChaCha20 (-A4 默认)', flag: '-A4', requireKey: true },
  { value: 'aes', label: 'AES-CBC (-A3)', flag: '-A3', requireKey: true },
  { value: 'tf', label: 'Twofish (-A2)', flag: '-A2', requireKey: false },
  { value: 'speck', label: 'Speck (-A5)', flag: '-A5', requireKey: true },
  { value: 'none', label: '不加密 (-A1)', flag: '-A1', requireKey: false }
];

export function getCipherOption(cipher: string): CipherOption {
  for (let i = 0; i < CIPHER_OPTIONS.length; i++) {
    if (CIPHER_OPTIONS[i].value === cipher) {
      return CIPHER_OPTIONS[i];
    }
  }
  return CIPHER_OPTIONS[0];
}

export interface ParsedRoute {
  address: string;
  prefixLength: number;
  family: number; // 1: IPv4, 2: IPv6
  gateway: string;
  isDefaultRoute: boolean;
}

export const DEFAULT_PROFILE: N2nProfile = {
  id: 'default-profile',
  name: '默认配置',
  community: 'mynetwork',
  key: '',
  cipher: 'cc20',
  supernode: '127.0.0.1:7654',
  ipv4: '192.168.254.10/24',
  ipv6: '',
  defaultGateway: '192.168.254.1',
  defaultGateway6: '',
  enableDefaultRoute: false,
  customRoutes: '',
  mtu: 1380,
  enableMulticast: false,
  enableCompress: false,
  enableRouting: false
};

export function createEmptyProfile(seq: number): N2nProfile {
  return {
    id: `profile-${Date.now()}-${seq}`,
    name: `新配置 ${seq}`,
    community: 'mynetwork',
    key: '',
    cipher: 'cc20',
    supernode: '',
    ipv4: '192.168.254.10/24',
    ipv6: '',
    defaultGateway: '192.168.254.1',
    defaultGateway6: '',
    enableDefaultRoute: false,
    customRoutes: '',
    mtu: 1380,
    enableMulticast: false,
    enableCompress: false,
    enableRouting: false
  };
}

export function cloneProfile(src: N2nProfile): N2nProfile {
  return {
    id: src.id,
    name: src.name,
    community: src.community,
    key: src.key,
    cipher: src.cipher,
    supernode: src.supernode,
    ipv4: src.ipv4,
    ipv6: src.ipv6,
    defaultGateway: src.defaultGateway,
    defaultGateway6: src.defaultGateway6,
    enableDefaultRoute: src.enableDefaultRoute,
    customRoutes: src.customRoutes,
    mtu: src.mtu,
    enableMulticast: src.enableMulticast,
    enableCompress: src.enableCompress,
    enableRouting: src.enableRouting
  };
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

export function buildRoutesFromProfile(profile: N2nProfile): ParsedRoute[] {
  const routes: ParsedRoute[] = [];

  if (profile.enableDefaultRoute && profile.defaultGateway.trim().length > 0) {
    routes.push({
      address: '0.0.0.0',
      prefixLength: 0,
      family: 1,
      gateway: profile.defaultGateway.trim(),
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
    const v4 = splitCidr(profile.ipv4);
    if (v4) {
      routes.push({
        address: v4[0],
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
      address: parsed[0],
      prefixLength: parsed[1],
      family: isV6 ? 2 : 1,
      gateway: customGw.length > 0 ? customGw : fallbackGw,
      isDefaultRoute: parsed[1] === 0
    });
  }

  return routes;
}
