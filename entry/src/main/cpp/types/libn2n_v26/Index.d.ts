export interface EdgeConfig {
  community: string;
  key?: string;
  cipher?: string;
  supernode: string;
  supernode2?: string;
  ipv4?: string;
  ipv6?: string;
  defaultGateway?: string;
  defaultGateway6?: string;
  routes?: string;
  mac?: string;
  ipFamily?: number;
  localPort?: number;
  traceLevel?: number;
  mtu?: number;
  enableMulticast?: boolean;
  enableCompress?: boolean;
  enableRouting?: boolean;
  headerEncryption?: boolean;
  token?: string;
  enableWebSocket?: boolean;
  enableGamingMode?: boolean;
  relayStance?: number;
}

export interface EdgeCallbacks {
  onProtectFd?: (fd: number) => boolean;
  onLog?: (level: number, msg: string) => void;
  onStateChange?: (state: string, detail: string) => void;
}

export interface EdgeStats {
  txBytes: number;
  rxBytes: number;
  txPackets: number;
  rxPackets: number;
}

export const startEdge: (config: EdgeConfig, tunFd: number, callbacks?: EdgeCallbacks) => number;
export const stopEdge: () => void;
export const isRunning: () => boolean;
export const getStats: () => EdgeStats;
export const queryMgmt: () => string;