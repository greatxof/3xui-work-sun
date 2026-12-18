export type CascadeRoleMode = 'standalone' | 'cascade' | 'direct';
export type CascadeIPFamily = 'ipv4' | 'ipv6' | 'auto';
export type CascadeTTPreset = 'ru-direct' | 'full' | 'all-tunnel';
export type CascadeRoutingPreset = 'full' | 'ru-direct';

export interface CascadeTrunkStatus {
  id: string;
  kind: string;
  port: number;
  serverName: string;
  outboundTag?: string;
  alive?: boolean;
  delayMs?: number;
  lastSeenTime?: number;
  lastTryTime?: number;
}

export interface CascadeTrustTunnelItem {
  tag: string;
  listenPort: number;
  externalPort: number;
  isMux443: boolean;
  customSni: string | null;
  upstreamProtocol: string;
  tlsProfile: string;
}

export interface CascadeInboundItem {
  id: number;
  tag: string;
  remark: string;
  protocol: string;
  port: number;
  enable: boolean;
}

export interface CascadeExitProtocols {
  xhttp?: boolean;
  vision?: boolean;
  trustTunnel?: boolean;
  hysteria2?: boolean;
  amneziaWG?: boolean;
}

export interface CascadeExitStatus {
  exitId: string;
  label?: string;
  slot: number;
  mode: CascadeRoleMode;
  ipFamily?: CascadeIPFamily;
  resolvedExitAddress?: string;
  exitDomain?: string;
  routingPreset?: CascadeRoutingPreset | string;
  xhttpPath?: string;
  awgSubnet?: string;
  ports?: Record<string, number>;
  protocols?: CascadeExitProtocols;
  updatedAt?: string;
  xrayTrunks: CascadeTrunkStatus[];
  excludedTrunks?: string[];
  warnings?: string[];
  cascadeInbounds?: CascadeInboundItem[];
  inboundTags?: string[];
  inboundIds?: number[];
  legacyTagLayout?: boolean;
}

export interface CascadeStatus {
  enabled: boolean;
  mode: CascadeRoleMode;
  hasSavedExit: boolean;
  schemaVersion?: string;
  exitCount?: number;
  maxExits?: number;
  exits?: CascadeExitStatus[];
  ipFamily?: CascadeIPFamily;
  resolvedExitAddress?: string;
  exitDomain?: string;
  failClosed: boolean;
  ttPreset?: string;
  routingPreset?: CascadeRoutingPreset | string;
  outDir?: string;
  updatedAt?: string;
  xrayTrunks: CascadeTrunkStatus[];
  excludedTrunks?: string[];
  warnings?: string[];
  trustTunnelSuite: CascadeTrustTunnelItem[];
  cascadeInbounds?: CascadeInboundItem[];
  nginxActive: boolean | null;
  nginxStreamSynced: boolean | null;
  nginxHttpSynced?: boolean | null;
  nftablesRequired: boolean;
  nftablesActive: boolean | null;
  trustTunnelProfileCount: number;
  hasCascadeArtifacts?: boolean;
  canResync?: boolean;
  canExportExitBundle?: boolean;
  canExportDeBundle: boolean;
  exportRequiresEntryConfirm?: boolean;
  ruDirectDomains: string[];
  ruDirectCidrs: string[];
  xrayRunning: boolean;
}

export interface CascadeDryRunRelayedItem {
  tag: string;
  address: string;
  customSni: string | null;
  upstreamProtocol: string;
}

export interface CascadeDryRunResult {
  status: string;
  mode: string;
  exitId?: string;
  label?: string;
  slot?: number;
  isUpdate?: boolean;
  ipFamily: string;
  resolvedExitAddress: string;
  exitDomain: string;
  xrayTrunks: string[];
  excludedTrunks?: string[];
  warnings?: string[];
  failClosed: boolean;
  ttPreset: string;
  routingPreset?: string;
  ports?: Record<string, number>;
  awgSubnet?: string;
  xhttpPath?: string;
  trustTunnelRelayed: CascadeDryRunRelayedItem[];
}
