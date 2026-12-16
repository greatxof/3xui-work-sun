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

export interface CascadeStatus {
  enabled: boolean;
  mode: CascadeRoleMode;
  hasSavedExit: boolean;
  ipFamily?: CascadeIPFamily;
  resolvedExitAddress?: string;
  exitDomain?: string;
  failClosed: boolean;
  ttPreset?: string;
  routingPreset?: CascadeRoutingPreset | string;
  outDir?: string;
  updatedAt?: string;
  xrayTrunks: CascadeTrunkStatus[];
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
  ipFamily: string;
  resolvedExitAddress: string;
  exitDomain: string;
  xrayTrunks: string[];
  failClosed: boolean;
  ttPreset: string;
  trustTunnelRelayed: CascadeDryRunRelayedItem[];
}
