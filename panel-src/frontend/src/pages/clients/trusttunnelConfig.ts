import type { ClientRecord, InboundOption } from '@/hooks/useClients';
export { buildTrustTunnelFileName, buildTrustTunnelPanelExportUrl } from './tunnelExport';

export function findTrustTunnelInbounds(
  client: ClientRecord | null | undefined,
  inboundsById: Record<number, InboundOption>,
): InboundOption[] {
  return (client?.inboundIds || [])
    .map((id) => inboundsById?.[id])
    .filter((ib): ib is InboundOption => ib?.protocol === 'trusttunnel');
}

export function buildTrustTunnelDownloadUrl(
  subURI: string | undefined,
  subId: string | undefined,
  inboundId?: number,
  multi?: boolean,
): string {
  const cleanSubId = (subId || '').trim();
  if (!cleanSubId) return '';
  const token = multi && inboundId ? `${cleanSubId}-${inboundId}` : cleanSubId;
  const rawBase = (subURI || '').trim();
  if (rawBase) {
    const normalized = rawBase.endsWith('/') ? rawBase : `${rawBase}/`;
    return `${normalized}trusttunnel/${encodeURIComponent(token)}.toml`;
  }
  return `${window.location.origin}/sub/trusttunnel/${encodeURIComponent(token)}.toml`;
}
