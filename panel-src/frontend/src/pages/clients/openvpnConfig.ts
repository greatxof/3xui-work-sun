import type { ClientRecord, InboundOption } from '@/hooks/useClients';

export function findOpenVPNInbounds(
  client: ClientRecord | null | undefined,
  inboundsById: Record<number, InboundOption>,
): InboundOption[] {
  return (client?.inboundIds || [])
    .map((id) => inboundsById?.[id])
    .filter((ib): ib is InboundOption => ib?.protocol === 'openvpn');
}

export function buildOpenVPNDownloadUrl(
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
    return `${normalized}ovpn/${encodeURIComponent(token)}.ovpn`;
  }
  return `${window.location.origin}/sub/ovpn/${encodeURIComponent(token)}.ovpn`;
}

export function buildOpenVPNPanelExportUrl(inboundId: number, email: string): string {
  const basePath = window.X_UI_BASE_PATH || '/';
  const normalized = basePath.endsWith('/') ? basePath : `${basePath}/`;
  return `${normalized}panel/api/inbounds/${inboundId}/ovpn/${encodeURIComponent(email)}`;
}
