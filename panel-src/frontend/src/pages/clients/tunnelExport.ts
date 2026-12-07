import { FileManager } from '@/utils';

function isEdgePunctuation(ch: string): boolean {
  return ch === '.' || ch === '_' || ch === '-';
}

export function sanitizeExportFileStem(raw: string | undefined): string {
  const replaced = String(raw ?? '')
    .trim()
    .replaceAll(/[^A-Za-z0-9._@-]+/g, '_');
  let start = 0;
  let end = replaced.length;
  while (start < end && isEdgePunctuation(replaced[start])) {
    start += 1;
  }
  while (end > start && isEdgePunctuation(replaced[end - 1])) {
    end -= 1;
  }
  return replaced.slice(start, end) || 'client';
}

export function buildPanelApiUrl(relativePath: string): string {
  const basePath = window.X_UI_BASE_PATH || '/';
  const normalizedBase = basePath.endsWith('/') ? basePath : `${basePath}/`;
  const cleanRel = relativePath.replace(/^\/+/, '');
  return `${normalizedBase}${cleanRel}`;
}

export function buildOpenVPNPanelExportUrl(inboundId: number, email: string): string {
  return buildPanelApiUrl(`panel/api/inbounds/${inboundId}/ovpn/${encodeURIComponent(email)}`);
}

export function buildOpenVPNFileName(email: string | undefined): string {
  return `${sanitizeExportFileStem(email)}.ovpn`;
}

export function buildTrustTunnelPanelExportUrl(
  inboundId: number,
  email: string,
  format?: 'toml',
): string {
  const base = buildPanelApiUrl(
    `panel/api/inbounds/${inboundId}/trusttunnel/${encodeURIComponent(email)}`,
  );
  return format === 'toml' ? `${base}?format=toml` : base;
}

export function buildTrustTunnelFileName(email: string | undefined): string {
  return `${sanitizeExportFileStem(email)}-trusttunnel.toml`;
}

export function buildMikroTikPanelExportUrl(inboundId: number, email: string): string {
  return buildPanelApiUrl(`panel/api/inbounds/${inboundId}/mikrotik/${encodeURIComponent(email)}`);
}

export function buildMikroTikFileName(email: string | undefined): string {
  return `${sanitizeExportFileStem(email)}-mikrotik.rsc`;
}

export async function fetchPanelExportText(url: string): Promise<string> {
  const resp = await fetch(url, { credentials: 'same-origin' });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return resp.text();
}

export async function downloadPanelExport(url: string, fileName: string): Promise<void> {
  const text = await fetchPanelExportText(url);
  FileManager.downloadTextFile(text, fileName);
}
