import { FileManager } from '@/utils';

export function sanitizeExportFileStem(raw: string | undefined): string {
  const cleaned = String(raw ?? '')
    .trim()
    .replaceAll(/[^A-Za-z0-9._@-]+/g, '_')
    .replaceAll(/^[._-]+|[._-]+$/g, '');
  return cleaned || 'client';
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
