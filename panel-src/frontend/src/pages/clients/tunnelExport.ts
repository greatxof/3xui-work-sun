import { FileManager } from '@/utils';

export type OpenVPNExportMode = 'full' | 'split';
export type MikroTikExportMode = 'split' | 'full';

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

export function buildOpenVPNPanelExportUrl(
  inboundId: number,
  email: string,
  mode: OpenVPNExportMode = 'full',
): string {
  const base = buildPanelApiUrl(`panel/api/inbounds/${inboundId}/ovpn/${encodeURIComponent(email)}`);
  return mode === 'split' ? `${base}?mode=split` : base;
}

export function buildOpenVPNFileName(email: string | undefined, mode: OpenVPNExportMode = 'full'): string {
  const stem = sanitizeExportFileStem(email);
  return mode === 'split' ? `${stem}-split.ovpn` : `${stem}.ovpn`;
}

export function buildMikroTikPanelExportUrl(
  inboundId: number,
  email: string,
  mode: MikroTikExportMode,
): string {
  return buildPanelApiUrl(
    `panel/api/inbounds/${inboundId}/mikrotik/${encodeURIComponent(email)}?mode=${mode}`,
  );
}

export function buildMikroTikFileName(
  email: string | undefined,
  mode: MikroTikExportMode,
): string {
  const stem = sanitizeExportFileStem(email);
  return `${stem}-mikrotik-${mode}.rsc`;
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
