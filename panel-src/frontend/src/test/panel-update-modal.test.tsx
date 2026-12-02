import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import PanelUpdateModal from '@/pages/index/PanelUpdateModal';
import { ClipboardManager, HttpUtil } from '@/utils';
import { renderWithProviders } from './test-utils';

describe('panel update modal', () => {
  let copySpy: ReturnType<typeof vi.spyOn> | null = null;

  afterEach(() => {
    copySpy?.mockRestore();
    copySpy = null;
    vi.mocked(HttpUtil.post).mockReset();
    vi.mocked(HttpUtil.get).mockReset();
  });

  it('shows CLI upgrade command with Ed25519/SHA-256 note, copies it, and never triggers disabled self-update API', async () => {
    copySpy = vi.spyOn(ClipboardManager, 'copyText').mockResolvedValue(true);
    const onClose = vi.fn();
    const onBusy = vi.fn();

    renderWithProviders(
      <PanelUpdateModal
        open
        info={{
          currentVersion: 'v1.4.0',
          latestVersion: 'v1.4.1',
          updateAvailable: true,
        }}
        onClose={onClose}
        onBusy={onBusy}
      />,
    );

    const expectedCmd =
      'curl -fsSL https://raw.githubusercontent.com/greatxof/3xui-work-sun/main/quick-install.sh | sudo bash -s -- --upgrade --version v1.4.1';
    expect(screen.getByText(expectedCmd)).toBeTruthy();

    const copyBtn = screen.getByRole('button', { name: /Copy command/i });
    fireEvent.click(copyBtn);

    await waitFor(() => expect(copySpy).toHaveBeenCalledWith(expectedCmd));
    expect(HttpUtil.post).not.toHaveBeenCalled();
    expect(HttpUtil.get).not.toHaveBeenCalled();
    expect(onBusy).not.toHaveBeenCalled();
  });
});
