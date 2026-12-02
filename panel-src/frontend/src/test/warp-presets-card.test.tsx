import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import WarpPresetsCard from '@/pages/xray/routing/WarpPresetsCard';
import { HttpUtil } from '@/utils';
import { renderWithProviders } from './test-utils';

const MOCK_SNAPSHOT = {
  hasWarpMasque: true,
  presets: [
    {
      id: 'ai',
      name: 'AI Services',
      description: 'OpenAI/ChatGPT, Anthropic/Claude, Perplexity, Grok/xAI, Copilot',
      defaultBase: true,
      domains: ['domain:openai.com'],
      active: true,
    },
    {
      id: 'streaming',
      name: 'Streaming',
      description: 'Netflix, Spotify, Disney+, HBO / Max',
      defaultBase: true,
      domains: ['domain:netflix.com'],
      active: false,
    },
    {
      id: 'antibot',
      name: 'Anti-Bot Protected',
      description: 'Reddit, Medium, Archive.org',
      defaultBase: true,
      domains: ['domain:reddit.com'],
      active: false,
    },
    {
      id: 'google',
      name: 'Google / Gemini',
      description: 'Optional full Google / Gemini ecosystem',
      defaultBase: false,
      domains: ['domain:google.com', 'domain:googleapis.com'],
      active: false,
    },
  ],
};

describe('WarpPresetsCard', () => {
  afterEach(() => {
    vi.mocked(HttpUtil.get).mockReset();
    vi.mocked(HttpUtil.post).mockReset();
  });

  it('renders optional Google / Gemini preset toggle and applies it separately from base bundle', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({ success: true, msg: '', obj: MOCK_SNAPSHOT });
    vi.mocked(HttpUtil.post).mockResolvedValue({
      success: true,
      msg: '',
      obj: {
        ...MOCK_SNAPSHOT,
        presets: MOCK_SNAPSHOT.presets.map((p) =>
          p.id === 'google' ? { ...p, active: true } : p,
        ),
      },
    });
    const onApplied = vi.fn();

    renderWithProviders(<WarpPresetsCard onApplied={onApplied} />);

    const googleBtn = await screen.findByRole('button', { name: /Google \/ Gemini/ });
    fireEvent.click(googleBtn);

    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith('/panel/api/xray/warp-presets/apply', {
        preset: 'google',
      }),
    );
    expect(onApplied).toHaveBeenCalledOnce();

    const applyAllBtn = screen.getByRole('button', { name: /Apply AI \+ Streaming \+ Anti-Bot/i });
    fireEvent.click(applyAllBtn);

    await waitFor(() =>
      expect(HttpUtil.post).toHaveBeenCalledWith('/panel/api/xray/warp-presets/apply', {
        preset: 'all',
      }),
    );
  });

  it('shows warning and disables preset apply buttons without auto-registering when warp-masque is absent', async () => {
    vi.mocked(HttpUtil.get).mockResolvedValue({
      success: true,
      msg: '',
      obj: {
        hasWarpMasque: false,
        presets: MOCK_SNAPSHOT.presets.map((p) => ({ ...p, active: false })),
      },
    });

    renderWithProviders(<WarpPresetsCard />);

    expect(
      await screen.findByText(/Outbound tag 'warp-masque' not found in Xray config/i),
    ).toBeTruthy();

    const applyAllBtn = screen.getByRole('button', { name: /Apply AI \+ Streaming \+ Anti-Bot/i });
    const googleBtn = screen.getByRole('button', { name: /Google \/ Gemini/ });
    expect((applyAllBtn as HTMLButtonElement).disabled).toBe(true);
    expect((googleBtn as HTMLButtonElement).disabled).toBe(true);
    expect(HttpUtil.post).not.toHaveBeenCalled();
  });
});
