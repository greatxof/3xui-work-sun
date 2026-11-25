'use strict';

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');

const SITES = {
  xonix: {
    id: 'xonix',
    expectedTitle: 'XONIX — Neon Frontier',
  },
  'screenlab-v2': {
    id: 'screenlab-v2',
    expectedTitle: 'ScreenLab Offline v2 — Диагностика мониторов и дисплеев',
  },
  'ekranlab-offline': {
    id: 'ekranlab-offline',
    expectedTitle: 'ЭкранЛаб — автономная проверка монитора',
  },
  'lode-runner': {
    id: 'lode-runner',
    expectedTitle: 'Lode Runner • Золотые шахты',
  },
  'lode-runner-mac1984': {
    id: 'lode-runner-mac1984',
    expectedTitle: 'Lode Runner — Macintosh 1984',
  },
};

const VIEWPORTS = [
  { name: '320x568', width: 320, height: 568, category: 'mobile' },
  { name: '375x812', width: 375, height: 812, category: 'mobile' },
  { name: '390x844', width: 390, height: 844, category: 'mobile' },
  { name: '768x1024', width: 768, height: 1024, category: 'mobile' },
  { name: '1024x768', width: 1024, height: 768, category: 'desktop' },
  { name: '1440x900', width: 1440, height: 900, category: 'desktop' },
  { name: '1920x1080', width: 1920, height: 1080, category: 'desktop' },
];

function parseArgs(argv) {
  const args = {
    baseUrl: process.env.WEB_QA_URL || '',
    siteId: process.env.WEB_QA_SITE_ID || '',
    out: process.env.WEB_QA_OUT || '',
    mode: process.env.WEB_QA_MODE || 'full',
    expectedTitle: '',
    stepLabel: '',
    failOnOverflow: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === '--base-url' && argv[i + 1]) {
      args.baseUrl = argv[++i];
    } else if (key === '--site-id' && argv[i + 1]) {
      args.siteId = argv[++i];
    } else if (key === '--out' && argv[i + 1]) {
      args.out = argv[++i];
    } else if (key === '--mode' && argv[i + 1]) {
      args.mode = argv[++i];
    } else if (key === '--expected-title' && argv[i + 1]) {
      args.expectedTitle = argv[++i];
    } else if (key === '--step-label' && argv[i + 1]) {
      args.stepLabel = argv[++i];
    } else if (key === '--fail-on-overflow') {
      args.failOnOverflow = true;
    } else if (key === '--help' || key === '-h') {
      console.log(
        'Usage: node web_placeholders_qa.cjs --base-url <url> --site-id <id> [--mode full|switch] [--out <file.json>] [--expected-title <title>] [--step-label <label>] [--fail-on-overflow]'
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${key}`);
    }
  }
  if (!args.baseUrl) {
    throw new Error('Missing --base-url or WEB_QA_URL');
  }
  if (!args.siteId || !SITES[args.siteId]) {
    throw new Error(`Invalid or missing --site-id (${Object.keys(SITES).join(', ')})`);
  }
  if (!['full', 'switch'].includes(args.mode)) {
    throw new Error(`Unsupported --mode: ${args.mode}`);
  }
  return args;
}

function resolveChromePath() {
  if (process.env.CHROME_PATH) {
    return process.env.CHROME_PATH;
  }
  if (process.platform === 'linux') {
    return '/usr/bin/chromium';
  }
  return 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
}

function isAllowedNetworkUrl(urlStr, expectedOrigin) {
  if (
    urlStr.startsWith('data:') ||
    urlStr.startsWith('blob:') ||
    urlStr.startsWith('about:')
  ) {
    return { allowed: true, loopback127: true };
  }
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return { allowed: false, loopback127: false };
  }
  const sameOrigin = parsed.origin === expectedOrigin;
  const loopback127 = parsed.hostname === '127.0.0.1';
  return {
    allowed: sameOrigin && loopback127,
    loopback127,
  };
}

async function attachPageMonitors(context, page, expectedOrigin) {
  const telemetry = {
    consoleErrors: [],
    pageErrors: [],
    failedRequests: [],
    failedResponses: [],
    externalRequests: [],
    dialogs: [],
    allRequests: [],
    mainStatus: null,
  };

  const cdp = await context.newCDPSession(page);
  await cdp.send('Network.enable');
  await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });

  const cdpReqs = new Map();
  cdp.on('Network.requestWillBeSent', (ev) => {
    cdpReqs.set(ev.requestId, { url: ev.request.url, type: ev.type || 'Other' });
  });
  cdp.on('Network.responseReceived', (ev) => {
    if (ev.response.status >= 400) {
      telemetry.failedResponses.push({
        url: ev.response.url,
        status: ev.response.status,
        source: 'cdp',
      });
    }
  });
  cdp.on('Network.loadingFailed', (ev) => {
    const info = cdpReqs.get(ev.requestId) || { url: '(unknown)' };
    if (!ev.canceled) {
      telemetry.failedRequests.push({
        url: info.url,
        error: ev.errorText || 'loadingFailed',
        source: 'cdp',
      });
    }
  });

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      telemetry.consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    telemetry.pageErrors.push(err && err.message ? err.message : String(err));
  });
  page.on('dialog', async (dialog) => {
    telemetry.dialogs.push({ type: dialog.type(), message: dialog.message() });
    await dialog.dismiss().catch(() => {});
  });
  page.on('request', (req) => {
    const url = req.url();
    telemetry.allRequests.push(url);
    const verdict = isAllowedNetworkUrl(url, expectedOrigin);
    if (!verdict.allowed) {
      telemetry.externalRequests.push(url);
    }
  });
  page.on('requestfailed', (req) => {
    const errText = req.failure() ? req.failure().errorText : 'requestfailed';
    telemetry.failedRequests.push({
      url: req.url(),
      error: errText,
      source: 'playwright',
    });
  });
  page.on('response', (res) => {
    if (res.status() >= 400) {
      telemetry.failedResponses.push({
        url: res.url(),
        status: res.status(),
        source: 'playwright',
      });
    }
  });

  return telemetry;
}

async function inspectCanvas(page, selector) {
  return page.evaluate((sel) => {
    const el = document.querySelector(sel);
    if (!el) return { found: false };
    const rect = el.getBoundingClientRect();
    const style = window.getComputedStyle(el);
    const visible =
      rect.width > 0 &&
      rect.height > 0 &&
      style.display !== 'none' &&
      style.visibility !== 'hidden';
    const w = el.width || 0;
    const h = el.height || 0;
    let distinctColors = 0;
    let sampleHash = 0;
    let sampledPixels = 0;
    if (w > 0 && h > 0) {
      const ctx = el.getContext('2d');
      if (ctx) {
        const data = ctx.getImageData(0, 0, w, h).data;
        const total = w * h;
        let step = total <= 1200000 ? 1 : Math.max(1, Math.floor(total / 250000));
        if (step > 1) {
          const gcd = (a, b) => (b === 0 ? a : gcd(b, a % b));
          while (gcd(step, w) !== 1) step += 1;
        }
        const seen = new Set();
        let hash = 2166136261;
        for (let idx = 0; idx < total; idx += step) {
          const p = idx * 4;
          const r = data[p];
          const g = data[p + 1];
          const b = data[p + 2];
          const a = data[p + 3];
          if (seen.size < 4096) {
            seen.add((r << 16) | (g << 8) | b);
          }
          hash ^= r;
          hash = Math.imul(hash, 16777619) >>> 0;
          hash ^= g;
          hash = Math.imul(hash, 16777619) >>> 0;
          hash ^= b;
          hash = Math.imul(hash, 16777619) >>> 0;
          hash ^= a;
          hash = Math.imul(hash, 16777619) >>> 0;
          sampledPixels += 1;
        }
        distinctColors = seen.size;
        sampleHash = hash;
      }
    }
    return {
      found: true,
      visible,
      cssWidth: Math.round(rect.width * 100) / 100,
      cssHeight: Math.round(rect.height * 100) / 100,
      bitmapWidth: w,
      bitmapHeight: h,
      sampledPixels,
      distinctColors,
      nonUniform: distinctColors > 1,
      sampleHash,
    };
  }, selector);
}

async function runSiteInteractions(page, siteId) {
  const details = { siteId, checks: [] };
  const record = (name, ok, extra = {}) => {
    details.checks.push({ name, ok: Boolean(ok), ...extra });
    assert.ok(ok, `${siteId} interaction check failed: ${name} (${JSON.stringify(extra)})`);
  };

  if (siteId === 'xonix') {
    const initialCanvas = await inspectCanvas(page, '#canvas');
    record('initial_canvas_non_uniform', initialCanvas.found && initialCanvas.visible && initialCanvas.nonUniform, initialCanvas);

    const gridBefore = await page.locator('#gridState').innerText();
    record('initial_ready_hud', gridBefore.includes('ГОТОВ К СТАРТУ'), { gridBefore });

    await page.click('#modalButton');
    const overlayHidden = await page.locator('#overlay').evaluate((el) => el.classList.contains('hidden'));
    const gridPlaying = await page.locator('#gridState').innerText();
    record('start_game_click', overlayHidden && gridPlaying.includes('СИСТЕМА АКТИВНА'), { overlayHidden, gridPlaying });

    await page.keyboard.down('ArrowDown');
    await page.waitForTimeout(240);
    await page.keyboard.up('ArrowDown');
    await page.keyboard.down('ArrowRight');
    await page.waitForTimeout(180);
    await page.keyboard.up('ArrowRight');
    await page.waitForTimeout(60);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

    const movedCanvas = await inspectCanvas(page, '#canvas');
    record('keyboard_move_updates_frame', movedCanvas.nonUniform && movedCanvas.sampleHash !== initialCanvas.sampleHash, {
      beforeHash: initialCanvas.sampleHash,
      afterHash: movedCanvas.sampleHash,
      distinctColors: movedCanvas.distinctColors,
    });

    await page.keyboard.press('Space');
    await page.waitForTimeout(60);
    const bombsText = (await page.locator('#bombs').innerText()).trim();
    const livesText = (await page.locator('#lives').innerText()).trim();
    const toastText = (await page.locator('#toast').innerText()).trim();
    record(
      'bomb_or_hud_response',
      bombsText === '2' || toastText.length > 0 || livesText !== '♥ ♥ ♥',
      { bombsText, livesText, toastText }
    );

    await page.keyboard.press('KeyP');
    const gridPaused = await page.locator('#gridState').innerText();
    const pauseTitle = await page.locator('#modalTitle').innerText();
    record('keyboard_pause', gridPaused.includes('ПАУЗА') && pauseTitle === 'Пауза', { gridPaused, pauseTitle });

    await page.click('#pauseButton');
    const gridResumed = await page.locator('#gridState').innerText();
    record('button_resume', gridResumed.includes('СИСТЕМА АКТИВНА'), { gridResumed });

    await page.click('#restartButton');
    await page.waitForTimeout(80);
    const restartLives = (await page.locator('#lives').innerText()).trim();
    const restartScore = (await page.locator('#score').innerText()).trim();
    const restartCanvas = await inspectCanvas(page, '#canvas');
    record(
      'restart_clean',
      restartLives === '♥ ♥ ♥' && restartScore === '000000' && restartCanvas.nonUniform,
      { restartLives, restartScore, nonUniform: restartCanvas.nonUniform }
    );
    return details;
  }

  if (siteId === 'screenlab-v2') {
    await page.waitForFunction(() => document.querySelectorAll('#diag-grid .diag-item').length >= 6, { timeout: 4000 });
    const diagItems = await page.locator('#diag-grid .diag-item').count();
    record('diagnostics_populated', diagItems >= 6, { diagItems });

    await page.click('#res-profile-pills [data-res="qhd"]');
    await page.click('#hz-profile-pills [data-hz="144"]');
    const profileText = await page.locator('#profile-status-box').innerText();
    record('profile_pills_update_status', profileText.includes('2K QHD') && profileText.includes('144 Гц'), { profileText });

    await page.fill('#custom-hex', '#10B981');
    const rgbVals = await page.evaluate(() => ({
      r: document.getElementById('val-r').textContent,
      g: document.getElementById('val-g').textContent,
      b: document.getElementById('val-b').textContent,
    }));
    record('custom_hex_syncs_rgb', rgbVals.r === '16' && rgbVals.g === '185' && rgbVals.b === '129', rgbVals);

    const wakeHud = async () => {
      await page.mouse.move(720, 450, { steps: 2 });
      await page.locator('#test-stage').evaluate((el) => {
        el.dispatchEvent(new MouseEvent('mousemove', { bubbles: true, clientX: 720, clientY: 450 }));
      });
    };

    await page.click('[data-test="resolution"]');
    const resCanvas = await inspectCanvas(page, '#res-grid-canvas');
    record('resolution_grid_canvas_renders', resCanvas.found && resCanvas.visible && resCanvas.nonUniform, resCanvas);
    await wakeHud();
    await page.click('#hud-controls [data-rp="uhd"]');
    const uhdActive = await page.locator('#hud-controls [data-rp="uhd"]').evaluate((el) => el.classList.contains('active'));
    const uhdCanvas = await inspectCanvas(page, '#res-grid-canvas');
    record('resolution_profile_switch_in_hud', uhdActive && uhdCanvas.nonUniform, { uhdActive, distinctColors: uhdCanvas.distinctColors });
    await wakeHud();
    await page.click('#hud-exit');
    record('exit_resolution_stage', !(await page.locator('#test-stage').evaluate((el) => el.classList.contains('active'))));

    await page.click('[data-test="gradients"]');
    const gradCount = await page.locator('#test-canvas-layer .grad-strip').count();
    record('gradients_mode_renders', gradCount === 5, { gradCount });
    await page.keyboard.press('Escape');
    record('escape_closes_stage', !(await page.locator('#test-stage').evaluate((el) => el.classList.contains('active'))));

    await page.click('[data-test="checkerboard"]');
    const chk1 = await inspectCanvas(page, '#checker-canvas');
    await wakeHud();
    await page.click('#hud-controls [data-sz="4"]');
    const chkStatus = await page.locator('#hud-status').innerText();
    const chk4 = await inspectCanvas(page, '#checker-canvas');
    await wakeHud();
    await page.click('#hud-exit');
    record('checkerboard_canvas_and_size_switch', chk1.nonUniform && chk4.nonUniform && chkStatus.includes('4px'), {
      chkStatus,
      colors1: chk1.distinctColors,
      colors4: chk4.distinctColors,
    });

    await page.click('[data-test="fps"]');
    await page.waitForTimeout(600);
    await wakeHud();
    await page.click('#hud-controls [data-thz="240"]');
    const fpsHud = await page.locator('#hud-status').innerText();
    const fpsCounter = await page.locator('#fps-counter').innerText();
    await wakeHud();
    await page.click('#hud-exit');
    record('fps_comparison_mode', fpsHud.includes('240 Гц') && fpsCounter.length > 0, { fpsHud, fpsCounter });

    await page.click('[data-test="tint"]');
    const tintCells = await page.locator('#test-canvas-layer .tint-cell').count();
    await wakeHud();
    await page.click('#hud-exit');
    record('tint_uniformity_cells', tintCells === 6, { tintCells });

    await page.click('[data-test="deadpixel"]');
    const dpBefore = await page.locator('#hud-status').innerText();
    await wakeHud();
    await page.click('#dp-next');
    const dpAfter = await page.locator('#hud-status').innerText();
    await wakeHud();
    await page.click('#hud-exit');
    record('deadpixel_slide_advance', dpBefore !== dpAfter, { dpBefore, dpAfter });

    await page.click('[data-test="pwm"]');
    const pwmVisible = await page.locator('#pwm-confirm').isVisible();
    await page.click('#pwm-cancel');
    record('pwm_safety_prompt_and_cancel', pwmVisible && !(await page.locator('#test-stage').evaluate((el) => el.classList.contains('active'))), { pwmVisible });

    await page.click('#btn-start-colors');
    const color1 = await page.locator('#hud-status').innerText();
    await page.keyboard.press('ArrowRight');
    const color2 = await page.locator('#hud-status').innerText();
    await page.keyboard.press('Escape');
    record('color_swatches_keyboard_advance', color1.includes('1/12') && color2.includes('2/12'), { color1, color2 });

    await page.click('.nav-btn[data-tab="help"]');
    const helpActive = await page.locator('#tab-help').evaluate((el) => el.classList.contains('active'));
    const faqCount = await page.locator('#faq-container .faq-item').count();
    await page.locator('#faq-container .faq-item summary').first().click();
    const faqOpened = await page.locator('#faq-container .faq-item').first().evaluate((el) => el.hasAttribute('open'));
    await page.click('.nav-btn[data-tab="tests"]');
    const testsActive = await page.locator('#tab-tests').evaluate((el) => el.classList.contains('active'));
    record('help_tab_and_faq_toggle', helpActive && faqCount === 12 && faqOpened && testsActive, { helpActive, faqCount, faqOpened, testsActive });
    return details;
  }

  if (siteId === 'ekranlab-offline') {
    const homeCards = await page.locator('#toolsGrid .tool-card').count();
    record('home_tool_cards_count', homeCards === 26, { homeCards });

    const lightBefore = await page.evaluate(() => document.body.classList.contains('light'));
    await page.click('#themeBtn');
    const lightAfter = await page.evaluate(() => document.body.classList.contains('light'));
    await page.click('#themeBtn');
    const lightRestored = await page.evaluate(() => document.body.classList.contains('light'));
    record('theme_toggle', !lightBefore && lightAfter && !lightRestored, { lightBefore, lightAfter, lightRestored });

    await page.click('a[data-nav="tools"]');
    const hashTools = await page.evaluate(() => window.location.hash);
    await page.click('[data-filter="Движение"]');
    const motionCards = await page.locator('#toolsGrid .tool-card').count();
    await page.click('[data-filter="Все"]');
    await page.fill('#toolSearch', 'гамма');
    const gammaCards = await page.locator('#toolsGrid .tool-card').count();
    await page.fill('#toolSearch', '');
    const restoredCards = await page.locator('#toolsGrid .tool-card').count();
    record('tools_route_filter_and_search', hashTools === '#tools' && motionCards === 5 && gammaCards === 1 && restoredCards === 26, {
      hashTools,
      motionCards,
      gammaCards,
      restoredCards,
    });

    await page.click('a[href="#tool/gamma"]');
    await page.waitForTimeout(80);
    const gammaCanvas = await inspectCanvas(page, '#previewCanvas');
    record('tool_detail_preview_canvas', gammaCanvas.found && gammaCanvas.visible && gammaCanvas.nonUniform, gammaCanvas);

    await page.click('.mode-button[data-mode="1"]');
    const modeLabel = (await page.locator('#modeLabel').innerText()).trim();
    record('tool_detail_mode_switch', modeLabel === 'Переходы', { modeLabel });

    await page.click('#detailLaunch');
    await page.waitForTimeout(80);
    const fullActive = await page.locator('#fullscreen').evaluate((el) => el.classList.contains('active'));
    const fullCanvas = await inspectCanvas(page, '#fullCanvas');
    const fullCount2 = (await page.locator('#fullCount').innerText()).trim();
    await page.click('#prevBtn');
    const fullCount1 = (await page.locator('#fullCount').innerText()).trim();
    const fullCanvasPrev = await inspectCanvas(page, '#fullCanvas');
    await page.click('#closeBtn');
    const fullClosed = await page.locator('#fullscreen').evaluate((el) => !el.classList.contains('active'));
    record(
      'fullscreen_canvas_launch_switch_exit',
      fullActive && fullCanvas.nonUniform && fullCount2 === '2 / 3' && fullCount1 === '1 / 3' && fullCanvasPrev.nonUniform && fullClosed,
      { fullActive, fullCount2, fullCount1, fullClosed, fullColors: fullCanvas.distinctColors }
    );

    await page.click('a[data-nav="guide"]');
    const hashGuide = await page.evaluate(() => window.location.hash);
    const guideCards = await page.locator('.tool-guide .guide-card').count();
    record('guide_route', hashGuide === '#guide' && guideCards === 4, { hashGuide, guideCards });

    await page.click('a[data-nav="report"]');
    const hashReport = await page.evaluate(() => window.location.hash);
    const reportRows = await page.locator('.report-row').count();
    await page.click('[data-status="pixels|ok"]');
    const goodCount = (await page.locator('#goodCount').innerText()).trim();
    await page.fill('#reportNotes', 'QA browser regression check');
    const downloadPromise = page.waitForEvent('download');
    await page.click('#exportJson');
    const download = await downloadPromise;
    const downloadName = download.suggestedFilename();
    record(
      'report_route_and_local_blob_export',
      hashReport === '#report' && reportRows === 26 && goodCount === '1' && /^screenlab-report-.*\.json$/.test(downloadName),
      { hashReport, reportRows, goodCount, downloadName }
    );

    await page.click('a[data-nav="home"]');
    return details;
  }

  if (siteId === 'lode-runner') {
    const initialCanvas = await inspectCanvas(page, '#board');
    record('initial_canvas_non_uniform', initialCanvas.found && initialCanvas.visible && initialCanvas.nonUniform, initialCanvas);

    const statusBefore = (await page.locator('#status').innerText()).trim();
    record('initial_status_ready', statusBefore === 'Готов к старту', { statusBefore });

    await page.click('#action');
    await page.waitForTimeout(150);
    const overlayHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    const statusPlaying = (await page.locator('#status').innerText()).trim();
    record('start_play_button', overlayHidden && statusPlaying.length > 0 && statusPlaying !== 'Готов к старту', { overlayHidden, statusPlaying });

    await page.keyboard.down('ArrowRight');
    await page.waitForTimeout(360);
    await page.keyboard.up('ArrowRight');
    await page.keyboard.press('KeyZ');
    await page.waitForTimeout(80);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

    const movedCanvas = await inspectCanvas(page, '#board');
    const scoreText = (await page.locator('#score').innerText()).trim();
    const goldText = (await page.locator('#gold').innerText()).trim();
    record(
      'movement_updates_canvas_and_hud',
      movedCanvas.nonUniform && movedCanvas.sampleHash !== initialCanvas.sampleHash && Number(scoreText) > 0,
      {
        beforeHash: initialCanvas.sampleHash,
        afterHash: movedCanvas.sampleHash,
        scoreText,
        goldText,
      }
    );

    const levelOptions = await page.locator('#levelSelect option').count();
    record('level_selector_populated', levelOptions === 8, { levelOptions });

    await page.keyboard.press('KeyP');
    const pauseHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    const pauseTitle = (await page.locator('#overlayTitle').innerText()).trim();
    record('pause_keyboard', !pauseHidden && pauseTitle === 'Пауза', { pauseHidden, pauseTitle });

    await page.click('#action');
    const resumedHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    record('resume_from_pause', resumedHidden, { resumedHidden });

    await page.click('#sound');
    const soundOn = await page.locator('#sound').getAttribute('aria-pressed');
    await page.click('#sound');
    const soundOff = await page.locator('#sound').getAttribute('aria-pressed');
    record('sound_toggle', soundOn === 'true' && soundOff === 'false', { soundOn, soundOff });

    await page.click('#restart');
    await page.waitForTimeout(80);
    const restartLives = (await page.locator('#lives').innerText()).trim();
    const restartHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    const restartCanvas = await inspectCanvas(page, '#board');
    record('restart_clean', restartLives === '♥♥♥' && restartHidden && restartCanvas.nonUniform, {
      restartLives,
      restartHidden,
      nonUniform: restartCanvas.nonUniform,
    });
    return details;
  }

  if (siteId === 'lode-runner-mac1984') {
    const initialCanvas = await inspectCanvas(page, '#gameCanvas');
    record('initial_1bit_canvas_non_uniform', initialCanvas.found && initialCanvas.visible && initialCanvas.nonUniform && initialCanvas.distinctColors >= 2, initialCanvas);

    await page.click('#help');
    const aboutOpen = await page.locator('#about').evaluate((el) => el.open);
    await page.click('#aboutOK');
    const aboutClosed = await page.locator('#about').evaluate((el) => !el.open);
    record('about_dialog_open_and_close', aboutOpen && aboutClosed, { aboutOpen, aboutClosed });

    await page.locator('#menu summary', { hasText: 'File' }).click();
    await page.click('#closeGame');
    const windowHidden = await page.locator('#gameWindow').evaluate((el) => el.hidden);
    const iconVisible = await page.locator('#desktopIcon').evaluate((el) => !el.hidden);
    await page.click('#desktopIcon');
    const windowReopened = await page.locator('#gameWindow').evaluate((el) => !el.hidden);
    record('mac_file_menu_close_and_desktop_icon_reopen', windowHidden && iconVisible && windowReopened, {
      windowHidden,
      iconVisible,
      windowReopened,
    });

    await page.click('#action');
    await page.waitForTimeout(100);
    const overlayHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    const menuRun = (await page.locator('#menuStatus').innerText()).trim();
    record('start_game_action', overlayHidden && menuRun.includes('| RUN'), { overlayHidden, menuRun });

    await page.keyboard.down('ArrowRight');
    await page.waitForTimeout(360);
    await page.keyboard.up('ArrowRight');
    await page.keyboard.press('KeyX');
    await page.waitForTimeout(80);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));

    const movedCanvas = await inspectCanvas(page, '#gameCanvas');
    record('keyboard_movement_updates_canvas', movedCanvas.nonUniform && movedCanvas.sampleHash !== initialCanvas.sampleHash, {
      beforeHash: initialCanvas.sampleHash,
      afterHash: movedCanvas.sampleHash,
    });

    await page.click('#pause');
    const pauseMenu = (await page.locator('#menuStatus').innerText()).trim();
    const pauseTitle = (await page.locator('#messageTitle').innerText()).trim();
    record('pause_button', pauseMenu.includes('| PAUSED') && pauseTitle === 'Paused', { pauseMenu, pauseTitle });

    await page.click('#action');
    const resumedMenu = (await page.locator('#menuStatus').innerText()).trim();
    record('resume_action', resumedMenu.includes('| RUN'), { resumedMenu });

    await page.locator('#menu summary', { hasText: 'Game' }).click();
    await page.click('#menuRestart');
    await page.waitForTimeout(80);
    const livesText = (await page.locator('#lives').innerText()).trim();
    const restartHidden = await page.locator('#overlay').evaluate((el) => el.hidden);
    record('game_menu_restart', livesText === 'MEN 03' && restartHidden, { livesText, restartHidden });

    await page.locator('#menu summary', { hasText: 'Sound' }).click();
    await page.click('#sound');
    const soundOn = await page.locator('#sound').getAttribute('aria-pressed');
    await page.locator('#menu summary', { hasText: 'Sound' }).click();
    await page.click('#sound');
    const soundOff = await page.locator('#sound').getAttribute('aria-pressed');
    record('sound_menu_toggle', soundOn === 'true' && soundOff === 'false', { soundOn, soundOff });

    const sectorOptions = await page.locator('#sector option').count();
    record('level_select_8_sectors', sectorOptions === 8, { sectorOptions });
    return details;
  }

  throw new Error(`Unhandled siteId: ${siteId}`);
}

async function measureViewport(browser, baseUrl, siteId, expectedOrigin, vp) {
  const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
  const page = await context.newPage();
  const telemetry = await attachPageMonitors(context, page, expectedOrigin);

  try {
    const resp = await page.goto(baseUrl, { waitUntil: 'load' });
    telemetry.mainStatus = resp ? resp.status() : null;
    if (siteId === 'screenlab-v2') {
      await page.waitForFunction(() => document.querySelectorAll('#diag-grid .diag-item').length >= 6, { timeout: 4000 });
    } else {
      await page.waitForTimeout(220);
    }

    const metrics = await page.evaluate(() => {
      const innerWidth = window.innerWidth;
      const scrollWidth = document.documentElement.scrollWidth;
      const bodyScrollWidth = document.body ? document.body.scrollWidth : 0;
      const bodyTextLength = document.body ? document.body.innerText.trim().length : 0;

      const isVisible = (el) => {
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        return (
          rect.width > 0 &&
          rect.height > 0 &&
          style.display !== 'none' &&
          style.visibility !== 'hidden'
        );
      };

      const serializeBoxes = (nodes, limit) => {
        const list = [];
        for (const el of nodes) {
          if (!isVisible(el)) continue;
          const r = el.getBoundingClientRect();
          list.push({
            id: el.id || null,
            width: Math.round(r.width * 100) / 100,
            height: Math.round(r.height * 100) / 100,
            x: Math.round(r.x * 100) / 100,
            y: Math.round(r.y * 100) / 100,
            fitsViewport: r.left >= -1 && r.right <= innerWidth + 1,
          });
          if (limit && list.length >= limit) break;
        }
        return list;
      };

      const allCanvases = Array.from(document.querySelectorAll('canvas'));
      const allSvgs = Array.from(document.querySelectorAll('svg'));
      const visibleCanvases = serializeBoxes(allCanvases, 10);
      const visibleSvgs = serializeBoxes(allSvgs, 5);
      const visibleSvgTotal = allSvgs.filter(isVisible).length;

      const overflowingElements = [];
      if (scrollWidth > innerWidth) {
        for (const el of document.querySelectorAll('body *')) {
          if (!isVisible(el)) continue;
          const r = el.getBoundingClientRect();
          if (r.right > innerWidth + 1) {
            overflowingElements.push({
              tag: el.tagName.toLowerCase(),
              id: el.id || null,
              className: typeof el.className === 'string' ? el.className.slice(0, 60) : null,
              right: Math.round(r.right * 100) / 100,
              overflowPx: Math.round((r.right - innerWidth) * 100) / 100,
            });
            if (overflowingElements.length >= 5) break;
          }
        }
      }

      return {
        innerWidth,
        scrollWidth,
        overflowX: scrollWidth - innerWidth,
        bodyScrollWidth,
        bodyTextLength,
        visibleCanvasCount: visibleCanvases.length,
        visibleSvgCount: visibleSvgTotal,
        canvases: visibleCanvases,
        svgs: visibleSvgs,
        overflowingElements,
      };
    });

    const hasMedia = metrics.visibleCanvasCount + metrics.visibleSvgCount > 0;
    return {
      name: vp.name,
      width: vp.width,
      height: vp.height,
      category: vp.category,
      httpStatus: telemetry.mainStatus,
      innerWidth: metrics.innerWidth,
      scrollWidth: metrics.scrollWidth,
      overflowX: metrics.overflowX,
      noHorizontalOverflow: metrics.overflowX <= 0,
      bodyScrollWidth: metrics.bodyScrollWidth,
      bodyTextLength: metrics.bodyTextLength,
      hasText: metrics.bodyTextLength > 0,
      visibleCanvasCount: metrics.visibleCanvasCount,
      visibleSvgCount: metrics.visibleSvgCount,
      canvases: metrics.canvases,
      svgs: metrics.svgs,
      hasVisibleCanvasOrSvg: hasMedia,
      overflowingElements: metrics.overflowingElements,
      consoleErrorCount: telemetry.consoleErrors.length,
      pageErrorCount: telemetry.pageErrors.length,
      externalRequestCount: telemetry.externalRequests.length,
      failedRequestCount: telemetry.failedRequests.length + telemetry.failedResponses.length,
    };
  } finally {
    await context.close();
  }
}

async function runFullSiteQa(browser, args) {
  const siteSpec = SITES[args.siteId];
  const expectedTitle = args.expectedTitle || siteSpec.expectedTitle;
  const expectedOrigin = new URL(args.baseUrl).origin;

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const telemetry = await attachPageMonitors(context, page, expectedOrigin);

  let title = '';
  let bodyTextLength = 0;
  let initialMedia = { visibleCanvasCount: 0, visibleSvgCount: 0, canvases: [], svgs: [] };
  let interactions = null;

  try {
    const resp = await page.goto(args.baseUrl, { waitUntil: 'load' });
    telemetry.mainStatus = resp ? resp.status() : null;
    assert.equal(telemetry.mainStatus, 200, `Expected HTTP 200 for ${args.siteId}, got ${telemetry.mainStatus}`);

    title = (await page.title()).trim();
    assert.ok(title.length > 0, `${args.siteId}: empty <title>`);
    assert.equal(title, expectedTitle, `${args.siteId}: title mismatch (${title} != ${expectedTitle})`);

    bodyTextLength = await page.evaluate(() => (document.body ? document.body.innerText.trim().length : 0));
    assert.ok(bodyTextLength > 0, `${args.siteId}: empty document.body.innerText`);

    initialMedia = await page.evaluate(() => {
      const isVisible = (el) => {
        const r = el.getBoundingClientRect();
        const s = window.getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
      };
      const canvases = Array.from(document.querySelectorAll('canvas')).filter(isVisible).map((el) => {
        const r = el.getBoundingClientRect();
        return { id: el.id || null, width: Math.round(r.width), height: Math.round(r.height) };
      });
      const svgs = Array.from(document.querySelectorAll('svg')).filter(isVisible).map((el) => {
        const r = el.getBoundingClientRect();
        return { id: el.id || null, width: Math.round(r.width), height: Math.round(r.height) };
      });
      return {
        visibleCanvasCount: canvases.length,
        visibleSvgCount: svgs.length,
        canvases,
        svgs: svgs.slice(0, 5),
      };
    });

    interactions = await runSiteInteractions(page, args.siteId);
    await page.waitForTimeout(150);
  } finally {
    await context.close();
  }

  assert.deepStrictEqual(telemetry.consoleErrors, [], `${args.siteId}: console.error detected`);
  assert.deepStrictEqual(telemetry.pageErrors, [], `${args.siteId}: pageerror detected`);
  assert.deepStrictEqual(telemetry.failedRequests, [], `${args.siteId}: failed requests detected`);
  assert.deepStrictEqual(telemetry.failedResponses, [], `${args.siteId}: HTTP >= 400 responses detected`);
  assert.deepStrictEqual(telemetry.externalRequests, [], `${args.siteId}: external network requests detected`);
  assert.deepStrictEqual(telemetry.dialogs, [], `${args.siteId}: unexpected native dialogs detected`);

  const viewports = [];
  for (const vp of VIEWPORTS) {
    const measured = await measureViewport(browser, args.baseUrl, args.siteId, expectedOrigin, vp);
    assert.equal(measured.httpStatus, 200, `${args.siteId} @ ${vp.name}: HTTP != 200`);
    assert.equal(measured.consoleErrorCount, 0, `${args.siteId} @ ${vp.name}: console.error`);
    assert.equal(measured.pageErrorCount, 0, `${args.siteId} @ ${vp.name}: pageerror`);
    assert.equal(measured.externalRequestCount, 0, `${args.siteId} @ ${vp.name}: external request`);
    assert.equal(measured.failedRequestCount, 0, `${args.siteId} @ ${vp.name}: failed request`);
    assert.ok(measured.hasText, `${args.siteId} @ ${vp.name}: empty body text`);
    assert.ok(measured.hasVisibleCanvasOrSvg, `${args.siteId} @ ${vp.name}: missing visible canvas/svg`);
    viewports.push(measured);
  }

  const desktopVps = viewports.filter((v) => v.category === 'desktop');
  const mobileVps = viewports.filter((v) => v.category === 'mobile');
  const desktopOverflowViewports = desktopVps.filter((v) => !v.noHorizontalOverflow).map((v) => ({ name: v.name, overflowX: v.overflowX }));
  const mobileOverflowViewports = mobileVps.filter((v) => !v.noHorizontalOverflow).map((v) => ({ name: v.name, overflowX: v.overflowX }));

  if (args.failOnOverflow && (desktopOverflowViewports.length > 0 || mobileOverflowViewports.length > 0)) {
    throw new Error(`${args.siteId}: horizontal overflow detected`);
  }

  return {
    mode: 'full',
    siteId: args.siteId,
    baseUrl: args.baseUrl,
    httpStatus: telemetry.mainStatus,
    title,
    expectedTitle,
    bodyTextLength,
    initialMedia,
    requestCount: telemetry.allRequests.length,
    consoleErrorCount: telemetry.consoleErrors.length,
    pageErrorCount: telemetry.pageErrors.length,
    failedRequestCount: telemetry.failedRequests.length + telemetry.failedResponses.length,
    externalRequestCount: telemetry.externalRequests.length,
    dialogCount: telemetry.dialogs.length,
    interactionsPassed: interactions.checks.every((c) => c.ok),
    interactions: interactions.checks,
    responsive: {
      desktopViewportsPassed: desktopOverflowViewports.length === 0,
      mobileViewportsPassed: mobileOverflowViewports.length === 0,
      desktopOverflowViewports,
      mobileOverflowViewports,
      viewports,
    },
    functionalPass: true,
  };
}

async function runSwitchVerify(browser, args) {
  const siteSpec = SITES[args.siteId];
  const expectedTitle = args.expectedTitle || siteSpec.expectedTitle;
  const expectedOrigin = new URL(args.baseUrl).origin;

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const telemetry = await attachPageMonitors(context, page, expectedOrigin);

  try {
    const resp = await page.goto(args.baseUrl, { waitUntil: 'load' });
    telemetry.mainStatus = resp ? resp.status() : null;
    assert.equal(telemetry.mainStatus, 200, `Switch verify HTTP != 200 for ${args.siteId}`);
    if (args.siteId === 'screenlab-v2') {
      await page.waitForFunction(() => document.querySelectorAll('#diag-grid .diag-item').length >= 6, { timeout: 4000 });
    } else {
      await page.waitForTimeout(120);
    }

    const snapshot = await page.evaluate(() => {
      const isVisible = (el) => {
        const r = el.getBoundingClientRect();
        const s = window.getComputedStyle(el);
        return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
      };
      const canvases = Array.from(document.querySelectorAll('canvas')).filter(isVisible).map((el) => ({
        id: el.id || null,
        width: Math.round(el.getBoundingClientRect().width),
        height: Math.round(el.getBoundingClientRect().height),
      }));
      const svgs = Array.from(document.querySelectorAll('svg')).filter(isVisible).map((el) => ({
        id: el.id || null,
        width: Math.round(el.getBoundingClientRect().width),
        height: Math.round(el.getBoundingClientRect().height),
      }));
      const text = document.body ? document.body.innerText.trim() : '';
      return {
        title: document.title.trim(),
        bodyTextLength: text.length,
        headingText: document.querySelector('h1') ? document.querySelector('h1').innerText.trim() : '',
        canvases,
        svgsCount: svgs.length,
      };
    });

    assert.equal(snapshot.title, expectedTitle, `Switch title mismatch: ${snapshot.title} != ${expectedTitle}`);
    assert.ok(snapshot.bodyTextLength > 0, `Empty body on switch to ${args.siteId}`);
    assert.ok(snapshot.canvases.length + snapshot.svgsCount > 0, `Missing canvas/svg on switch to ${args.siteId}`);

    const markerChecks = {
      xonix: () => page.locator('#canvas').isVisible() && page.locator('#modalButton').isVisible(),
      'screenlab-v2': () => page.locator('#res-profile-pills').isVisible() && page.locator('#btn-start-colors').isVisible(),
      'ekranlab-offline': () => page.locator('#toolsGrid .tool-card').count().then((n) => n === 26),
      'lode-runner': () => page.locator('#board').isVisible() && page.locator('#levelSelect').isVisible(),
      'lode-runner-mac1984': () => page.locator('#gameCanvas').isVisible() && page.locator('#menuStatus').isVisible(),
    };
    const markerOk = await markerChecks[args.siteId]();
    assert.ok(markerOk, `DOM marker mismatch for switched site ${args.siteId}`);

    assert.deepStrictEqual(telemetry.consoleErrors, [], `${args.siteId} switch: console.error`);
    assert.deepStrictEqual(telemetry.pageErrors, [], `${args.siteId} switch: pageerror`);
    assert.deepStrictEqual(telemetry.failedRequests, [], `${args.siteId} switch: failedRequests`);
    assert.deepStrictEqual(telemetry.failedResponses, [], `${args.siteId} switch: failedResponses`);
    assert.deepStrictEqual(telemetry.externalRequests, [], `${args.siteId} switch: externalRequests`);
    assert.deepStrictEqual(telemetry.dialogs, [], `${args.siteId} switch: dialogs`);

    return {
      mode: 'switch',
      stepLabel: args.stepLabel || args.siteId,
      siteId: args.siteId,
      baseUrl: args.baseUrl,
      httpStatus: telemetry.mainStatus,
      title: snapshot.title,
      expectedTitle,
      headingText: snapshot.headingText,
      bodyTextLength: snapshot.bodyTextLength,
      visibleCanvasCount: snapshot.canvases.length,
      visibleSvgCount: snapshot.svgsCount,
      canvases: snapshot.canvases,
      consoleErrorCount: telemetry.consoleErrors.length,
      pageErrorCount: telemetry.pageErrors.length,
      failedRequestCount: telemetry.failedRequests.length + telemetry.failedResponses.length,
      externalRequestCount: telemetry.externalRequests.length,
      passed: true,
    };
  } finally {
    await context.close();
  }
}

(async () => {
  const args = parseArgs(process.argv.slice(2));
  const executablePath = resolveChromePath();
  const browser = await chromium.launch({
    headless: true,
    executablePath,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-background-networking', '--disable-gpu'],
  });

  try {
    const result =
      args.mode === 'switch'
        ? await runSwitchVerify(browser, args)
        : await runFullSiteQa(browser, args);

    const payload = JSON.stringify(result, null, 2) + '\n';
    if (args.out) {
      fs.mkdirSync(path.dirname(args.out), { recursive: true });
      fs.writeFileSync(args.out, payload, 'utf8');
    }
    console.log(
      JSON.stringify({
        siteId: result.siteId,
        mode: result.mode,
        httpStatus: result.httpStatus,
        title: result.title,
        passed: result.mode === 'switch' ? result.passed : result.functionalPass,
        desktopViewportsPassed: result.responsive ? result.responsive.desktopViewportsPassed : undefined,
        mobileViewportsPassed: result.responsive ? result.responsive.mobileViewportsPassed : undefined,
        out: args.out || null,
      })
    );
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
