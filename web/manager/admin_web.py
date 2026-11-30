"""Loopback-only Admin Web UI and JSON API for Xray core switching and h2Flow inbound management."""
from functools import partial
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
from pathlib import Path
import threading

from release import inbound_h2flow as default_h2flow_mod
from release import xray_core_manager as default_core_mgr_mod
from release import xray_preflight as default_preflight_mod

from .validator import WebManagerError


MAX_JSON_BODY_BYTES = 1024 * 1024
_LOOPBACK_HOSTS = {
    '127.0.0.1': '127.0.0.1',
    'localhost': '127.0.0.1',
    '::1': '::1',
}
CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _security_headers() -> dict[str, str]:
    return {
        'Content-Security-Policy': CSP_POLICY,
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
    }


def render_admin_html(csrf_token: str) -> str:
    """Render self-contained loopback Admin Web UI with zero external network assets."""
    token_json = json.dumps(csrf_token)
    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>3xui-work-sun Admin — Xray Core &amp; h2Flow</title>
<style>
:root{{--bg:#0b101b;--card:#121a2b;--border:#24324d;--fg:#e6edf7;--muted:#8fa3c7;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;}}
*{{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}}
body{{margin:0;background:var(--bg);color:var(--fg);padding:24px;}}
main{{max-width:1100px;margin:0 auto;display:grid;gap:20px;}}
h1,h2{{margin:0 0 10px;}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;}}
.row{{display:flex;flex-wrap:wrap;gap:12px;align-items:center;}}
label{{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted);min-width:180px;flex:1;}}
input,select,textarea{{background:#0d1422;color:var(--fg);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:14px;}}
button{{background:var(--accent);color:#06121e;border:0;border-radius:8px;padding:9px 14px;font-weight:600;cursor:pointer;}}
button.secondary{{background:#22304a;color:var(--fg);}}
button.warn{{background:var(--warn);color:#111;}}
.badge{{display:inline-block;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600;background:#1e293b;}}
.badge.ok{{background:rgba(34,197,94,.18);color:var(--ok);}}
.badge.warn{{background:rgba(245,158,11,.18);color:var(--warn);}}
pre{{background:#070b14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:12px;max-height:360px;white-space:pre-wrap;word-break:break-all;}}
.notice{{border-left:3px solid var(--warn);background:rgba(245,158,11,.08);padding:10px 12px;border-radius:6px;font-size:13px;color:var(--fg);}}
</style>
</head>
<body>
<main>
  <section class="card">
    <h1>3xui-work-sun — Xray Core &amp; h2Flow Admin</h1>
    <p class="notice"><strong>Loopback Admin:</strong> binds only to <code>127.0.0.1</code>. In <code>xhttp-reality-encryption-xtls-h2Flow</code>, <code>clients[].flow</code> MUST stay <code>""</code> (<code>disableFlow=true</code>), and changes must be saved via API/CLI (the 3x-ui web form strips custom <code>xhttpSettings</code> fields).</p>
  </section>

  <section class="card">
    <h2>1. Xray Core Switcher</h2>
    <div id="core-status" class="row" style="margin-bottom:12px;">Loading core status...</div>
    <div class="row">
      <label>Target Core Profile
        <select id="core-profile"></select>
      </label>
      <label>Release Tag
        <input id="core-tag" value="latest">
      </label>
      <div style="display:flex;gap:8px;align-self:flex-end;">
        <button id="btn-switch">Switch Core</button>
        <button id="btn-rollback" class="warn">Rollback Core</button>
        <button id="btn-refresh" class="secondary">Refresh</button>
      </div>
    </div>
    <pre id="core-log">Ready.</pre>
  </section>

  <section class="card">
    <h2>2. Preset: xhttp-reality-encryption-xtls-h2Flow &amp; Drift Guard</h2>
    <div class="row" style="margin-bottom:12px;">
      <label>TCP Port <input id="ib-port" type="number" value="10443"></label>
      <label>Server Host / Domain <input id="ib-host" placeholder="vpn.example.com"></label>
      <label>Listen IP <input id="ib-listen" value="0.0.0.0"></label>
      <label>REALITY Mode
        <select id="ib-reality-mode">
          <option value="auto">auto (prefer Self-Steal)</option>
          <option value="self-steal">self-steal (local decoy only)</option>
          <option value="external">external (public SNI)</option>
        </select>
      </label>
      <label>External Target <input id="ib-target" value="www.microsoft.com:443"></label>
      <label>Self-Steal Dest (optional) <input id="ib-ss-dest" placeholder="auto-detected"></label>
      <label>Self-Steal SNI (optional) <input id="ib-ss-sni" placeholder="auto-detected"></label>
      <label>Self-Steal xver (optional) <input id="ib-ss-xver" type="number" min="0" max="2" placeholder="0"></label>
      <label>Compat Mode
        <select id="ib-compat">
          <option value="strict">strict (require Jolymmiles)</option>
          <option value="auto-switch">auto-switch core</option>
          <option value="fallback">fallback (upstream compatible)</option>
        </select>
      </label>
    </div>
    <div id="reality-preview" class="row" style="margin-bottom:12px;"></div>
    <div class="row" style="margin-bottom:12px;">
      <button id="btn-probe" class="secondary">Probe REALITY Target</button>
      <button id="btn-create">Generate + Export Preset</button>
      <button id="btn-apply" class="warn">Generate + Apply to Panel</button>
      <button id="btn-vfy" class="secondary">Verify h2Flow Drift</button>
      <button id="btn-repair" class="warn">Repair h2Flow Drift</button>
    </div>
    <div class="row" style="margin-bottom:8px;">
      <button class="secondary export-tab" data-key="vlessUri">VLESS URI</button>
      <button class="secondary export-tab" data-key="xrayJolymmilesClient">Jolymmiles JSON</button>
      <button class="secondary export-tab" data-key="xrayOfficialClient">Official Xray JSON</button>
      <button class="secondary export-tab" data-key="singboxOutbound">sing-box</button>
      <button class="secondary export-tab" data-key="mihomoProxy">Mihomo</button>
    </div>
    <pre id="ib-out">No export generated yet.</pre>
  </section>
</main>
<script>
const CSRF = {token_json};
let lastExports = null;
async function api(path, method='GET', body=null) {{
  const opts = {{method, headers: {{'X-Work-Sun-Token': CSRF}}}};
  if (body !== null) {{
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }}
  const res = await fetch(path, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}}
async function loadCore() {{
  const [profs, st] = await Promise.all([api('/api/core/profiles'), api('/api/core/status')]);
  const sel = document.getElementById('core-profile');
  sel.replaceChildren();
  for (const p of profs.profiles) {{
    const opt = document.createElement('option');
    opt.value = p.profile_id;
    opt.textContent = p.profile_id + ' — ' + p.repo;
    if (p.profile_id === st.activeProfile) opt.selected = true;
    sel.appendChild(opt);
  }}
  const box = document.getElementById('core-status');
  const b1 = document.createElement('span');
  b1.className = 'badge';
  b1.textContent = 'profile: ' + (st.activeProfile || 'unknown');
  const b2 = document.createElement('span');
  b2.className = 'badge';
  b2.textContent = 'version: ' + (st.version || 'n/a');
  const b3 = document.createElement('span');
  b3.className = st.h2flowSupported ? 'badge ok' : 'badge warn';
  b3.textContent = st.h2flowSupported ? 'h2Flow+h2mux ON' : 'h2Flow OFF';
  box.replaceChildren(b1, b2, b3);
}}
document.getElementById('btn-refresh').onclick = () => loadCore().catch(e => document.getElementById('core-log').textContent = e.message);
document.getElementById('btn-switch').onclick = async () => {{
  try {{
    const res = await api('/api/core/switch', 'POST', {{profile_id: document.getElementById('core-profile').value, tag: document.getElementById('core-tag').value}});
    document.getElementById('core-log').textContent = JSON.stringify(res, null, 2);
    await loadCore();
  }} catch (e) {{ document.getElementById('core-log').textContent = 'ERROR: ' + e.message; }}
}};
document.getElementById('btn-rollback').onclick = async () => {{
  try {{
    const res = await api('/api/core/rollback', 'POST', {{}});
    document.getElementById('core-log').textContent = JSON.stringify(res, null, 2);
    await loadCore();
  }} catch (e) {{ document.getElementById('core-log').textContent = 'ERROR: ' + e.message; }}
}};
function renderRealityPreview(res) {{
  const box = document.getElementById('reality-preview');
  const nodes = [];
  const modeBadge = document.createElement('span');
  modeBadge.className = 'badge ' + (res.realityMode === 'self-steal' ? 'ok' : 'warn');
  modeBadge.textContent = 'REALITY: ' + (res.realityMode || 'external');
  nodes.push(modeBadge);
  const tgt = res.target || (res.selected && res.selected.target) || '';
  if (tgt) {{
    const tBadge = document.createElement('span');
    tBadge.className = 'badge';
    tBadge.textContent = 'dest: ' + tgt;
    nodes.push(tBadge);
  }}
  const sni = (res.serverNames && res.serverNames[0]) || (res.selected && (res.selected.serverName || res.selected.host)) || '';
  if (sni) {{
    const sBadge = document.createElement('span');
    sBadge.className = 'badge';
    sBadge.textContent = 'SNI: ' + sni;
    nodes.push(sBadge);
  }}
  if (typeof res.xver === 'number') {{
    const xBadge = document.createElement('span');
    xBadge.className = 'badge';
    xBadge.textContent = 'xver: ' + res.xver;
    nodes.push(xBadge);
  }}
  if (res.fallbackReason) {{
    const fBadge = document.createElement('span');
    fBadge.className = 'badge warn';
    fBadge.textContent = 'fallback: ' + res.fallbackReason;
    nodes.push(fBadge);
  }}
  box.replaceChildren(...nodes);
}}
function realityPayload() {{
  const xverRaw = document.getElementById('ib-ss-xver').value.trim();
  const payload = {{
    reality_mode: document.getElementById('ib-reality-mode').value,
    target: document.getElementById('ib-target').value || 'www.microsoft.com:443',
  }};
  const ssDest = document.getElementById('ib-ss-dest').value.trim();
  const ssSni = document.getElementById('ib-ss-sni').value.trim();
  if (ssDest) payload.self_steal_dest = ssDest;
  if (ssSni) payload.self_steal_sni = ssSni;
  if (xverRaw !== '') payload.self_steal_xver = Number(xverRaw);
  return payload;
}}
document.getElementById('btn-probe').onclick = async () => {{
  try {{
    const res = await api('/api/inbound/probe-reality', 'POST', realityPayload());
    renderRealityPreview(res);
    document.getElementById('ib-out').textContent = JSON.stringify(res, null, 2);
  }} catch (e) {{ document.getElementById('ib-out').textContent = 'ERROR: ' + e.message; }}
}};
async function runCreate(applyPanel) {{
  try {{
    const rp = realityPayload();
    const res = await api('/api/inbound/create-h2flow', 'POST', Object.assign({{
      port: Number(document.getElementById('ib-port').value),
      server_host: document.getElementById('ib-host').value || 'vpn.example.com',
      listen: document.getElementById('ib-listen').value || '0.0.0.0',
      compat_mode: document.getElementById('ib-compat').value,
      apply_panel: applyPanel,
    }}, rp));
    lastExports = res.clientExports || null;
    if (res.realityResolution) renderRealityPreview(res.realityResolution);
    document.getElementById('ib-out').textContent = JSON.stringify(res, null, 2);
  }} catch (e) {{ document.getElementById('ib-out').textContent = 'ERROR: ' + e.message; }}
}}
document.getElementById('btn-create').onclick = () => runCreate(false);
document.getElementById('btn-apply').onclick = () => runCreate(true);
document.getElementById('btn-vfy').onclick = async () => {{
  try {{
    const res = await api('/api/inbound/verify-h2flow', 'POST', {{repair: false}});
    document.getElementById('ib-out').textContent = JSON.stringify(res, null, 2);
  }} catch (e) {{ document.getElementById('ib-out').textContent = 'ERROR: ' + e.message; }}
}};
document.getElementById('btn-repair').onclick = async () => {{
  try {{
    const res = await api('/api/inbound/verify-h2flow', 'POST', {{repair: true}});
    document.getElementById('ib-out').textContent = JSON.stringify(res, null, 2);
  }} catch (e) {{ document.getElementById('ib-out').textContent = 'ERROR: ' + e.message; }}
}};
for (const btn of document.querySelectorAll('.export-tab')) {{
  btn.onclick = () => {{
    if (!lastExports) return;
    const val = lastExports[btn.dataset.key];
    document.getElementById('ib-out').textContent = typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  }};
}}
loadCore().catch(e => document.getElementById('core-log').textContent = e.message);
</script>
</body>
</html>
"""


def create_admin_server(
    *,
    host: str = '127.0.0.1',
    port: int = 18090,
    csrf_token: str | None = None,
    core_mgr_mod=None,
    h2flow_mod=None,
    preflight_mod=None,
    bin_path: Path | None = None,
    config_path: Path | None = None,
    service: str | None = None,
    state_file: Path | None = None,
    panel_state_file: Path | None = None,
    db_path: Path | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create a loopback-only ThreadingHTTPServer for Xray core and h2Flow admin API/UI."""
    safe_host = _LOOPBACK_HOSTS.get(host)
    if safe_host is None:
        raise WebManagerError(f'admin server must bind strictly to loopback, refused {host!r}')

    token = csrf_token or secrets.token_urlsafe(24)
    core_mgr = core_mgr_mod or default_core_mgr_mod
    h2flow = h2flow_mod or default_h2flow_mod
    preflight = preflight_mod or default_preflight_mod

    class AdminHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _write_response(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            for k, v in _security_headers().items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _write_json(self, status: int, payload: dict) -> None:
            self._write_response(status, 'application/json; charset=utf-8', json.dumps(payload, indent=2).encode('utf-8'))

        def _read_json_body(self) -> dict:
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError as exc:
                raise WebManagerError('invalid Content-Length') from exc
            if length < 0 or length > MAX_JSON_BODY_BYTES:
                raise WebManagerError('request body size out of bounds')
            raw = self.rfile.read(length) if length > 0 else b'{}'
            try:
                data = json.loads(raw.decode('utf-8'))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise WebManagerError(f'invalid JSON payload: {exc}') from exc
            if not isinstance(data, dict):
                raise WebManagerError('JSON body must be an object')
            return data

        def _require_csrf(self) -> bool:
            try:
                length = int(self.headers.get('Content-Length', '0'))
            except ValueError:
                length = 0
            supplied = self.headers.get('X-Work-Sun-Token', '')
            if not supplied or not hmac.compare_digest(supplied, token):
                if 0 < length <= MAX_JSON_BODY_BYTES:
                    self.rfile.read(length)
                self._write_json(403, {'status': 'ERROR', 'error': 'missing or invalid X-Work-Sun-Token'})
                return False
            return True

        def do_GET(self):  # noqa: N802
            path = self.path.split('?', 1)[0]
            try:
                if path == '/':
                    self._write_response(200, 'text/html; charset=utf-8', render_admin_html(token).encode('utf-8'))
                    return
                if path == '/api/core/profiles':
                    self._write_json(200, {'status': 'OK', 'profiles': core_mgr.list_core_profiles()})
                    return
                if path == '/api/core/status':
                    kw = {}
                    if bin_path is not None:
                        kw['bin_path'] = bin_path
                    if config_path is not None:
                        kw['config_path'] = config_path
                    if service is not None:
                        kw['service'] = service
                    if state_file is not None:
                        kw['state_file'] = state_file
                    self._write_json(200, core_mgr.get_active_core_status(**kw))
                    return
                self._write_json(404, {'status': 'ERROR', 'error': 'not found'})
            except Exception as exc:
                self._write_json(500, {'status': 'ERROR', 'error': str(exc)})

        def do_POST(self):  # noqa: N802
            if not self._require_csrf():
                return
            path = self.path.split('?', 1)[0]
            try:
                body = self._read_json_body()
                if path == '/api/core/switch':
                    profile_id = str(body.get('profile_id') or '')
                    if not profile_id:
                        self._write_json(400, {'status': 'ERROR', 'error': 'profile_id is required'})
                        return
                    kw = {'tag': str(body.get('tag') or 'latest'), 'dry_run': bool(body.get('dry_run', False))}
                    if bin_path is not None:
                        kw['bin_path'] = bin_path
                    if config_path is not None:
                        kw['config_path'] = config_path
                    if service is not None:
                        kw['service'] = service
                    if state_file is not None:
                        kw['state_file'] = state_file
                    res = core_mgr.switch_core(profile_id, **kw)
                    self._write_json(200, res)
                    return
                if path == '/api/core/rollback':
                    kw = {}
                    if bin_path is not None:
                        kw['bin_path'] = bin_path
                    if config_path is not None:
                        kw['config_path'] = config_path
                    if service is not None:
                        kw['service'] = service
                    if state_file is not None:
                        kw['state_file'] = state_file
                    self._write_json(200, core_mgr.rollback_core(**kw))
                    return
                if path == '/api/inbound/probe-reality':
                    target = str(body.get('external_target') or body.get('target') or h2flow.DEFAULT_PRIMARY_TARGET)
                    fallbacks = tuple(body.get('fallback_targets') or h2flow.DEFAULT_FALLBACK_TARGETS)
                    ext_sni = body.get('external_sni') or body.get('server_name')
                    rmode = str(body.get('reality_mode') or 'auto')
                    xver_val = body.get('self_steal_xver')
                    if xver_val is not None and type(xver_val) is not int:
                        self._write_json(400, {'status': 'ERROR', 'error': 'integer self_steal_xver is required'})
                        return
                    if hasattr(h2flow, 'resolve_reality_settings') and preflight_mod is None:
                        res = h2flow.resolve_reality_settings(
                            reality_mode=rmode,
                            self_steal_dest=body.get('self_steal_dest'),
                            self_steal_sni=body.get('self_steal_sni'),
                            self_steal_xver=xver_val,
                            external_target=target,
                            fallback_targets=fallbacks,
                            external_sni=ext_sni,
                            panel_state_file=panel_state_file,
                            db_path=db_path,
                            config_path=config_path,
                            nginx_conf_paths=getattr(h2flow, 'DEFAULT_NGINX_DECOY_CONFS', None),
                        )
                        res['status'] = 'OK'
                        self._write_json(200, res)
                    else:
                        selected, audit = preflight.select_reality_target(
                            target,
                            fallbacks,
                            server_name=ext_sni,
                        )
                        self._write_json(200, {'status': 'OK', 'realityMode': 'external', 'selected': selected, 'probes': audit})
                    return
                if path == '/api/inbound/create-h2flow':
                    port_val = body.get('port')
                    if type(port_val) is not int:
                        self._write_json(400, {'status': 'ERROR', 'error': 'integer port is required'})
                        return
                    server_host = str(body.get('server_host') or '')
                    if not server_host:
                        self._write_json(400, {'status': 'ERROR', 'error': 'server_host is required'})
                        return
                    kw = {
                        'port': port_val,
                        'server_host': server_host,
                        'listen': str(body.get('listen') or '0.0.0.0'),
                        'target': str(body.get('external_target') or body.get('target') or h2flow.DEFAULT_PRIMARY_TARGET),
                        'compat_mode': str(body.get('compat_mode') or 'strict'),
                        'probe_target': bool(body.get('probe_target', True)),
                    }
                    if body.get('reality_mode'):
                        kw['reality_mode'] = str(body['reality_mode'])
                    if body.get('self_steal_dest'):
                        kw['self_steal_dest'] = str(body['self_steal_dest'])
                    if body.get('self_steal_sni'):
                        kw['self_steal_sni'] = str(body['self_steal_sni'])
                    if body.get('self_steal_xver') is not None:
                        if type(body['self_steal_xver']) is not int:
                            self._write_json(400, {'status': 'ERROR', 'error': 'integer self_steal_xver is required'})
                            return
                        kw['self_steal_xver'] = body['self_steal_xver']
                    if body.get('external_sni') or body.get('server_name'):
                        kw['external_sni'] = str(body.get('external_sni') or body.get('server_name'))
                    if hasattr(h2flow, 'resolve_reality_settings'):
                        if panel_state_file is not None:
                            kw['panel_state_file'] = panel_state_file
                        if db_path is not None:
                            kw['db_path'] = db_path
                        if config_path is not None:
                            kw['config_path'] = config_path
                    if bin_path is not None:
                        kw['xray_bin'] = bin_path
                    bundle = h2flow.build_h2flow_inbound(**kw)
                    if body.get('apply_panel'):
                        apply_kw = {}
                        if panel_state_file is not None:
                            apply_kw['panel_state_file'] = panel_state_file
                        if config_path is not None:
                            apply_kw['config_path'] = config_path
                        if bin_path is not None:
                            apply_kw['xray_bin'] = bin_path
                        bundle['panelApply'] = h2flow.apply_inbound_via_panel_api(bundle, **apply_kw)
                    self._write_json(200, bundle)
                    return
                if path == '/api/inbound/verify-h2flow':
                    kw = {
                        'tag': str(body.get('tag') or h2flow.DEFAULT_TAG),
                        'repair': bool(body.get('repair', False)),
                    }
                    if body.get('inbound_id') is not None:
                        kw['inbound_id'] = int(body['inbound_id'])
                    if panel_state_file is not None:
                        kw['panel_state_file'] = panel_state_file
                    if db_path is not None:
                        kw['db_path'] = db_path
                    if config_path is not None:
                        kw['config_path'] = config_path
                    if bin_path is not None:
                        kw['xray_bin'] = bin_path
                    if service is not None:
                        kw['service'] = service
                    self._write_json(200, h2flow.verify_h2flow_drift(**kw))
                    return
                self._write_json(404, {'status': 'ERROR', 'error': 'not found'})
            except (WebManagerError, ValueError, getattr(h2flow, 'InboundH2FlowError', ValueError)) as exc:
                self._write_json(400, {'status': 'ERROR', 'error': str(exc)})
            except Exception as exc:
                self._write_json(500, {'status': 'ERROR', 'error': str(exc)})

    server = ThreadingHTTPServer((safe_host, port), AdminHandler)
    return server, token


def run_admin_server(
    *,
    host: str = '127.0.0.1',
    port: int = 18090,
    check: bool = False,
    **kwargs,
) -> dict:
    """Run loopback admin Web UI/API, or execute one-shot self-check when check=True."""
    safe_host = _LOOPBACK_HOSTS.get(host)
    if safe_host is None:
        raise WebManagerError(f'admin server must bind strictly to loopback, refused {host!r}')
    server, token = create_admin_server(host=safe_host, port=port, **kwargs)
    bound_port = int(server.server_address[1])
    if bound_port < 1 or bound_port > 65535:
        server.server_close()
        raise WebManagerError(f'invalid bound port: {bound_port}')
    if not check:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return {'status': 'STOPPED', 'host': safe_host, 'port': bound_port}

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection(safe_host, bound_port, timeout=5)
        try:
            conn.request('GET', '/')
            r_html = conn.getresponse()
            html_code = r_html.status
            csp = r_html.getheader('Content-Security-Policy', '')
            xfo = r_html.getheader('X-Frame-Options', '')
            html_body = r_html.read().decode('utf-8')

            conn.request('GET', '/api/core/profiles')
            r_api = conn.getresponse()
            api_code = r_api.status
            profiles = json.loads(r_api.read().decode('utf-8')).get('profiles', [])
        finally:
            conn.close()
        return {
            'status': 'OK',
            'host': safe_host,
            'port': bound_port,
            'htmlStatus': html_code,
            'apiStatus': api_code,
            'profileCount': len(profiles),
            'cspHeader': bool(csp),
            'xFrameOptions': xfo,
            'tokenIssued': bool(token),
            'hasH2FlowUi': 'xhttp-reality-encryption-xtls-h2Flow' in html_body,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
