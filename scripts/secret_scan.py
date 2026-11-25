#!/usr/bin/env python3
"""Repository and staged-diff secret, personal path, binary DB, and CRLF scanner."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

LF_REQUIRED_EXTENSIONS = frozenset({'.sh', '.py', '.go', '.yml'})

ALLOWED_PUBLIC_PATHS = frozenset({
    'configs/release/release-signing-pub.pem',
})

ALLOWED_CONSOLE_FIXTURES = frozenset({
    'console-0123456789abcdef',
    'console-0123456789abcdef0123456789abcdef',
})

# Narrow allowlist for upstream non-secret UI placeholder and 3-4 byte test stubs in panel-src.
_UPSTREAM_STUB_FILES = frozenset({
    'panel-src/internal/web/runtime/remote_test.go',
    'panel-src/internal/web/service/setting_mtls_bundle_test.go',
    'panel-src/frontend/src/test/warp-masque-modal.test.tsx',
    'panel-src/frontend/src/pages/xray/outbounds/transport/masque.tsx',
})

_PRIVATE_KEY_RE = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')
_API_TOKEN_RE = re.compile(
    r'\b(?:gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}'
    r'|\bgithub_pat_[A-Za-z0-9_]{20,}'
    r'|(?i:authorization)\s*[:=]\s*["\']?Bearer\s+[A-Za-z0-9._-]{16,}'
)
_CONSOLE_PATH_RE = re.compile(r'console-[a-f0-9]{16,}')
_WINDOWS_PATH_RE = re.compile(
    r'(?:[A-Za-z]:(?:\\\\|\\|/)|\\)(?:Users|proect)(?:\\\\|\\|/)[A-Za-z0-9._-]+',
    re.I,
)
_SELF_AND_TEST_EXCLUDES = frozenset({
    'scripts/secret_scan.py',
    'tests/security/test_secret_scanner_and_nginx.py',
})


def load_denylist(path: Path | None) -> list[str]:
    """Load non-empty custom denylist substrings outside repo, skipping # comments."""
    if not path:
        return []
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f'denylist file not found: {p}')
    items = []
    for raw in p.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if line and not line.startswith('#'):
            items.append(line)
    return items


def _is_upstream_privkey_stub(rel_path: str, line: str) -> bool:
    if rel_path not in _UPSTREAM_STUB_FILES:
        return False
    return (
        'placeholder="-----BEGIN PRIVATE KEY-----"' in line
        or '"key": ["-----BEGIN PRIVATE KEY-----"]' in line
        or 'AAAA' in line
        or 'AAA\\n' in line
    )


def scan_bytes(
    data: bytes,
    rel_path: str,
    *,
    denylist: list[str] | tuple[str, ...] = (),
    ignore_self_patterns: bool = True,
) -> list[dict]:
    """Scan a single file's bytes for secrets, SQLite headers, Windows paths, CRLF, or denylist."""
    rel_norm = rel_path.replace('\\', '/')
    findings = []

    if data.startswith(b'SQLite format 3\x00'):
        findings.append({'rule': 'sqlite_binary', 'path': rel_norm, 'line': 1, 'detail': 'SQLite database file'})
        return findings

    if Path(rel_norm).suffix in LF_REQUIRED_EXTENSIONS and b'\r\n' in data:
        findings.append({'rule': 'crlf_line_ending', 'path': rel_norm, 'line': 1, 'detail': 'CRLF detected'})

    if b'\x00' in data[:4096]:
        return findings

    text = data.decode('utf-8', errors='replace')
    is_scanner_code = ignore_self_patterns and rel_norm in _SELF_AND_TEST_EXCLUDES

    for idx, line in enumerate(text.splitlines(), 1):
        if rel_norm not in ALLOWED_PUBLIC_PATHS:
            if _PRIVATE_KEY_RE.search(line) and not _is_upstream_privkey_stub(rel_norm, line):
                if not is_scanner_code:
                    findings.append({'rule': 'private_key', 'path': rel_norm, 'line': idx, 'detail': 'PEM private key header'})

        if not is_scanner_code:
            token_match = _API_TOKEN_RE.search(line)
            if token_match:
                findings.append({'rule': 'api_token', 'path': rel_norm, 'line': idx, 'detail': token_match.group(0)[:24] + '...'})

            for m in _CONSOLE_PATH_RE.finditer(line):
                val = m.group(0)
                if val not in ALLOWED_CONSOLE_FIXTURES:
                    findings.append({'rule': 'console_path', 'path': rel_norm, 'line': idx, 'detail': val})

            win_match = _WINDOWS_PATH_RE.search(line)
            if win_match:
                findings.append({'rule': 'windows_path', 'path': rel_norm, 'line': idx, 'detail': win_match.group(0)})

        for banned in denylist:
            if len(banned) <= 3:
                matched = bool(re.search(rf'(?<![A-Za-z0-9_-]){re.escape(banned)}(?![A-Za-z0-9_-])', line))
            else:
                matched = banned in line
            if matched:
                findings.append({'rule': 'denylist', 'path': rel_norm, 'line': idx, 'detail': f'matched denylist entry ({len(banned)} chars)'})

    return findings


def scan_repo(
    root: Path,
    *,
    denylist: list[str] | tuple[str, ...] = (),
    ignore_self_patterns: bool = True,
) -> list[dict]:
    """Walk root recursively (excluding .git) and return all findings."""
    root = Path(root)
    all_findings = []
    for path in sorted(root.rglob('*')):
        if '.git' in path.parts or 'node_modules' in path.parts or not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        # panel-src/internal/web/dist/* is gitignored compiled frontend assets generated locally.
        if rel.startswith('panel-src/internal/web/dist/'):
            continue
        data = path.read_bytes()
        all_findings.extend(scan_bytes(data, rel, denylist=denylist, ignore_self_patterns=ignore_self_patterns))
    return all_findings


def scan_staged(
    root: Path,
    *,
    denylist: list[str] | tuple[str, ...] = (),
    ignore_self_patterns: bool = True,
) -> list[dict]:
    """Scan currently staged git index entries via `git diff --cached --name-only` and `git show :path`."""
    root = Path(root)
    names_out = subprocess.check_output(
        ['git', '-C', str(root), 'diff', '--cached', '--name-only', '--diff-filter=ACMR'],
        text=True,
    )
    findings = []
    for raw_name in names_out.splitlines():
        rel = raw_name.strip()
        if not rel:
            continue
        blob = subprocess.check_output(['git', '-C', str(root), 'show', f':{rel}'])
        findings.extend(scan_bytes(blob, rel, denylist=denylist, ignore_self_patterns=ignore_self_patterns))
    return findings


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1], help='Repository root to scan')
    p.add_argument('--staged', action='store_true', help='Scan git staged blobs instead of working tree')
    p.add_argument('--denylist-file', type=Path, help='Optional file of forbidden substrings (outside repo)')
    p.add_argument('--json', action='store_true', help='Output JSON report')
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    denylist = load_denylist(args.denylist_file)
    if args.staged:
        findings = scan_staged(args.root, denylist=denylist)
    else:
        findings = scan_repo(args.root, denylist=denylist)

    if args.json:
        print(json.dumps({'status': 'FAIL' if findings else 'PASS', 'count': len(findings), 'findings': findings}, indent=2))
    else:
        if findings:
            for item in findings:
                print(f"FAIL [{item['rule']}] {item['path']}:{item['line']} - {item['detail']}", file=sys.stderr)
        else:
            print('SECRET_SCAN_PASS: 0 findings')
    return 1 if findings else 0


if __name__ == '__main__':
    raise SystemExit(main())
