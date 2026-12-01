#!/usr/bin/env python3
"""Generate structured Russian/Markdown GitHub Release notes with changelog and install commands."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

DEFAULT_REPO = 'greatxof/3xui-work-sun'
_SAFE_TAG_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_SAFE_REPO_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')


def sanitize_git_ref(value):
    """Validate and return a safe Git tag/ref string without option prefixes."""
    raw = str(value or '').strip()
    if '..' in raw or not _SAFE_TAG_RE.fullmatch(raw):
        raise ValueError(f'unsafe release tag: {value!r}')
    return raw


def _run_git_read_lines(repo_root, cmd_args):
    git_bin = shutil.which('git') or 'git'
    try:
        res = subprocess.run(
            [git_bin, *cmd_args],
            cwd=str(Path(repo_root).resolve()),
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def _known_tags_map(repo_root):
    tags = _run_git_read_lines(repo_root, ['tag', '--list'])
    return {t: t for t in tags if _SAFE_TAG_RE.fullmatch(t) and '..' not in t}


def find_previous_tag(repo_root, current_tag):
    """Return the nearest ancestor release tag before current_tag, or None."""
    safe_tag = sanitize_git_ref(current_tag)
    known = _known_tags_map(repo_root)
    if safe_tag not in known:
        tags = sorted(known.keys())
        return tags[-1] if tags else None
    resolved_tag = known[safe_tag]
    lines = _run_git_read_lines(repo_root, ['describe', '--tags', '--abbrev=0', f'{resolved_tag}^'])
    return lines[0] if lines else None


def collect_changelog_lines(repo_root, current_tag, previous_tag=None):
    """Collect bullet lines summarizing commits between previous_tag and current_tag."""
    safe_curr = sanitize_git_ref(current_tag)
    known = _known_tags_map(repo_root)
    lines = []
    if safe_curr in known:
        resolved_curr = known[safe_curr]
        if previous_tag:
            safe_prev = sanitize_git_ref(previous_tag)
            if safe_prev in known:
                resolved_prev = known[safe_prev]
                lines = _run_git_read_lines(
                    repo_root,
                    ['log', '--no-merges', '--pretty=format:- %s (%h)', f'{resolved_prev}..{resolved_curr}'],
                )
        if not lines:
            lines = _run_git_read_lines(
                repo_root,
                ['log', '--no-merges', '-n', '25', '--pretty=format:- %s (%h)', resolved_curr],
            )
    if not lines:
        lines = _run_git_read_lines(repo_root, ['log', '--no-merges', '-n', '15', '--pretty=format:- %s (%h)'])
    return lines


def render_release_notes(tag, *, previous_tag=None, commits=(), repo=DEFAULT_REPO):
    """Render complete GitHub Release body with changelog and verified install/upgrade instructions."""
    tag_str = sanitize_git_ref(tag)
    repo_str = str(repo or '').strip() or DEFAULT_REPO
    if '..' in repo_str or not _SAFE_REPO_RE.fullmatch(repo_str):
        raise ValueError(f'unsafe repository slug: {repo!r}')
    raw_url = f'https://raw.githubusercontent.com/{repo_str}/main/quick-install.sh'
    changelog_items = list(commits) if commits else ['- См. историю коммитов в ветке `main`.']

    lines = [
        f'# 🚀 Релиз {tag_str} (`{repo_str}`)',
        '',
        '## ✨ Поддерживаемые протоколы и возможности',
        '',
        '- ⚡ **VLESS REALITY Vision** / 🚀 **VLESS XHTTP** (`h2Flow`, Self-Steal)',
        '- 🔐 **WireGuard** · 🕶️ **AmneziaWG 3.1** (zero-downtime hot reconcile)',
        '- 🌀 **Hysteria2** (QUIC/TLS) · 🛡️ **OpenVPN (Error-Free)** (ECDSA PKI + `x-ui-openvpn@.service` + `.ovpn`)',
        '- 🧱 **Pure-Go SQLite (`CGO_ENABLED=0`)**: статические бинарники для `linux/amd64` и `linux/arm64` без зависимости от `glibc`',
        '- 🏷️ Точная версия панели из тега сборки, автофлаг страны VPS, единый откат (`rollback`) и безопасный апдейтер `Jolymmiles/Xray-core`',
        '',
        '## 📋 Изменения (CHANGELOG)',
        '',
        *changelog_items,
    ]
    if previous_tag:
        prev_str = sanitize_git_ref(previous_tag)
        lines.extend([
            '',
            f'🔍 Полный diff: https://github.com/{repo_str}/compare/{prev_str}...{tag_str}',
        ])

    lines.extend([
        '',
        '## ⚡ Установка с нуля — одна команда (все 8 инбаундов «из коробки»)',
        '',
        'Чистая установка на Debian 13 (`amd64` / `arm64`) с автоопределением архитектуры, проверкой Ed25519-подписи манифеста и SHA-256, `Jolymmiles/Xray-core`, `VLESS XHTTP h2Flow` и `OpenVPN (Error-Free)`:',
        '',
        '```bash',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- \\",
        '  --domain vpn.example.com \\',
        '  --sub-domain sub.example.com \\',
        '  --acme-email admin@example.com',
        '',
        '# Установка без OpenVPN или без дополнительных стартовых инбаундов:',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- --domain vpn.example.com --sub-domain sub.example.com --no-openvpn",
        '```',
        '',
        '## 🔄 Обновление существующего сервера и откат (`rollback`)',
        '',
        'Через `quick-install.sh` (устанавливает статический бинарник под архитектуру хоста, сохраняет БД и ключи, создаёт бэкап в `/root/backups/3xui-work-sun/<UTC_STAMP>-<VERSION>/`):',
        '',
        '```bash',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- --upgrade",
        '',
        '# Список доступных бэкапов и откат в один клик',
        'sudo 3xui-work-sun rollback --list',
        'sudo 3xui-work-sun rollback --yes',
        '```',
        '',
        'Безопасное обновление `Jolymmiles/Xray-core` с проверкой `.dgst`/`.sha256`, `xray run -test` и авто-откатом:',
        '',
        '```bash',
        'sudo 3xui-work-sun core check-update',
        'sudo 3xui-work-sun core update --json',
        '```',
        '',
        'Или напрямую через 9-этапный безопасный апдейтер с автоматическим откатом:',
        '',
        '```bash',
        'sudo python3 /opt/3xui-work-sun/release/safe_updater.py --version latest',
        '```',
        '',
        '## 📌 Установка конкретной версии',
        '',
        f'Для фиксации версии или отката на конкретный тег (например `{tag_str}`) используйте `--version <tag>` или переменную `XUI_VERSION`:',
        '',
        '```bash',
        '# Чистая установка указанного тега',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- --version {tag_str} --domain vpn.example.com --sub-domain sub.example.com",
        '',
        '# Обновление или откат существующего сервера через quick-install.sh',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo XUI_VERSION={tag_str} bash -s -- --upgrade --version {tag_str}",
        '',
        '# То же через safe_updater.py (с проверкой Ed25519 + SHA-256)',
        f'sudo python3 /opt/3xui-work-sun/release/safe_updater.py --version {tag_str}',
        '```',
        '',
    ])
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag', required=True, help='Target release tag (e.g. v1.2.0)')
    parser.add_argument('--repo-root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--repo', default=DEFAULT_REPO)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)

    tag = sanitize_git_ref(args.tag)
    repo_root = args.repo_root.resolve()
    prev_tag = find_previous_tag(repo_root, tag)
    commits = collect_changelog_lines(repo_root, tag, prev_tag)
    notes = render_release_notes(tag, previous_tag=prev_tag, commits=commits, repo=args.repo)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(notes.encode('utf-8'))
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
