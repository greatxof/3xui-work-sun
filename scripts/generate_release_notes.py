#!/usr/bin/env python3
"""Generate structured Russian/Markdown GitHub Release notes with changelog and install commands."""
import argparse
from pathlib import Path
import subprocess
import sys

DEFAULT_REPO = 'greatxof/3xui-work-sun'


def _git_lines(repo_root, args):
    try:
        res = subprocess.run(
            ['git', '-C', str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def find_previous_tag(repo_root, current_tag):
    """Return the nearest ancestor release tag before current_tag, or None."""
    tag = str(current_tag or '').strip()
    if not tag:
        return None
    lines = _git_lines(repo_root, ['describe', '--tags', '--abbrev=0', f'{tag}^'])
    return lines[0] if lines else None


def collect_changelog_lines(repo_root, current_tag, previous_tag=None):
    """Collect bullet lines summarizing commits between previous_tag and current_tag."""
    rev_spec = f'{previous_tag}..{current_tag}' if previous_tag else f'{current_tag}'
    args = ['log', '--no-merges', '--pretty=format:- %s (%h)']
    if not previous_tag:
        args.extend(['-n', '25'])
    args.append(rev_spec)
    lines = _git_lines(repo_root, args)
    if not lines:
        lines = _git_lines(repo_root, ['log', '--no-merges', '-n', '15', '--pretty=format:- %s (%h)'])
    return lines


def render_release_notes(tag, *, previous_tag=None, commits=(), repo=DEFAULT_REPO):
    """Render complete GitHub Release body with changelog and verified install/upgrade instructions."""
    tag_str = str(tag).strip() or 'v1.2.0'
    raw_url = f'https://raw.githubusercontent.com/{repo}/main/quick-install.sh'
    changelog_items = list(commits) if commits else ['- См. историю коммитов в ветке `main`.']

    lines = [
        f'# Релиз {tag_str} (`{repo}`)',
        '',
        '## Изменения (CHANGELOG)',
        '',
        *changelog_items,
    ]
    if previous_tag:
        lines.extend([
            '',
            f'Полный diff: https://github.com/{repo}/compare/{previous_tag}...{tag_str}',
        ])

    lines.extend([
        '',
        '## Установка с нуля',
        '',
        'Чистая установка на Debian 13 (x86_64) с проверкой Ed25519-подписи манифеста и SHA-256:',
        '',
        '```bash',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- \\",
        '  --domain vpn.example.com \\',
        '  --sub-domain sub.example.com \\',
        '  --acme-email admin@example.com',
        '```',
        '',
        '## Обновление существующего сервера',
        '',
        'Через `quick-install.sh` (по умолчанию устанавливает `latest`, сохраняет БД и ключи, создаёт бэкап):',
        '',
        '```bash',
        f"curl --proto '=https' --tlsv1.2 -fsSL {raw_url} | sudo bash -s -- --upgrade",
        '```',
        '',
        'Или напрямую через 9-этапный безопасный апдейтер с автоматическим откатом:',
        '',
        '```bash',
        'sudo python3 /opt/3xui-work-sun/release/safe_updater.py --version latest',
        '```',
        '',
        '## Установка конкретной версии',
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

    repo_root = args.repo_root.resolve()
    prev_tag = find_previous_tag(repo_root, args.tag)
    commits = collect_changelog_lines(repo_root, args.tag, prev_tag)
    notes = render_release_notes(args.tag, previous_tag=prev_tag, commits=commits, repo=args.repo)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(notes.encode('utf-8'))
    else:
        sys.stdout.write(notes)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
