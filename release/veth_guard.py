#!/usr/bin/env python3
"""TOCTOU- and ABA-safe VETH ownership tracking and verified removal."""
import json
import os
from pathlib import Path
import re
import subprocess

try:
    from recovery_journal import (
        RecoveryRequiredError,
        atomic_write_json,
        integrity_sidecar_path,
        read_verified_json,
        utc_now_iso,
    )
except ImportError:  # pragma: no cover
    from release.recovery_journal import (
        RecoveryRequiredError,
        atomic_write_json,
        integrity_sidecar_path,
        read_verified_json,
        utc_now_iso,
    )


_IFNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,15}$')
_MAC_RE = re.compile(r'^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$')


def _validate_ifname(ifname):
    if not isinstance(ifname, str) or not _IFNAME_RE.fullmatch(ifname):
        raise RecoveryRequiredError(f'invalid interface name: {ifname!r}')
    return ifname


def _default_run(cmd):
    result = subprocess.run(
        cmd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=10,
    )
    return result.stdout


def get_netns_inode(netns_path='/proc/self/ns/net'):
    try:
        return int(os.stat(netns_path).st_ino)
    except OSError as exc:
        raise RecoveryRequiredError(f'unable to read network namespace inode {netns_path}: {exc}') from exc


def _read_single_link(ifname, run_cmd):
    try:
        raw = run_cmd(['ip', '-j', '-d', 'link', 'show', 'dev', ifname])
        entries = json.loads(raw)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
        raise RecoveryRequiredError(f'failed reading live VETH state for {ifname}: {exc}') from exc
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise RecoveryRequiredError(f'unexpected ip link JSON output for {ifname}')
    return entries[0]


def inspect_veth_live(ifname, *, run_cmd=None, netns_path='/proc/self/ns/net'):
    """Read live kernel VETH attributes via ip -j -d link show and /proc/self/ns/net."""
    _validate_ifname(ifname)
    runner = run_cmd or _default_run
    entry = _read_single_link(ifname, runner)

    actual_name = entry.get('ifname')
    if actual_name != ifname:
        raise RecoveryRequiredError(f'VETH interface name mismatch: expected {ifname}, got {actual_name!r}')

    ifindex = entry.get('ifindex')
    if type(ifindex) is not int or ifindex <= 0:
        raise RecoveryRequiredError(f'invalid live ifindex for {ifname}: {ifindex!r}')

    linkinfo = entry.get('linkinfo')
    if not isinstance(linkinfo, dict):
        raise RecoveryRequiredError(f'missing linkinfo for {ifname}')
    link_kind = linkinfo.get('info_kind')
    if link_kind != 'veth':
        raise RecoveryRequiredError(f'unowned non-veth interface {ifname} (kind={link_kind!r})')

    address = str(entry.get('address') or '').strip().lower()
    if not _MAC_RE.fullmatch(address):
        raise RecoveryRequiredError(f'invalid MAC address for {ifname}: {address!r}')

    master = entry.get('master')
    info_slave_kind = linkinfo.get('info_slave_kind')
    link_netnsid = entry.get('link_netnsid')

    peer_ifindex = entry.get('peer_ifindex')
    if peer_ifindex is None:
        peer_ifindex = entry.get('link_index')
    if peer_ifindex is None and isinstance(entry.get('link'), str) and entry['link']:
        peer_name = entry['link']
        if _IFNAME_RE.fullmatch(peer_name):
            peer_entry = _read_single_link(peer_name, runner)
            peer_ifindex = peer_entry.get('ifindex')
    if peer_ifindex is None:
        sys_iflink = Path(f'/sys/class/net/{ifname}/iflink')
        if sys_iflink.is_file():
            try:
                peer_ifindex = int(sys_iflink.read_text(encoding='utf-8').strip())
            except (OSError, ValueError):
                peer_ifindex = None
    if type(peer_ifindex) is not int or peer_ifindex <= 0:
        raise RecoveryRequiredError(f'unable to determine peer_ifindex for VETH {ifname}')

    netns_inode = get_netns_inode(netns_path)

    return {
        'ifname': ifname,
        'ifindex': ifindex,
        'link_kind': link_kind,
        'peer_ifindex': peer_ifindex,
        'address': address,
        'netns_inode': netns_inode,
        'master': master,
        'info_slave_kind': info_slave_kind,
        'link_netnsid': link_netnsid,
    }


def record_veth_ownership(
    record_path,
    ifname,
    *,
    run_cmd=None,
    netns_path='/proc/self/ns/net',
    allow_master=False,
    allow_peer_netns=False,
    mode=0o600,
):
    """Capture and atomically persist full VETH identity before using or cleaning it."""
    live = inspect_veth_live(ifname, run_cmd=run_cmd, netns_path=netns_path)
    if not allow_master and (live.get('master') or live.get('info_slave_kind')):
        raise RecoveryRequiredError(
            f'VETH {ifname} is attached to external master/bridge '
            f'{live.get("master")!r} ({live.get("info_slave_kind")!r})'
        )
    if not allow_peer_netns and live.get('link_netnsid') is not None:
        raise RecoveryRequiredError(
            f'VETH {ifname} peer belongs to foreign network namespace id {live.get("link_netnsid")!r}'
        )

    record = {
        'schema': 1,
        'state': 'ACTIVE',
        'ifname': live['ifname'],
        'ifindex': live['ifindex'],
        'link_kind': live['link_kind'],
        'peer_ifindex': live['peer_ifindex'],
        'address': live['address'],
        'netns_inode': live['netns_inode'],
        'master': live.get('master'),
        'info_slave_kind': live.get('info_slave_kind'),
        'link_netnsid': live.get('link_netnsid'),
        'allow_master': bool(allow_master),
        'allow_peer_netns': bool(allow_peer_netns),
        'created_at_utc': utc_now_iso(),
    }
    atomic_write_json(record_path, record, mode=mode, embed_integrity=True, write_sidecar=True)
    return record


def verify_veth_identity(
    record_path,
    ifname,
    *,
    run_cmd=None,
    netns_path='/proc/self/ns/net',
    require_private=True,
):
    """Re-verify every live VETH identity attribute against the signed/verified ownership record."""
    _validate_ifname(ifname)
    record = read_verified_json(record_path, require_private=require_private, require_integrity=True)
    if record.get('schema') != 1 or record.get('state') != 'ACTIVE':
        raise RecoveryRequiredError(f'VETH ownership record inactive or invalid for {ifname}')
    if record.get('ifname') != ifname or record.get('link_kind') != 'veth':
        raise RecoveryRequiredError(f'VETH ownership record name/kind mismatch for {ifname}')

    live = inspect_veth_live(ifname, run_cmd=run_cmd, netns_path=netns_path)

    mismatches = []
    for field in ('ifindex', 'peer_ifindex', 'address', 'link_kind', 'netns_inode'):
        if live.get(field) != record.get(field):
            mismatches.append(f'{field}: expected {record.get(field)!r}, got {live.get(field)!r}')

    if not record.get('allow_master') and (live.get('master') or live.get('info_slave_kind')):
        mismatches.append(f'master={live.get("master")!r}/{live.get("info_slave_kind")!r}')
    elif live.get('master') != record.get('master'):
        mismatches.append(f'master changed: {record.get("master")!r} -> {live.get("master")!r}')

    if not record.get('allow_peer_netns') and live.get('link_netnsid') is not None:
        mismatches.append(f'foreign link_netnsid={live.get("link_netnsid")!r}')
    elif live.get('link_netnsid') != record.get('link_netnsid'):
        mismatches.append(f'link_netnsid changed: {record.get("link_netnsid")!r} -> {live.get("link_netnsid")!r}')

    if mismatches:
        raise RecoveryRequiredError(
            f'VETH identity mismatch / unowned interface {ifname}: ' + '; '.join(mismatches)
        )
    return {'verified': True, 'record': record, 'live': live}


def safe_remove_veth(
    record_path,
    ifname,
    *,
    run_cmd=None,
    netns_path='/proc/self/ns/net',
    require_private=True,
    unlink_record=True,
):
    """Delete a VETH interface only after full TOCTOU/ABA identity verification succeeds."""
    verified = verify_veth_identity(
        record_path,
        ifname,
        run_cmd=run_cmd,
        netns_path=netns_path,
        require_private=require_private,
    )
    runner = run_cmd or _default_run
    try:
        runner(['ip', 'link', 'del', 'dev', ifname])
    except (OSError, subprocess.SubprocessError) as exc:
        raise RecoveryRequiredError(f'failed deleting verified VETH {ifname}: {exc}') from exc

    rpath = Path(record_path)
    if unlink_record:
        for candidate in (rpath, integrity_sidecar_path(rpath)):
            if candidate.exists() and not candidate.is_symlink():
                candidate.unlink()
    else:
        record = dict(verified['record'])
        record['state'] = 'REMOVED'
        record['removed_at_utc'] = utc_now_iso()
        atomic_write_json(rpath, record, mode=0o600, embed_integrity=True, write_sidecar=True)
    return {'removed': True, 'ifname': ifname, 'ifindex': verified['live']['ifindex']}
