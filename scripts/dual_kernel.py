#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Stage only unmodified r39, AOT identity files and the pinned official Manager."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

from prepare_sources import ROOT, load_pins
from report import file_sha256

MANAGER_PATH = 'kernelsu/Manager.apk'
SYSTEM = 'andarium-system/'


def manager_asset():
    lock = json.loads((ROOT / 'kernelsu-userspace.lock.json').read_text())
    if load_pins(ROOT / 'sources.lock.json')['kernelsu']['commit'] != lock['compatible_kernel_commit']:
        raise ValueError('Manager compatibility needs review')
    asset, = [item for item in lock['assets'] if item['name'].endswith('.apk')]
    if asset['name'] != 'KernelSU_v3.3.2_32767-release.apk':
        raise ValueError('update the bundled Manager version and app metadata together')
    return lock, asset


def expected_files():
    pins = json.loads((ROOT / 'apple-assets.lock.json').read_text())
    return {**pins['system_files'], MANAGER_PATH: manager_asset()[1]['sha256']}


def audit_system(directory: Path):
    expected = expected_files()
    paths = list(directory.rglob('*'))
    if directory.is_symlink() or any(p.is_symlink() for p in paths):
        raise ValueError('unexpected link in the staged system')
    actual = {p.relative_to(directory).as_posix() for p in paths if not p.is_dir()}
    if actual != set(expected) or (directory / 'root').exists():
        raise ValueError('unexpected Android files or legacy root directory')
    for name, digest in expected.items():
        if file_sha256(directory / name) != digest:
            raise ValueError('Android resource hash differs: ' + name)
    return expected


def stage_system(source: Path, manager: Path, destination: Path):
    # Upstream staged and verified its complete release in a separate directory.
    # Keep that evidence, the original manifest and its AOT binding untouched.
    if destination.exists() or destination.is_symlink():
        raise ValueError('staging requires a fresh destination')
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        staged = Path(tmp) / 'payload'
        for name in expected_files():
            src = manager if name == MANAGER_PATH else source / name
            if not src.is_file() or src.is_symlink() or src.parent.is_symlink():
                raise ValueError('invalid Android input: ' + name)
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)
        receipt = audit_system(staged)
        staged.rename(destination)
    return receipt


def audit_ipa_resources(archive, prefix):
    expected = expected_files()
    seen = set()
    for info in archive.infolist():
        path = info.filename
        if ('magisk' in path.casefold() or path.startswith(prefix + 'root/')
                or '\\' in path or '..' in path.split('/')):
            raise ValueError('legacy or invalid resource path in IPA')
        if not path.startswith(prefix) or info.is_dir():
            continue
        name = path[len(prefix):]
        if name in seen or name not in expected or (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError('invalid Android resource in IPA: ' + name)
        with archive.open(info) as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected[name]:
                raise ValueError('IPA resource differs: ' + name)
        seen.add(name)
    if seen != set(expected):
        raise ValueError('incomplete Android payload in IPA')


def check_kernel_pair(stock: Path, ksu: Path, receipt: dict):
    pins = json.loads((ROOT / 'apple-assets.lock.json').read_text())['stock_kernel']
    result = {}
    shared_abi = None
    for name, bundle, identity in (('stock', stock, pins), ('kernelsu', ksu, receipt)):
        manifest = json.loads((bundle / 'kernel-artifact.json').read_text())
        abi = manifest.get('abi')
        if (not isinstance(abi, dict) or type(abi.get('version')) is not int or abi['version'] < 1
                or not isinstance(abi.get('fingerprint'), str)
                or re.fullmatch(r'0x[0-9a-fA-F]{16}', abi['fingerprint']) is None
                or manifest['family'] != 'android-6.18' or manifest['slice'] != 'arm64'
                or manifest['page_size'] != 4096):
            raise ValueError('incompatible kernel: ' + name)
        if shared_abi is None:
            shared_abi = abi
        elif abi != shared_abi:
            raise ValueError('kernel ABI identities differ: ' + name)
        for filename, key in (('vmlinux', 'kernel_sha256'), ('config', 'config_sha256')):
            if file_sha256(bundle / 'kernel' / filename) != identity[key]:
                raise ValueError('kernel identity mismatch: ' + name + '/' + filename)
        config = (bundle / 'kernel/config').read_text().splitlines()
        options = [line for line in config if line.startswith('CONFIG_KSU=')]
        if (options != (['CONFIG_KSU=y'] if name == 'kernelsu' else [])
                or 'CONFIG_SECURITY_SELINUX=y' not in config or '# CONFIG_MODULES is not set' not in config):
            raise ValueError('unexpected kernel config: ' + name)
        result[name] = identity['kernel_sha256']
    if result['stock'] == result['kernelsu']:
        raise ValueError('the two kernels must differ')
    return result
