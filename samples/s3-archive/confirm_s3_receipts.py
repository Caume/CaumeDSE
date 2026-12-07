#!/usr/bin/env python3
"""Confirm staged S3 archive parts and publish a private, scope-bound receipt file."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.parse import urlsplit

MAX_PART = 2 * 1024 * 1024
MAX_RECEIPTS = 4096
MAX_RECEIPT_BYTES = 256 * 1024


def read_part(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PART:
            raise ValueError(f'invalid sealed part {path.name}')
        data = stream.read(MAX_PART + 1)
        if len(data) != info.st_size:
            raise ValueError(f'sealed part changed while reading {path.name}')
        return data


def confirm_receipts(organization, storage, address, region, owner, sealed_dir, output):
    location = urlsplit(address)
    bucket, prefix = location.netloc, location.path
    if (not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', bucket)
            or not re.fullmatch(r'/(?:[a-zA-Z0-9_-]+/)+', prefix)
            or len(prefix) > 896 or address != f's3://{bucket}{prefix}'):
        raise ValueError('expected a canonical S3 archive prefix')
    if (not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?', region)
            or not re.fullmatch(r'[0-9]{12}', owner)):
        raise ValueError('expected a region and 12-digit bucket owner')
    if any(not value or any(ord(char) < 32 or char == '/' for char in value)
           for value in (organization, storage)):
        raise ValueError('expected an organization and storage ID for the receipt scope')
    if not output.is_absolute() or output.parent.resolve() != output.parent:
        raise ValueError('the receipt path must be absolute and canonical')
    parent = output.parent.stat()
    if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError('the receipt directory must be owned by this user and have mode 0700')
    if os.path.lexists(output):
        raise ValueError('choose a new receipt file')
    parts = sorted(sealed_dir.iterdir())
    if not 0 < len(parts) <= MAX_RECEIPTS or any(not re.fullmatch(r'[0-9a-fA-F]{1,128}', part.name)
                                              for part in parts):
        raise ValueError('expected a directory containing only hexadecimal sealed part names')
    aws = shutil.which('aws')
    if not aws:
        raise ValueError('AWS CLI v2 is required')
    env = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true', AWS_MAX_ATTEMPTS='1')
    lines = ['\t'.join(('S3-RECEIPTS-1', organization, storage, address, region, owner))]

    with tempfile.TemporaryDirectory() as scratch:
        for part in parts:
            expected = read_part(part)
            target = Path(scratch) / part.name
            command = [aws, '--region', region, '--output', 'json', '--no-cli-pager', '--no-cli-auto-prompt',
                       's3api', 'get-object', '--bucket', bucket, '--expected-bucket-owner', owner,
                       '--key', prefix[1:] + part.name, '--range', f'bytes=0-{len(expected)-1}']

            def verify(*options):
                result = subprocess.run([*command, *options, str(target)], env=env, capture_output=True, timeout=45)
                if result.returncode:
                    raise ValueError(f'S3 read failed for {part.name} (exit {result.returncode})')
                metadata = json.loads(result.stdout)
                version = metadata.get('VersionId')
                if (not isinstance(version, str) or version == 'null' or not re.fullmatch(r'[!-~]{1,1024}', version)
                        or metadata.get('ContentRange') != f'bytes 0-{len(expected)-1}/{len(expected)}'
                        or read_part(target) != expected):
                    raise ValueError(f'S3 version could not be verified for {part.name}')
                target.unlink()
                return version

            version = verify()
            if verify(f'--version-id={version}') != version:
                raise ValueError(f'S3 returned an unexpected version for {part.name}')
            lines.append(f'{part.name}\t{version}')

    content = ('\n'.join(lines) + '\n').encode()
    if len(content) > MAX_RECEIPT_BYTES:
        raise ValueError('receipt file exceeds 256 KiB')
    with tempfile.NamedTemporaryFile(dir=output.parent) as staged:
        os.fchmod(staged.fileno(), 0o600)
        staged.write(content)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, output)
    directory = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('organization', 'storage', 'prefix', 'region', 'owner'):
        parser.add_argument(f'--{name}', required=True)
    parser.add_argument('--sealed-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        confirm_receipts(args.organization, args.storage, args.prefix, args.region, args.owner,
                         args.sealed_dir, args.output)
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'{error}\n')
    print(f'Wrote verified S3 receipts to {args.output}')


if __name__ == '__main__':
    main()
