#!/usr/bin/env python3
"""Confirm staged S3 archive parts and record scope-bound version receipts."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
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


def catalog_receipt(catalog, scope_hash, operation, content=None):
    with closing(sqlite3.connect(catalog.as_uri() + '?mode=rw', uri=True)) as db, db:
        db.execute('PRAGMA trusted_schema=OFF')
        if db.execute("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('documents','storage')").fetchone() != (2,):
            raise ValueError('expected a ResourcesDB catalog with documents and storage tables')
        if content is not None:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS archive_s3_receipt_batches '
                       '(scope TEXT NOT NULL, operation TEXT NOT NULL, receipts BLOB NOT NULL, '
                       'PRIMARY KEY (scope, operation))')
            db.execute('INSERT INTO archive_s3_receipt_batches VALUES (?, ?, ?) '
                       'ON CONFLICT(scope, operation) DO NOTHING', (scope_hash, operation, content))
        elif not db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='archive_s3_receipt_batches'").fetchone():
            return None
        row = db.execute('SELECT receipts FROM archive_s3_receipt_batches WHERE scope=? AND operation=?',
                         (scope_hash, operation)).fetchone()
        if content is not None and (row is None or row[0] != content):
            raise ValueError('catalog operation already has different receipts')
        return row[0] if row else None


def check_catalog_replay(content, header, parts):
    if not isinstance(content, bytes) or len(content) > MAX_RECEIPT_BYTES:
        raise ValueError('invalid recorded receipt batch')
    rows = content.decode('ascii').split('\n')
    if len(rows) != len(parts) + 2 or rows[0] != header or rows[-1]:
        raise ValueError('catalog operation already has a different part inventory')
    for row, part in zip(rows[1:-1], parts):
        name, version, digest = row.split('\t')
        if (name != part.name or version == 'null' or not re.fullmatch(r'[!-~]{1,1024}', version)
                or hashlib.sha256(read_part(part)).hexdigest() != digest):
            raise ValueError('catalog operation already has different staged parts')


def confirm_receipts(organization, storage, address, region, owner, sealed_dir, output=None, *, catalog=None, operation=None):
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
    if (output is None) == (catalog is None) or (catalog is None) != (operation is None):
        raise ValueError('choose a receipt file or a catalog and operation key')
    destination = catalog if catalog is not None else output
    if not destination.is_absolute() or destination.parent.resolve() != destination.parent:
        raise ValueError('the receipt path must be absolute and canonical')
    parent = destination.parent.stat()
    if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700:
        raise ValueError('the receipt directory must be owned by this user and have mode 0700')
    if catalog is not None:
        if not re.fullmatch(r'[0-9a-f]{32}', operation):
            raise ValueError('expected a 32-character lowercase hexadecimal operation key')
        status = catalog.lstat()
        if (catalog.name != 'ResourcesDB' or not stat.S_ISREG(status.st_mode) or status.st_uid != os.geteuid()
                or status.st_nlink != 1 or stat.S_IMODE(status.st_mode) & 0o022):
            raise ValueError('expected an existing, service-owned ResourcesDB in the private directory')
    elif os.path.lexists(output):
        raise ValueError('choose a new receipt file')
    parts = sorted(sealed_dir.iterdir())
    if not 0 < len(parts) <= MAX_RECEIPTS or any(not re.fullmatch(r'[0-9a-fA-F]{1,128}', part.name)
                                              for part in parts):
        raise ValueError('expected a directory containing only hexadecimal sealed part names')
    scope = '\t'.join((organization, storage, address, region, owner))
    if catalog is not None:
        scope_hash = hashlib.sha256(scope.encode()).hexdigest()
        header = f'S3-CATALOG-RECEIPTS-1\t{scope_hash}\t{operation}'
        existing = catalog_receipt(catalog, scope_hash, operation)
        if existing is not None:
            check_catalog_replay(existing, header, parts)
            return
    else:
        header = f'S3-RECEIPTS-1\t{scope}'
    aws = shutil.which('aws')
    if not aws:
        raise ValueError('AWS CLI v2 is required')
    env = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true', AWS_MAX_ATTEMPTS='1')
    lines = [header]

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
            row = f'{part.name}\t{version}'
            if catalog is not None:
                row += '\t' + hashlib.sha256(expected).hexdigest()
            lines.append(row)

    content = ('\n'.join(lines) + '\n').encode()
    if len(content) > MAX_RECEIPT_BYTES:
        raise ValueError('receipt file exceeds 256 KiB')
    if catalog is not None:
        catalog_receipt(catalog, scope_hash, operation, content)
        return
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
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--output', type=Path)
    destination.add_argument('--catalog', type=Path)
    parser.add_argument('--operation')
    args = parser.parse_args()
    try:
        confirm_receipts(args.organization, args.storage, args.prefix, args.region, args.owner,
                         args.sealed_dir, args.output, catalog=args.catalog, operation=args.operation)
    except (ValueError, OSError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        parser.exit(1, f'{error}\n')
    if args.catalog is not None:
        print(f'Recorded verified S3 catalog operation {args.operation}')
    else:
        print(f'Wrote verified S3 receipts to {args.output}')


if __name__ == '__main__':
    main()
