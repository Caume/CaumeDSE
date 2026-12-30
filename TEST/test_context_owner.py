#!/usr/bin/env python3
"""Private local owner approvals; no candidate-derived identity or V2 claims."""
from contextlib import closing
import copy
import base64
import fcntl
import hashlib
import hmac
import json
import os
import resource
import select
import signal
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest

import test_context_manager as manager_tests
from web_admin_client import serve_web_admin

ADMIN = str(Path(os.environ.get('CDSE_CONTEXT_OWNER_ADMIN', './caumedse-admin')).resolve())
PAYLOAD = str(Path(os.environ.get('CDSE_CONTEXT_OWNER_PAYLOAD', './reprotect-fixture')).resolve())


def checkpoint_args(registry, witness, deployment, organization, registry_key, witness_key, retained, *,
                    transition=None, new_witness_key=None, stage=None, witness_key_id_file=None, retain_key_id=False,
                    custody=None):
    command = 'context-checkpoint-retain' if transition else 'context-checkpoint-verify'
    if new_witness_key is not None:
        command = 'context-witness-key-preview'
    if stage is not None:
        command = 'context-witness-key-stage'
    if retain_key_id:
        command = 'context-witness-key-retain'
    args = [ADMIN, command, '--registry-directory', str(registry),
            '--witness-directory', str(witness), '--deployment', deployment, '--organization', organization,
            '--registry-key-file', str(registry_key), '--witness-key-file', str(witness_key)]
    if custody is not None:
        args += ['--retained-witness-custody-file', str(custody)]
    else:
        args += ['--retained-witness-token-file', str(retained)]
    if transition:
        args += ['--previous-witness-token', transition[0], '--approved-witness-token', transition[1]]
    if new_witness_key is not None:
        args += ['--new-witness-key-file', str(new_witness_key)]
    if stage is not None:
        args += ['--staging-directory', str(stage[0]), '--approved-rotation-digest', stage[1]]
    if witness_key_id_file is not None:
        args += ['--retained-witness-key-id-file', str(witness_key_id_file)]
    return args


def witness_key_id(key):
    return hmac.digest(key, b'CDSE-HKX-WITNESS-KEY-ID-v1\0', 'sha256')


def witness_custody_record(deployment, organization, token, key_id):
    return (f'CDSE-WITNESS-CUSTODY-v1\ndeployment={deployment}\norganization={organization}\n'
            f'witness-token={token}\nwitness-key-id={key_id}\n').encode()


def witness_key_preview_output(registry, catalog, retained, current_key, new_key):
    current_id = witness_key_id(current_key)
    new_id = witness_key_id(new_key)
    transition = (b'CDSE-HKX-WITNESS-KEY-ROTATION-v1\0' + bytes.fromhex(registry[:64] + retained)
                  + current_id + new_id)
    digest = hmac.digest(current_key, transition, 'sha256').hex()
    return (f'state=witness-key-rotation-preview\nregistry={registry}\ncatalog={catalog}\n'
            f'witness-token={retained}\ncurrent-key-id={current_id.hex()}\nnew-key-id={new_id.hex()}\n'
            f'rotation-digest={digest}\n').encode()


class CheckpointOwnerTests(manager_tests.ManagerTests):
    def setUp(self):
        super().setUp()
        self.bootstrap()
        self.catalog = self.map_init()
        self.witness = self.root / 'witness'
        self.witness.mkdir(mode=0o700)
        self.registry_key = self.private('registry.key', (b'k' * 32).hex().encode() + b'\n')
        self.witness_key = self.private('witness.key', (b'w' * 32).hex().encode())
        initialized = self.command('witness-init', self.current(), self.catalog, directory=self.witness)
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        self.retained = self.private('retained.token', initialized.stdout)

    def private(self, name, content):
        path = self.root / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(content)
        return path

    def checkpoint_command(self, **overrides):
        options = dict(registry=self.authority, witness=self.witness, deployment=self.anchor.deployment,
                       organization=self.anchor.organization, registry_key=self.registry_key,
                       witness_key=self.witness_key, retained=self.retained)
        return checkpoint_args(**(options | overrides))

    def verify(self, expected=0, *, extra=(), **overrides):
        result = subprocess.run([*self.checkpoint_command(**overrides), *extra], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stderr)
        for sensitive in (str(self.root).encode(), self.registry_key.read_bytes().strip(),
                          self.witness_key.read_bytes().strip()):
            self.assertNotIn(sensitive, result.stdout + result.stderr)
        if expected:
            self.assertEqual(result.stdout, b'')
        return result

    def test_checkpoint_help_and_exact_pair_are_read_only(self):
        usage = subprocess.check_output([ADMIN, '--help'], timeout=30)
        self.assertIn(b'context-checkpoint-verify --help', usage)
        usage = subprocess.check_output([ADMIN, 'context-checkpoint-verify', '--help'], timeout=30)
        self.assertIn(b'--retained-witness-token-file', usage)
        incomplete = subprocess.run([ADMIN, 'context-checkpoint-verify'], capture_output=True, timeout=30)
        self.assertEqual((incomplete.returncode, incomplete.stdout), (1, b''))
        paths = [self.authority / 'registry.sqlite', self.witness / 'witness.sqlite',
                 self.witness / 'witness.initialized', self.retained]
        before = [(path.stat().st_ino, path.read_bytes()) for path in paths]
        expected = (f'state=checkpoint-verified\nregistry={self.current()}\ncatalog={self.catalog}\n'.encode()
                    + b'witness-token=' + self.retained.read_bytes())
        for _ in range(2):
            result = self.verify()
            self.assertEqual((result.stdout, result.stderr), (expected, b''))
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)
        self.assertEqual({path.name for path in self.authority.iterdir()}, {'registry.sqlite'})
        self.assertEqual({path.name for path in self.witness.iterdir()}, {'witness.sqlite', 'witness.initialized'})

    def test_checkpoint_rejects_older_pair_and_pending_advancement(self):
        old_registry = self.root / 'restored-registry'
        old_witness = self.root / 'restored-witness'
        shutil.copytree(self.authority, old_registry)
        shutil.copytree(self.witness, old_witness)
        old = self.retained.read_text().strip()
        changed = self.map_store([('column/record/value', 'data', 1, 'value')], resource='column/record/value')
        self.assertEqual(changed.returncode, 0, changed.stderr)
        self.verify(2)
        advanced = self.command('witness-advance', self.current(), self.map_current(), old, directory=self.witness)
        self.assertEqual(advanced.returncode, 0, advanced.stderr)
        self.verify(2)
        self.retained.write_bytes(advanced.stdout)
        self.verify()
        for registry, witness in ((old_registry, self.witness), (self.authority, old_witness), (old_registry, old_witness)):
            paths = (registry / 'registry.sqlite', witness / 'witness.sqlite')
            before = [path.read_bytes() for path in paths]
            self.verify(2, registry=registry, witness=witness)
            self.assertEqual([path.read_bytes() for path in paths], before)

    def test_web_admin_verifies_current_and_refuses_stale_witness_checkpoint(self):
        old_registry, old_witness = self.root / 'old-registry', self.root / 'old-witness'
        shutil.copytree(self.authority, old_registry)
        shutil.copytree(self.witness, old_witness)
        old = self.retained.read_text().strip()
        changed = self.map_store([('column/record/value', 'data', 1, 'value')], resource='column/record/value')
        self.assertEqual(changed.returncode, 0, changed.stderr)
        advanced = self.command('witness-advance', self.current(), self.map_current(), old, directory=self.witness)
        self.assertEqual(advanced.returncode, 0, advanced.stderr)
        token = advanced.stdout.decode().strip()
        custody_dir = self.root / 'custody'
        custody_dir.mkdir(mode=0o700)
        record = witness_custody_record(self.anchor.deployment, self.anchor.organization, token,
                                        witness_key_id(b'w' * 32).hex())
        custody = self.private('custody/current', record)
        proposed = self.private('proposed.key', (b'n' * 32).hex().encode())
        current = self.verify(custody=custody)
        stale = self.verify(2, custody=custody, registry=old_registry, witness=old_witness)
        preview = self.verify(custody=custody, new_witness_key=proposed)
        expected = dict(line.split('=', 1) for line in preview.stdout.decode().splitlines())

        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     custodyDirectory=custody_dir.name, custodyFile=custody.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization)
        rotation = entry | {'newWitnessKey': proposed.name}
        catalog = {'witnessCheckpoints': {'verify-only': entry, 'current': rotation, 'older': rotation | {
            'registryDirectory': old_registry.name, 'witnessDirectory': old_witness.name,
        }}}
        route = '/api/witness/checkpoint-verify'
        preview_route = '/api/witness/key-preview'
        payload = {'witnessCheckpoint': 'current', 'confirmedOffline': True}
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, data = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data), {'witnessCheckpoints': ['current', 'older', 'verify-only'],
                                               'witnessKeyPreviews': ['current', 'older'],
                                               'databases': [], 'keys': [], 'profiles': ['aes-256-gcm', 'aes-256-cbc']})
            before = {path.relative_to(self.root): path.read_bytes() for path in self.root.rglob('*') if path.is_file()}
            self.assertEqual(post(route, payload), {'exitCode': current.returncode, 'checkpointState': 'verified'})
            refused = post(route, payload | {'witnessCheckpoint': 'older'}, 422)
            self.assertEqual(refused['exitCode'], stale.returncode)
            self.assertNotIn('checkpointState', refused)
            post(route, payload, 401, Authorization='Bearer invalid')
            post(route, payload, 403, Origin='http://other-host.example')
            post(route, payload | {'confirmedOffline': False}, 400)
            post(route, payload | {'witnessCheckpoint': '../old-registry'}, 400)
            post(route, payload | {'retainedWitnessToken': token}, 400)
            self.assertEqual(post(preview_route, payload), {
                'exitCode': preview.returncode, 'currentKeyId': expected['current-key-id'],
                'newKeyId': expected['new-key-id'], 'rotationDigest': expected['rotation-digest'],
            })
            stale_preview = post(preview_route, payload | {'witnessCheckpoint': 'older'}, 422)
            self.assertEqual(set(stale_preview), {'error', 'exitCode'})
            self.assertEqual(stale_preview['exitCode'], 2)
            post(preview_route, payload | {'witnessCheckpoint': 'verify-only'}, 400)
            post(preview_route, payload | {'newWitnessKey': proposed.name}, 400)
            post(preview_route, payload, 401, Authorization='Bearer invalid')
            post(preview_route, payload, 403, Origin='http://other-host.example')
            proposed.chmod(0o644)
            post(preview_route, payload, 400)
            proposed.chmod(0o600)
            self.assertEqual({path.relative_to(self.root): path.read_bytes() for path in self.root.rglob('*') if path.is_file()}, before)
            custody.write_bytes(record[:-1])
            self.assertEqual(post(route, payload, 422)['exitCode'], 1)
            self.assertEqual(post(preview_route, payload, 422)['exitCode'], 1)
            custody.unlink()
            post(route, payload, 400)
            custody.symlink_to(self.registry_key)
            post(route, payload, 400)

    def test_scoped_custody_record_refuses_stale_restore_and_invalid_inputs(self):
        key_id = witness_key_id(b'w' * 32).hex()
        token = self.retained.read_text().strip()
        body = witness_custody_record(self.anchor.deployment, self.anchor.organization, token, key_id)
        custody = self.private('witness.custody', body)
        args = self.checkpoint_command(custody=custody)

        def verify(expected=0, *, extra=()):
            result = subprocess.run([*args, *extra], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected:
                self.assertEqual(result.stdout, b'')
            return result.stdout

        self.assertEqual(verify(), self.verify().stdout)
        for extra in (('--retained-witness-token-file', str(self.retained)),
                      ('--retained-witness-key-id-file', str(self.retained))):
            verify(1, extra=extra)
        for malformed in (body[:-1], body + b'\n', body + b'\0', body + b'x' * 320,
                          body.replace(b'deployment=', b'organization='),
                          body.replace(key_id.encode(), key_id.upper().encode())):
            custody.write_bytes(malformed)
            verify(1)
        for deployment, organization, pin in (('ff' * 16, self.anchor.organization, key_id),
                                              (self.anchor.deployment, 'ff' * 16, key_id),
                                              (self.anchor.deployment, self.anchor.organization, 'ff' * 32)):
            custody.write_bytes(witness_custody_record(deployment, organization, token, pin))
            verify(2)
        custody.write_bytes(body)
        custody.chmod(0o644)
        verify(1)
        custody.chmod(0o600)
        alias = self.root / 'custody-alias'
        alias.symlink_to(custody)
        embedded = self.private('authority/witness.custody', body)
        for path in (alias, embedded, self.root / 'missing.custody'):
            args[-1] = str(path)
            verify(1)
        args[-1] = str(custody)

        old_registry, old_witness = self.root / 'old-registry', self.root / 'old-witness'
        shutil.copytree(self.authority, old_registry)
        shutil.copytree(self.witness, old_witness)
        changed = self.map_store([('column/record/value', 'data', 1, 'value')], resource='column/record/value')
        self.assertEqual(changed.returncode, 0, changed.stderr)
        advanced = self.command('witness-advance', self.current(), self.map_current(), token, directory=self.witness)
        self.assertEqual(advanced.returncode, 0, advanced.stderr)
        verify(2)
        current = witness_custody_record(self.anchor.deployment, self.anchor.organization,
                                         advanced.stdout.decode().strip(), key_id)
        transition = (token, advanced.stdout.decode().strip())
        self.verify(1, custody=custody, transition=transition, extra=('--retained-witness-token-file', str(self.retained)))
        self.verify(2, custody=custody, transition=(token[:16] + '0' * 64, transition[1]))
        self.verify(2, custody=custody, transition=(token, transition[1][:16] + '0' * 64))
        fd = os.open(custody.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.verify(1, custody=custody, transition=transition)
        finally:
            os.close(fd)
        self.assertEqual(custody.read_bytes(), body)
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = subprocess.run(self.checkpoint_command(custody=custody, transition=transition),
                                      stdout=sink, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            self.verify(custody=custody, transition=transition)
        self.assertEqual(custody.read_bytes(), current)
        installed_inode = custody.stat().st_ino
        published = self.verify(custody=custody, transition=transition)
        self.assertIn(b'state=checkpoint-retained\n', published.stdout)
        self.assertEqual(custody.stat().st_ino, installed_inode)
        self.assertIn(b'witness-token=' + advanced.stdout, verify())
        self.verify(2, custody=custody, registry=old_registry, witness=old_witness)
        self.assertEqual(custody.read_bytes(), current)

        changed = self.map_store([('column/record/value', 'data', 1, 'value')],
                                 name='second-view', resource='column/record/value')
        self.assertEqual(changed.returncode, 0, changed.stderr)
        latest = self.command('witness-advance', self.current(), self.map_current(), transition[1], directory=self.witness)
        self.assertEqual(latest.returncode, 0, latest.stderr)
        self.verify(custody=custody, transition=(transition[1], latest.stdout.decode().strip()))
        newest = custody.read_bytes()
        self.verify(2, custody=custody, transition=transition)
        self.assertEqual(custody.read_bytes(), newest)

    def test_checkpoint_rejects_invalid_files_scope_and_sidecars(self):
        wrong = self.private('wrong.key', (b'x' * 32).hex().encode())
        malformed = self.private('malformed.token', b'00' * 40)
        embedded = self.private('authority/retained.token', self.retained.read_bytes())
        alias = self.root / 'alias.token'
        alias.symlink_to(self.retained)
        for options in (dict(retained=malformed), dict(retained=embedded), dict(retained=alias),
                        dict(registry_key=wrong), dict(witness_key=wrong), dict(witness_key=self.registry_key),
                        dict(organization='f0' * 16), dict(witness=self.authority), dict(registry=self.root / 'missing')):
            with self.subTest(options=options):
                self.verify(1, **options)
        self.verify(1, extra=('--deployment', self.anchor.deployment))
        bad_digest = self.private('wrong-digest.token', self.retained.read_bytes()[:16] + b'0' * 64)
        self.verify(2, retained=bad_digest)
        for directory, name in ((self.authority, 'registry.sqlite-wal'), (self.witness, 'witness.sqlite-journal')):
            sidecar = directory / name
            sidecar.write_bytes(b'fixture sidecar')
            self.verify(1)
            self.assertEqual(sidecar.read_bytes(), b'fixture sidecar')
            sidecar.unlink()
        self.verify()

    def advance(self, previous, *, remove=False):
        resource = 'column/record/value'
        changed = self.map_remove() if remove else self.map_store([(resource, 'data', 1, 'value')], resource=resource)
        self.assertEqual(changed.returncode, 0, changed.stderr)
        advanced = self.command('witness-advance', self.current(), self.map_current(), previous, directory=self.witness)
        self.assertEqual(advanced.returncode, 0, advanced.stderr)
        return advanced.stdout.decode().strip()

    def test_retention_commits_once_and_recovers_after_lost_output(self):
        usage = subprocess.check_output([ADMIN, '--help'], timeout=30)
        self.assertIn(b'context-checkpoint-retain --help', usage)
        usage = subprocess.check_output([ADMIN, 'context-checkpoint-retain', '--help'], timeout=30)
        self.assertIn(b'--approved-witness-token', usage)
        incomplete = subprocess.run([ADMIN, 'context-checkpoint-retain'], capture_output=True, timeout=30)
        self.assertEqual((incomplete.returncode, incomplete.stdout), (1, b''))

        previous = self.retained.read_text().strip()
        approved = self.advance(previous)
        transition = (previous, approved)
        paths = (self.authority / 'registry.sqlite', self.witness / 'witness.sqlite', self.witness / 'witness.initialized')
        before = [(path.stat().st_ino, path.read_bytes()) for path in paths]
        original = self.retained.stat().st_ino
        fd = os.open(self.retained.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.verify(1, transition=transition)
            self.assertEqual(self.retained.read_text().strip(), previous)
        finally:
            os.close(fd)

        expected = (f'state=checkpoint-retained\nregistry={self.current()}\ncatalog={self.map_current()}\n'
                    f'witness-token={approved}\n').encode()
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = subprocess.run(self.checkpoint_command(transition=transition), stdout=sink,
                                      stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertEqual(self.retained.read_text(), approved + '\n')
        else:
            self.assertEqual(self.verify(transition=transition).stdout, expected)
        installed = self.retained.stat()
        self.assertNotEqual(installed.st_ino, original)
        self.assertEqual(installed.st_mode & 0o7777, 0o600)
        self.assertEqual(installed.st_nlink, 1)
        for _ in range(2):
            self.assertEqual(self.verify(transition=transition).stdout, expected)
            self.assertEqual(self.retained.read_text(), approved + '\n')
            self.assertEqual(self.retained.stat().st_ino, installed.st_ino)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)
        self.assertFalse(list(self.retained.parent.glob('.cdse-token-*')))
        self.verify()

    def test_retention_refuses_unapproved_and_replayed_transitions(self):
        previous = self.retained.read_text().strip()
        future = f'{int(previous[:16], 16) + 1:016x}' + '00' * 32
        self.verify(2, transition=(previous, future))
        approved = self.advance(previous)
        wrong_previous = previous[:16] + '00' * 32
        skipped = f'{int(approved[:16], 16) + 1:016x}' + '00' * 32
        transition = (previous, approved)
        for attempt in ((previous, future), (previous, skipped), (approved, previous), (wrong_previous, approved)):
            self.verify(2, transition=attempt)
        self.verify(1, retained=self.root / 'missing.token', transition=transition)
        embedded = self.private('witness/embedded.token', self.retained.read_bytes())
        self.verify(1, retained=embedded, transition=transition)
        self.assertEqual(embedded.read_text().strip(), previous)
        self.assertEqual(self.retained.read_text().strip(), previous)
        self.verify(transition=transition)
        self.verify(2, transition=(wrong_previous, approved))

        old_registry = self.root / 'restored-registry'
        old_witness = self.root / 'restored-witness'
        shutil.copytree(self.authority, old_registry)
        shutil.copytree(self.witness, old_witness)
        latest = self.advance(approved, remove=True)
        self.verify(transition=(approved, latest))
        self.verify(2, transition=transition, registry=old_registry, witness=old_witness)
        self.assertEqual(self.retained.read_text(), latest + '\n')
        self.verify()

    def test_witness_key_preview_binds_both_keys_and_exact_checkpoint_without_writes(self):
        usage = subprocess.check_output([ADMIN, '--help'], timeout=30)
        self.assertIn(b'context-witness-key-preview --help', usage)
        usage = subprocess.check_output([ADMIN, 'context-witness-key-preview', '--help'], timeout=30)
        self.assertIn(b'--new-witness-key-file', usage)
        incomplete = subprocess.run([ADMIN, 'context-witness-key-preview'], capture_output=True, timeout=30)
        self.assertEqual((incomplete.returncode, incomplete.stdout), (1, b''))

        new_key = self.private('new-witness.key', (b'n' * 32).hex().encode() + b'\n')
        alternate = self.private('alternate-witness.key', (b'a' * 32).hex().encode())
        files = (self.authority / 'registry.sqlite', self.witness / 'witness.sqlite',
                 self.witness / 'witness.initialized', self.retained, self.registry_key, self.witness_key,
                 new_key, alternate)
        before = [(path.stat().st_ino, path.read_bytes()) for path in files]
        retained = self.retained.read_text().strip()
        registry = self.current()
        for path in (new_key, alternate, new_key):
            expected = witness_key_preview_output(registry, self.catalog, retained, b'w' * 32,
                                                  bytes.fromhex(path.read_text()))
            result = self.verify(new_witness_key=path)
            self.assertEqual((result.stdout, result.stderr), (expected, b''))
            self.assertNotIn(path.read_bytes().strip(), result.stdout + result.stderr)
        self.verify(1, witness_key=new_key)
        self.verify()
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in files], before)

    def test_witness_key_preview_refuses_unsafe_keys_and_stale_checkpoint(self):
        new_key = self.private('new-witness.key', (b'n' * 32).hex().encode())
        alias = self.root / 'alias.key'
        alias.symlink_to(new_key)
        malformed = self.private('malformed.key', b'0' * 63)
        embedded = self.private('witness/embedded.key', new_key.read_bytes())
        for path in (self.registry_key, self.witness_key, alias, malformed, embedded):
            self.verify(1, new_witness_key=path)
        self.verify(1, new_witness_key=new_key, extra=('--approved-witness-token', self.retained.read_text().strip()))
        self.verify(1, extra=('--new-witness-key-file', str(new_key)))
        new_key.chmod(0o644)
        self.verify(1, new_witness_key=new_key)
        new_key.chmod(0o600)
        prior = self.verify(new_witness_key=new_key).stdout
        previous = self.retained.read_text().strip()
        latest = self.advance(previous)
        self.verify(2, new_witness_key=new_key)
        self.verify(transition=(previous, latest))
        updated = self.verify(new_witness_key=new_key).stdout
        self.assertNotEqual(prior.splitlines()[-1], updated.splitlines()[-1])
        self.assertEqual(updated, witness_key_preview_output(self.current(), self.map_current(), latest,
                                                           b'w' * 32, b'n' * 32))

    def test_web_admin_stages_witness_and_recovers_lost_output(self):
        proposed = self.private('proposed.key', (b'n' * 32).hex().encode())
        custody_dir = self.root / 'custody'
        custody_dir.mkdir(mode=0o700)
        token = self.retained.read_text().strip()
        custody = self.private('custody/pin', witness_custody_record(
            self.anchor.deployment, self.anchor.organization, token, witness_key_id(b'w' * 32).hex()))
        dest = self.root / 'replacement-witness'
        occupied = self.root / 'occupied'
        occupied.mkdir(mode=0o700)
        extra = self.private('occupied/unrelated', b'preserve')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     custodyDirectory=custody_dir.name, custodyFile=custody.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     newWitnessKey=proposed.name)
        catalog = {'witnessCheckpoints': {
            'current': entry | {'stagingDirectory': dest.name},
            'occupied': entry | {'stagingDirectory': occupied.name},
            'preview-only': entry,
        }}
        route = '/api/witness/key-stage'
        preview = self.verify(custody=custody, new_witness_key=proposed).stdout.decode()
        expected = dict(line.split('=', 1) for line in preview.splitlines())
        payload = dict(witnessCheckpoint='current', rotationDigest=expected['rotation-digest'],
                       confirmedOffline=True, confirmedStage=True)
        source = (self.authority / 'registry.sqlite', self.witness / 'witness.sqlite',
                  self.witness / 'witness.initialized', custody, self.registry_key, self.witness_key, proposed)
        before = [(path.stat().st_ino, path.read_bytes()) for path in source]
        lost_output = self.private('lost-output-cli', f"""#!{sys.executable}
import subprocess
import sys

result = subprocess.run([{ADMIN!r}, *sys.argv[1:]], stdout=subprocess.DEVNULL)
sys.exit(result.returncode or 1)
""".encode())
        lost_output.chmod(0o700)
        with serve_web_admin(self, self.root, str(lost_output), catalog) as (request, authorization, post):
            body = json.loads(request('GET', '/api/catalog', **authorization)[1])
            self.assertEqual(body['witnessKeyStages'], ['current', 'occupied'])
            self.assertNotIn(dest.name, body['witnessKeyStages'])
            post(route, payload, 401, Authorization='Bearer invalid')
            post(route, payload, 403, Origin='http://other-host.example')
            post(route, payload | {'confirmedStage': False}, 400)
            post(route, payload | {'rotationDigest': 'bad-digest'}, 400)
            post(route, payload | {'stagingDirectory': 'anything'}, 400)
            post(route, payload | {'witnessCheckpoint': 'preview-only'}, 400)
            self.assertEqual(post(route, payload | {'rotationDigest': '0' * 64}, 422)['exitCode'], 2)
            self.assertEqual(post(route, payload | {'witnessCheckpoint': 'occupied'}, 422)['exitCode'], 1)
            self.assertEqual(extra.read_bytes(), b'preserve')
            self.assertFalse(dest.exists())
            self.assertEqual(post(route, payload, 422)['exitCode'], 1)

        self.assertEqual(dest.stat().st_mode & 0o777, 0o700)
        self.assertEqual({path.name for path in dest.iterdir()}, {'witness.sqlite', 'witness.initialized'})
        staged = [(path.stat().st_ino, path.read_bytes()) for path in sorted(dest.iterdir())]
        with serve_web_admin(self, self.root, ADMIN, catalog) as (_, _, post):
            self.assertEqual(post(route, payload), {
                'exitCode': 0, 'rotationDigest': expected['rotation-digest'],
                'currentKeyId': expected['current-key-id'], 'newKeyId': expected['new-key-id'],
            })
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in sorted(dest.iterdir())], staged)
        self.assertEqual(self.verify(witness=dest, witness_key=proposed).stdout, self.verify().stdout)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in source], before)

    def test_witness_key_stage_preserves_history_and_recovers_after_lost_output(self):
        usage = subprocess.check_output([ADMIN, '--help'], timeout=30)
        self.assertIn(b'context-witness-key-stage --help', usage)
        usage = subprocess.check_output([ADMIN, 'context-witness-key-stage', '--help'], timeout=30)
        self.assertIn(b'--approved-rotation-digest', usage)

        previous = self.retained.read_text().strip()
        latest = self.advance(previous)
        self.verify(transition=(previous, latest))
        candidate = self.private('next-witness.key', (b'n' * 32).hex().encode() + b'\n')
        preview = self.verify(new_witness_key=candidate).stdout
        digest = preview.decode().splitlines()[-1].removeprefix('rotation-digest=')
        destination = self.root / 'rotated'
        options = dict(new_witness_key=candidate, stage=(destination, digest))
        source = self.witness / 'witness.sqlite'
        paths = (self.authority / 'registry.sqlite', source, self.witness / 'witness.initialized',
                 self.retained, self.registry_key, self.witness_key, candidate)
        before = [(path.stat().st_ino, path.read_bytes()) for path in paths]

        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.verify(1, **options)
            self.assertFalse(destination.exists())
        finally:
            os.close(fd)

        expected = preview.replace(b'state=witness-key-rotation-preview', b'state=witness-key-rotation-staged', 1)
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = subprocess.run(self.checkpoint_command(**options), stdout=sink, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            self.assertEqual(self.verify(**options).stdout, expected)
        self.assertEqual({path.name for path in destination.iterdir()}, {'witness.sqlite', 'witness.initialized'})
        self.assertEqual(destination.stat().st_mode & 0o7777, 0o700)
        copied = destination / source.name
        staged = [(path.stat().st_ino, path.read_bytes()) for path in sorted(destination.iterdir())]
        for _ in range(2):
            self.assertEqual(self.verify(**options).stdout, expected)
            self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in sorted(destination.iterdir())], staged)
        with closing(sqlite3.connect(source)) as original, closing(sqlite3.connect(copied)) as rotated:
            row = original.execute('SELECT * FROM witness_current').fetchone()
            successor = rotated.execute('SELECT * FROM witness_current').fetchone()
        self.assertEqual(row[:-1], successor[:-1])
        self.assertEqual(row[-2].hex(), previous)
        self.assertNotEqual(row[-1], successor[-1])
        self.assertEqual(self.verify(witness=destination, witness_key=candidate).stdout, self.verify().stdout)
        self.verify(1, witness=destination)
        self.verify(1, witness_key=candidate)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)
        self.assertFalse(list(self.root.glob('.cdse-witness-*')))

    def test_witness_key_stage_refuses_unapproved_or_occupied_destinations(self):
        candidate = self.private('next-witness.key', (b'n' * 32).hex().encode())
        alternate = self.private('alternate-witness.key', (b'a' * 32).hex().encode())
        digest = self.verify(new_witness_key=candidate).stdout.decode().splitlines()[-1].split('=')[1]
        destination = self.root / 'rotated'
        self.verify(2, new_witness_key=candidate, stage=(destination, '00' * 32))
        self.verify(2, new_witness_key=alternate, stage=(destination, digest))
        self.verify(1, stage=(destination, digest))
        self.assertFalse(destination.exists())
        self.verify(1, new_witness_key=candidate, stage=(self.witness / 'inside', digest))
        self.assertFalse((self.witness / 'inside').exists())
        occupied = self.root / 'occupied'
        occupied.mkdir(mode=0o700)
        alias = self.root / 'alias'
        alias.symlink_to(occupied, target_is_directory=True)
        for path in (occupied, alias):
            self.verify(1, new_witness_key=candidate, stage=(path, digest))
            self.assertEqual(list(occupied.iterdir()), [])

        self.verify(new_witness_key=candidate, stage=(destination, digest))
        extra = self.private('rotated/unrelated', b'preserve')
        self.verify(1, new_witness_key=candidate, stage=(destination, digest))
        self.assertEqual(extra.read_bytes(), b'preserve')
        extra.unlink()
        copied = destination / 'witness.sqlite'
        before = (copied.stat().st_ino, copied.read_bytes())
        previous = self.retained.read_text().strip()
        latest = self.advance(previous)
        self.verify(2, new_witness_key=candidate, stage=(destination, digest))
        self.verify(transition=(previous, latest))
        current = self.verify(new_witness_key=candidate).stdout.decode().splitlines()[-1].split('=')[1]
        self.verify(2, new_witness_key=candidate, stage=(destination, current))
        self.assertEqual((copied.stat().st_ino, copied.read_bytes()), before)
        self.assertFalse(list(self.root.glob('.cdse-witness-*')))

    def test_checkpoint_key_id_pin_selects_the_witness_key_after_cutover(self):
        original_id = witness_key_id(b'w' * 32).hex().encode()
        next_id = witness_key_id(b'n' * 32).hex().encode()
        pin = self.private('retained-key-id', original_id + b'\n')
        options = dict(witness_key_id_file=pin)
        current = self.verify(**options).stdout
        candidate = self.private('next-witness.key', (b'n' * 32).hex().encode())
        preview = self.verify(new_witness_key=candidate, **options).stdout
        digest = preview.decode().splitlines()[-1].removeprefix('rotation-digest=')
        destination = self.root / 'rotated'
        self.verify(new_witness_key=candidate, stage=(destination, digest), **options)
        rotated = dict(witness=destination, witness_key=candidate)
        self.verify(2, **rotated, **options)

        usage = subprocess.check_output([ADMIN, '--help'], timeout=30)
        self.assertIn(b'context-witness-key-retain --help', usage)
        usage = subprocess.check_output([ADMIN, 'context-witness-key-retain', '--help'], timeout=30)
        self.assertIn(b'--retained-witness-key-id-file FILE\n', usage)
        retained = dict(new_witness_key=candidate, stage=(destination, digest), retain_key_id=True, **options)
        expected = preview.replace(b'state=witness-key-rotation-preview', b'state=witness-key-id-retained', 1)
        guarded = (self.authority / 'registry.sqlite', self.witness / 'witness.sqlite', self.retained,
                   self.registry_key, self.witness_key, candidate, destination / 'witness.sqlite',
                   destination / 'witness.initialized')
        before = [(path.stat().st_ino, path.read_bytes()) for path in guarded]
        fd = os.open(pin.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.verify(1, **retained)
            self.assertEqual(pin.read_bytes(), original_id + b'\n')
        finally:
            os.close(fd)
        previous_inode = pin.stat().st_ino
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = subprocess.run(self.checkpoint_command(**retained), stdout=sink,
                                      stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertEqual(pin.read_bytes(), next_id + b'\n')
        else:
            self.assertEqual(self.verify(**retained).stdout, expected)
        installed = pin.stat()
        self.assertNotEqual(installed.st_ino, previous_inode)
        self.assertEqual(installed.st_mode & 0o7777, 0o600)
        self.assertEqual(self.verify(**retained).stdout, expected)
        self.assertEqual((pin.stat().st_ino, pin.read_bytes()), (installed.st_ino, next_id + b'\n'))
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in guarded], before)
        self.assertFalse(list(pin.parent.glob('.cdse-token-*')))
        self.assertEqual(self.verify(**rotated, **options).stdout, current)
        self.verify(2, **options)
        self.verify(2, new_witness_key=candidate, **options)
        self.assertEqual(self.verify(**rotated).stdout, current)

    def test_web_admin_retains_checkpoint_and_retries_exact_approval(self):
        (self.root / 'custody').mkdir(mode=0o700)
        previous = self.retained.read_text().strip()
        scope = (self.anchor.deployment, self.anchor.organization)
        key_id = witness_key_id(b'w' * 32).hex()
        original = witness_custody_record(*scope, previous, key_id)
        custody = self.private('custody/pin', original)
        approved = self.advance(previous)
        record = f'previous={previous}\napproved={approved}\n'.encode()
        approval = self.private('advance.approval', record)
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     custodyDirectory='custody', custodyFile=custody.name,
                     deployment=scope[0], organization=scope[1])
        catalog = {'witnessCheckpoints': {
            'current': entry | {'checkpointApproval': approval.name}, 'verify-only': entry,
        }}
        load = '/api/witness/checkpoint-approval'
        retain = '/api/witness/checkpoint-retain'
        select_alias = {'witnessCheckpoint': 'current'}
        paths = (self.authority / 'registry.sqlite', *self.witness.iterdir(),
                 self.registry_key, self.witness_key)
        before = [(path.stat().st_ino, path.read_bytes()) for path in paths]

        lost_output = self.private('lost-checkpoint-output', f"""#!{sys.executable}
import subprocess
import sys

result = subprocess.run([{ADMIN!r}, *sys.argv[1:]], stdout=subprocess.DEVNULL)
sys.exit(result.returncode or 1)
""".encode())
        lost_output.chmod(0o700)
        with serve_web_admin(self, self.root, str(lost_output), catalog) as (request, authorization, post):
            self.assertEqual(json.loads(request('GET', '/api/catalog', **authorization)[1])['checkpointAdvances'],
                             ['current'])
            post(load, select_alias, 401, Authorization='Bearer invalid')
            post(load, {'witnessCheckpoint': 'verify-only'}, 400)
            review = post(load, select_alias)
            self.assertEqual(set(review), {'approvalId', 'previousRevision', 'approvedRevision'})
            self.assertEqual(review['previousRevision'], str(int(previous[:16], 16)))
            self.assertEqual(review['approvedRevision'], str(int(approved[:16], 16)))
            self.assertNotIn(previous, json.dumps(review))
            self.assertNotIn(approved, json.dumps(review))
            payload = select_alias | dict(approvalId=review['approvalId'], confirmedOffline=True, confirmedRetain=True)
            post(retain, payload, 403, Origin='http://other-host.example')
            post(retain, payload | {'confirmedRetain': False}, 400)
            post(retain, payload | {'approvedToken': approved}, 400)
            approval.write_bytes(record.replace(approved.encode(), (approved[:16] + '0' * 64).encode()))
            post(retain, payload, 409)
            changed = post(load, select_alias)
            self.assertEqual(post(retain, payload | {'approvalId': changed['approvalId']}, 422)['exitCode'], 2)
            self.assertEqual(custody.read_bytes(), original)
            approval.write_bytes(record)
            self.assertEqual(post(retain, payload, 422)['exitCode'], 1)

        self.assertEqual(custody.read_bytes(), witness_custody_record(*scope, approved, key_id))
        retained_inode = custody.stat().st_ino
        with serve_web_admin(self, self.root, ADMIN, catalog) as (_, _, post):
            self.assertEqual(post(retain, payload), review | {'exitCode': 0, 'checkpointState': 'retained'})
            self.assertEqual(custody.stat().st_ino, retained_inode)
            self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)
            self.verify(custody=custody)
            latest = self.advance(approved, remove=True)
            self.verify(custody=custody, transition=(approved, latest))
            self.assertEqual(post(retain, payload, 422)['exitCode'], 2)
            self.assertEqual(custody.read_bytes(), witness_custody_record(*scope, latest, key_id))

    def test_web_admin_retains_staged_witness_key_and_retries(self):
        proposed = self.private('next.key', (b'n' * 32).hex().encode())
        (self.root / 'custody').mkdir(mode=0o700)
        token = self.retained.read_text().strip()
        current_id = witness_key_id(b'w' * 32).hex()
        new_id = witness_key_id(b'n' * 32).hex()
        scope = (self.anchor.deployment, self.anchor.organization)
        original = witness_custody_record(*scope, token, current_id)
        custody = self.private('custody/pin', original)
        preview = dict(line.split('=', 1) for line in
                       self.verify(custody=custody, new_witness_key=proposed).stdout.decode().splitlines())
        digest = preview['rotation-digest']
        dest = self.root / 'replacement'
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     custodyDirectory='custody', custodyFile=custody.name, deployment=scope[0],
                     organization=scope[1], newWitnessKey=proposed.name)
        catalog = {'witnessCheckpoints': {
            'current': entry | {'stagingDirectory': dest.name, 'allowKeyRetention': True},
            'stage-only': entry | {'stagingDirectory': 'other-replacement'},
        }}
        route = '/api/witness/key-retain'
        payload = dict(witnessCheckpoint='current', rotationDigest=digest,
                       confirmedOffline=True, confirmedCutover=True)
        lost_output = self.private('lost-retention-output', f"""#!{sys.executable}
import os
import subprocess
import sys

args = [{ADMIN!r}, *sys.argv[1:]]
if sys.argv[1] != 'context-witness-key-retain':
    os.execv(args[0], args)
result = subprocess.run(args, stdout=subprocess.DEVNULL)
sys.exit(result.returncode or 1)
""".encode())
        lost_output.chmod(0o700)
        with serve_web_admin(self, self.root, str(lost_output), catalog) as (request, authorization, post):
            body = json.loads(request('GET', '/api/catalog', **authorization)[1])
            self.assertEqual(body['witnessKeyRetentions'], ['current'])
            post(route, payload, 401, Authorization='Bearer invalid')
            post(route, payload, 403, Origin='http://other-host.example')
            post(route, payload | {'witnessCheckpoint': 'stage-only'}, 400)
            post(route, payload | {'confirmedCutover': False}, 400)
            post(route, payload | {'stagingDirectory': 'anywhere'}, 400)
            post(route, payload, 422)
            self.assertFalse(dest.exists())
            stage = dict(new_witness_key=proposed, stage=(dest, digest), custody=custody)
            self.verify(**stage)
            self.assertEqual(post(route, payload | {'rotationDigest': '0' * 64}, 422)['exitCode'], 2)
            self.assertEqual(custody.read_bytes(), original)
            paths = (self.authority / 'registry.sqlite', *self.witness.iterdir(), *dest.iterdir())
            before = [(path.stat().st_ino, path.read_bytes()) for path in paths]
            self.assertEqual(post(route, payload, 422)['exitCode'], 1)
        self.assertEqual(custody.read_bytes(), witness_custody_record(*scope, token, new_id))
        retained_inode = custody.stat().st_ino
        with serve_web_admin(self, self.root, ADMIN, catalog) as (_, _, post):
            self.assertEqual(post(route, payload), {
                'exitCode': 0, 'currentKeyId': current_id, 'newKeyId': new_id, 'rotationDigest': digest,
            })
        self.assertEqual(custody.stat().st_ino, retained_inode)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)
        self.verify(2, custody=custody)
        self.verify(custody=custody, witness=dest, witness_key=proposed)

    def test_witness_key_retention_requires_approved_stage_and_current_pin(self):
        original_id = witness_key_id(b'w' * 32).hex().encode()
        pin = self.private('retained-key-id', original_id)
        candidate = self.private('next-witness.key', (b'n' * 32).hex().encode())
        preview = self.verify(new_witness_key=candidate, witness_key_id_file=pin).stdout
        digest = preview.decode().splitlines()[-1].removeprefix('rotation-digest=')
        destination = self.root / 'rotated'
        stage = dict(new_witness_key=candidate, stage=(destination, digest))
        self.verify(1, retain_key_id=True, **stage)
        self.verify(1, retain_key_id=True, witness_key_id_file=pin, **stage)
        self.assertFalse(destination.exists())
        self.verify(witness_key_id_file=pin, **stage)
        self.verify(2, retain_key_id=True, witness_key_id_file=pin, new_witness_key=candidate,
                    stage=(destination, '00' * 32))
        journal = self.private('rotated/witness.sqlite-journal', b'fixture journal')
        self.verify(1, retain_key_id=True, witness_key_id_file=pin, **stage)
        self.assertEqual(journal.read_bytes(), b'fixture journal')
        journal.unlink()
        for path in (self.witness_key, candidate, self.retained, self.root / 'missing-key-id'):
            self.verify(1, retain_key_id=True, witness_key_id_file=path, **stage)
        self.assertEqual(pin.read_bytes(), original_id)

        later_id = witness_key_id(b'x' * 32).hex().encode()
        pin.write_bytes(later_id)
        self.verify(2, retain_key_id=True, witness_key_id_file=pin, **stage)
        self.assertEqual(pin.read_bytes(), later_id)

        pin.write_bytes(original_id)
        previous = self.retained.read_text().strip()
        latest = self.advance(previous)
        self.verify(transition=(previous, latest), witness_key_id_file=pin)
        self.verify(2, retain_key_id=True, witness_key_id_file=pin, **stage)
        self.assertEqual(pin.read_bytes(), original_id)

    def test_checkpoint_key_id_pin_refuses_unsafe_or_invalid_files(self):
        contents = witness_key_id(b'w' * 32).hex().encode()
        pin = self.private('retained-key-id', contents)
        alias = self.root / 'key-id-alias'
        alias.symlink_to(pin)
        embedded_registry = self.private('authority/key-id', contents)
        embedded_witness = self.private('witness/key-id', contents)
        wrong = self.private('wrong-key-id', b'0' * 64)
        self.verify(2, witness_key_id_file=wrong)
        for path in (alias, embedded_registry, embedded_witness, self.root / 'missing-key-id'):
            self.verify(1, witness_key_id_file=path)
        for invalid in (contents + b'\r\n', contents + b'\0', contents[:-1], b'A' * 64):
            pin.write_bytes(invalid)
            self.verify(1, witness_key_id_file=pin)
        pin.write_bytes(contents)
        pin.chmod(0o644)
        self.verify(1, witness_key_id_file=pin)
        pin.chmod(0o600)
        self.verify(witness_key_id_file=pin)


for _name in vars(manager_tests.ManagerTests):
    if _name.startswith('test_'):
        setattr(CheckpointOwnerTests, _name, None)


class OwnerTests(manager_tests.ManagerTests):
    def setUp(self):
        super().setUp()
        self.binding_family()
        self.allocated(lookup='meta-second', level=3, parent='meta', table='meta', field='attribute',
                       expected=self.current())
        self.map_init()
        self.original_slots = [('first', 'data', 1, 'value'), ('second', 'data', 2, 'value'),
                               ('meta', 'meta', 1, 'attribute'), ('meta-second', 'meta', 2, 'attribute')]
        self.target_slots = [(lookup, table, 3-row, field) for lookup, table, row, field in self.original_slots]
        self.assertEqual(self.map_store(self.original_slots).returncode, 0)
        self.active = self.root / 'export' / 'column.sqlite'
        self.staged = self.root / 'staging' / 'column.sqlite'
        self.active.parent.mkdir(mode=0o700)
        self.staged.parent.mkdir(mode=0o700)
        result = subprocess.run([PAYLOAD, str(self.active), 'normal'], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'synthetic encrypted payload creation failed')
        self.active.chmod(0o600)
        shutil.copyfile(self.active, self.staged)
        self.staged.chmod(0o600)
        with closing(sqlite3.connect(self.staged)) as db, db:
            for table in ('data', 'meta'):
                db.execute(f'update {table} set id=-id')
                db.execute(f'update {table} set id=3+id')
        self.key = self.root / 'registry.key'
        self.key.write_text((b'k' * 32).hex() + '\n')
        self.key.chmod(0o600)
        self.approval_file = self.root / 'approval.json'
        self.approval = dict(schema=1, manager=str(self.authority), deployment=self.anchor.deployment,
                             organization=self.anchor.organization, map='view', registry=self.current(),
                             catalog=self.map_current(), active=str(self.active), staged=str(self.staged),
                             source=hashlib.sha256(self.active.read_bytes()).hexdigest(),
                             target=hashlib.sha256(self.staged.read_bytes()).hexdigest(), slots=self.target_slots)
        self.write_approval()

    def write_approval(self):
        self.approval_file.write_text(json.dumps(self.approval))
        self.approval_file.chmod(0o600)

    def owner(self, *action, approval=None, key=None, confirmation=None, env=None, extra=()):
        path = approval or self.approval_file
        result = subprocess.run([ADMIN, 'context-shuffle', '--approval', str(path), '--registry-key-file', str(key or self.key),
                                 '--confirmed-offline', str(confirmation or path), *action, *extra], capture_output=True,
                                env=dict(os.environ, **(env or {})), timeout=30)
        for secret in ('fixture-source-key', 'fixture-alpha', 'fixture-beta', 'fixtureUser', (b'k' * 32).hex(),
                       str(self.active), str(self.authority), str(self.approval_file)):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        return result

    def accepted(self, *action):
        result = self.owner(*action)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(data['catalog'], self.map_current())
        self.approval['catalog'] = data['catalog']
        self.write_approval()
        return data

    def initialized(self):
        self.accepted('--init')

    def prepared(self):
        self.initialized()
        return self.accepted('--prepare')['job']

    def pin_target(self):
        self.approval['target'] = hashlib.sha256(self.staged.read_bytes()).hexdigest()
        self.write_approval()

    def test_owner_complete_status_retry_and_encrypted_readback(self):
        original = self.active.read_bytes()
        job = self.prepared()
        self.assertEqual(self.active.read_bytes(), original)
        self.assertEqual(self.map_bind().returncode, 1)
        self.assertEqual(self.accepted('--status')['state'], 'prepared')
        self.accepted('--complete', job)
        self.assertEqual(self.accepted('--status')['state'], 'completed')
        before = self.map_current()
        self.accepted('--complete', job)
        self.assertEqual(self.map_current(), before)
        self.assertEqual(self.map_bind().returncode, 0)
        self.assertEqual(hashlib.sha256(self.active.read_bytes()).hexdigest(), self.approval['target'])
        self.assertFalse(self.staged.exists())
        source = self.root / 'source.key'
        source.write_text('fixture-source-key\n')
        source.chmod(0o600)
        result = subprocess.run([ADMIN, 'reprotect-columnfile', '--database', str(self.active), '--confirmed-scope',
                                 str(self.active), '--source-key-file', str(source), '--target-key-file', str(source),
                                 '--target-profile', 'aes-256-gcm', '--dry-run'], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'persisted encrypted readback failed')

    def test_owner_abort_keeps_source_and_candidate(self):
        original = self.active.read_bytes()
        job = self.prepared()
        self.accepted('--abort', job)
        self.assertEqual(self.accepted('--status')['state'], 'aborted')
        self.accepted('--abort', job)
        self.assertEqual(self.active.read_bytes(), original)
        self.assertTrue(self.staged.exists())
        self.assertEqual(self.map_bind().returncode, 0)

    def test_owner_requires_explicit_reapproval_after_publication(self):
        self.initialized()
        result = self.owner('--prepare')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.owner('--status').returncode, 2)
        self.assertEqual(self.owner('--prepare').returncode, 2)
        self.approval['catalog'] = self.map_current()
        self.write_approval()
        self.assertEqual(self.accepted('--status')['state'], 'prepared')

    def test_owner_wrong_scope_key_and_job_fail_closed(self):
        job = self.prepared()
        self.assertEqual(self.owner('--complete', '00' * 32).returncode, 1)
        self.key.write_text('78' * 32)
        self.assertEqual(self.owner('--complete', job).returncode, 1)
        self.key.write_text('6b' * 32)
        self.approval['organization'] = 'aa' * 16
        self.write_approval()
        self.assertEqual(self.owner('--status').returncode, 1)
        self.assertEqual(self.map_bind().returncode, 1)

    def test_owner_manifest_duplicate_unknown_and_missing_fields(self):
        original = self.approval_file.read_text()
        invalid = ('[]', '{}', original[:-1] + ',"schema":1}', original[:-1] + ',"unknown":1}',
                   original[:-1] + ',"\\u0073chema":1}', original + 'junk', original + '\x00',
                   '/* approval */' + original, original[:-1] + ',}')
        for body in invalid:
            self.approval_file.write_text(body)
            self.assertEqual(self.owner('--init').returncode, 1)
        self.assertEqual(self.command('shuffle-read', 'view', self.current(), self.map_current()).returncode, 1)

    def test_owner_manifest_typed_slot_and_anchor_bounds(self):
        original = copy.deepcopy(self.approval)
        for field, value in (('schema', True), ('schema', 1.0), ('slots', []), ('slots', {}),
                             ('registry', '00' * 73), ('catalog', '0' * 79), ('source', 'G' * 64),
                             ('deployment', 'AA' * 16)):
            self.approval = dict(original, **{field: value})
            self.write_approval()
            self.assertNotEqual(self.owner('--init').returncode, 0)
        for row in (True, 1.0, '1', 2**63):
            self.approval = copy.deepcopy(original)
            self.approval['slots'][0] = ['first', 'data', row, 'value']
            self.write_approval()
            self.assertEqual(self.owner('--init').returncode, 1)
        for slot in (['first', 'data', 1], ['first', 'data', 1, 'value', 'extra'],
                     ['first\x00hidden', 'data', 1, 'value'], ['first', 'data', 1, {}]):
            self.approval = dict(original, slots=[slot])
            self.write_approval()
            self.assertEqual(self.owner('--init').returncode, 1)
        for slots in ([self.target_slots[0]] * 2,
                      [(f'record{i}', 'data', i, 'value') for i in range(4097)]):
            self.approval = dict(original, slots=slots)
            self.write_approval()
            self.assertEqual(self.owner('--init').returncode, 1)

    def test_owner_private_approval_key_links_and_fifos(self):
        for path in (self.approval_file, self.key):
            path.chmod(0o644)
            self.assertEqual(self.owner('--init').returncode, 1)
            path.chmod(0o600)
            alias = self.root / 'alias'
            alias.symlink_to(path)
            self.assertEqual(self.owner('--init', **({'approval': alias} if path == self.approval_file else {'key': alias})).returncode, 1)
            alias.unlink()
            os.link(path, alias)
            self.assertEqual(self.owner('--init').returncode, 1)
            alias.unlink()
        fifo = self.root / 'fifo'
        os.mkfifo(fifo, 0o600)
        self.assertEqual(self.owner('--init', approval=fifo).returncode, 1)
        self.assertEqual(self.owner('--init', key=fifo).returncode, 1)
        self.root.chmod(0o755)
        self.assertEqual(self.owner('--init').returncode, 1)
        self.root.chmod(0o700)

    def test_owner_argument_and_confirmation_contract(self):
        for action in ((), ('--unknown',), ('--init', '--prepare'), ('--complete',), ('--abort', 'not-hex')):
            self.assertEqual(self.owner(*action).returncode, 1)
        self.assertEqual(self.owner('--init', confirmation=self.root).returncode, 1)
        self.assertEqual(self.owner('--init', extra=('--approval', str(self.approval_file))).returncode, 1)
        self.assertEqual(subprocess.run([ADMIN, 'context-shuffle', '--help'], capture_output=True).returncode, 0)
        self.assertEqual(subprocess.run([ADMIN, '--help'], capture_output=True).returncode, 0)

    def test_owner_control_files_and_staging_outside_export(self):
        for field in ('manager', 'staged'):
            original = self.approval[field]
            self.approval[field] = str(self.active.parent / Path(original).name)
            self.write_approval()
            self.assertEqual(self.owner('--init').returncode, 1)
            self.approval[field] = original
        self.write_approval()
        inside = self.active.parent / 'approval.json'
        shutil.copyfile(self.approval_file, inside)
        inside.chmod(0o600)
        self.assertEqual(self.owner('--init', approval=inside).returncode, 1)
        key = self.active.parent / 'registry.key'
        shutil.copyfile(self.key, key)
        key.chmod(0o600)
        self.assertEqual(self.owner('--init', key=key).returncode, 1)

    def test_owner_complete_inventory_rejects_partial_map(self):
        self.assertEqual(self.map_store(self.original_slots[:2]).returncode, 0)
        self.approval['catalog'] = self.map_current()
        self.approval['slots'] = self.target_slots[:2]
        self.write_approval()
        self.initialized()
        before = self.map_current()
        self.assertEqual(self.owner('--prepare').returncode, 1)
        self.assertEqual(self.map_current(), before)

    def test_owner_wrong_permutation_rejected_even_with_valid_digest(self):
        self.initialized()
        self.approval['slots'] = self.original_slots
        self.write_approval()
        self.assertEqual(self.owner('--prepare').returncode, 1)
        self.assertEqual(self.map_bind().returncode, 0)

    def test_owner_rejects_altered_cells_salts_tags_and_roworder(self):
        self.initialized()
        original = self.staged.read_bytes()
        for table, field, expression in (('data', 'value', "'modified'"), ('data', 'salt', "'modified'"),
                                          ('data', 'rowOrder', "'modified'"), ('data', 'MAC', "'modified'"),
                                          ('meta', 'attributeData', "'modified'"), ('data', 'value', 'NULL'),
                                          ('data', 'value', 'cast(value as blob)'),
                                          ('data', 'value', 'hex(zeroblob(600000))')):
            with closing(sqlite3.connect(self.staged)) as db, db:
                db.execute(f'update {table} set {field}={expression} where id=1')
            self.pin_target()
            self.assertEqual(self.owner('--prepare').returncode, 1)
            self.staged.write_bytes(original)

    def test_owner_rejects_extra_missing_rows_and_schema_objects(self):
        self.initialized()
        original = self.staged.read_bytes()
        for sql in ("delete from meta where id=1", "insert into data select 3,userId,orgId,salt,value,rowOrder,MAC,sign,MACProtected,signProtected,otphDKey from data where id=1",
                    "create table extra(value text)", "create trigger extra after update on data begin select 1; end",
                    "create index extra on data(value)", "alter table meta add column extra text"):
            with closing(sqlite3.connect(self.staged)) as db, db:
                db.execute(sql)
            self.pin_target()
            self.assertEqual(self.owner('--prepare').returncode, 1)
            self.staged.write_bytes(original)

    def test_owner_receipt_must_match_entire_approval(self):
        self.prepared()
        original = copy.deepcopy(self.approval)
        for field, value in (('source', '00' * 32), ('target', '00' * 32), ('active', str(self.root / 'wrong.sqlite')),
                             ('slots', [self.target_slots[0]] * 4), ('slots', self.original_slots)):
            self.approval = dict(original, **{field: value})
            self.write_approval()
            self.assertEqual(self.owner('--status').returncode, 1)
        self.assertEqual(self.map_bind().returncode, 1)

    def test_owner_interrupted_install_rolls_forward_without_candidate(self):
        job = self.prepared()
        result = self.command('shuffle-recover', 'view', job, 1, self.current(), self.map_current(),
                              env={'CDSE_CONTEXT_OFFLINE_CRASH': 'after-rename'})
        self.assertEqual(result.returncode, 86)
        self.assertFalse(self.staged.exists())
        self.assertEqual(self.owner('--abort', job).returncode, 1)
        self.accepted('--complete', job)
        self.assertEqual(self.map_bind().returncode, 0)

    def test_owner_revocation_fails_before_install_but_allows_source_abort(self):
        original = self.active.read_bytes()
        job = self.prepared()
        self.assertEqual(self.command('revoke', 'second', self.current()).returncode, 0)
        self.assertEqual(self.owner('--complete', job).returncode, 2)
        self.approval['registry'] = self.current()
        self.write_approval()
        self.assertEqual(self.owner('--complete', job).returncode, 1)
        self.assertEqual(self.active.read_bytes(), original)
        self.accepted('--abort', job)
        self.assertEqual(self.map_bind().returncode, 1)

    def test_owner_bounds_corrupt_authority_and_no_automatic_reset(self):
        self.approval_file.write_bytes(b' ' * (1024 * 1024 + 1))
        self.assertEqual(self.owner('--init').returncode, 1)
        self.write_approval()
        self.key.write_text('6b' * 32 + '\n\n')
        self.assertEqual(self.owner('--init').returncode, 1)
        self.key.write_text('6b' * 32)
        self.initialized()
        with closing(sqlite3.connect(self.authority / 'registry.sqlite')) as db, db:
            db.execute('delete from context_map_head')
        self.assertEqual(self.owner('--init').returncode, 1)
        self.assertEqual(self.owner('--prepare').returncode, 1)

    def test_owner_unsafe_candidate_and_wrong_pins_leave_map_usable(self):
        self.initialized()
        self.staged.chmod(0o644)
        self.assertEqual(self.owner('--prepare').returncode, 1)
        self.staged.chmod(0o600)
        sidecar = Path(str(self.staged) + '-wal')
        sidecar.touch()
        self.assertEqual(self.owner('--prepare').returncode, 1)
        sidecar.unlink()
        self.approval['target'] = '00' * 32
        self.write_approval()
        self.assertEqual(self.owner('--prepare').returncode, 1)
        self.assertEqual(self.map_bind().returncode, 0)


for _name in vars(manager_tests.ManagerTests):
    if _name.startswith('test_'):
        setattr(OwnerTests, _name, None)


class CopyOwnerTests(manager_tests.CopyProvisionTests):
    def setUp(self):
        manager_tests.ManagerTests.setUp(self)
        self.copy_setup()
        self.export = self.root / 'export'
        self.custody = self.root / 'custody'
        self.witness = self.root / 'witness'
        for path in (self.export, self.custody, self.witness):
            path.mkdir(mode=0o700)
        self.plan = self.custody / 'allocation.plan'
        self.key = self.root / 'registry.key'
        self.witness_key = self.root / 'witness.key'
        for path, value in ((self.key, b'k'), (self.witness_key, b'w')):
            path.write_text((value * 32).hex() + '\n')
            path.chmod(0o600)
        result = self.command('witness-init', self.current(), self.map_current(), directory=self.witness)
        self.assertEqual(result.returncode, 0)
        self.retained = result.stdout.decode().strip()
        self.approval_file = self.root / 'copy-approval.json'
        self.approval = dict(schema=1, manager=str(self.authority), deployment=self.anchor.deployment,
                             organization=self.anchor.organization, map='view', registry=self.current(),
                             catalog=self.map_current(), witness=str(self.witness), export=str(self.export),
                             plan=str(self.plan), lookups=self.lookups)
        self.digest = None
        self.write_copy_approval()

    def write_copy_approval(self):
        self.approval_file.write_text(json.dumps(self.approval))
        self.approval_file.chmod(0o600)

    def copy_owner(self, action, *, digest=None, token=None, extra=(), preexec_fn=None):
        args = [ADMIN, 'context-copy-plan', '--approval', str(self.approval_file),
                '--confirmed-offline', str(self.approval_file), '--registry-key-file', str(self.key),
                '--witness-directory', str(self.witness), '--witness-key-file', str(self.witness_key),
                '--retained-witness-token', token or self.retained, action]
        if action != '--prepare' and (digest or self.digest):
            args.extend(['--plan-digest', digest or self.digest])
        result = subprocess.run([*args, *extra], capture_output=True, timeout=30, preexec_fn=preexec_fn)
        for secret in (str(self.authority), str(self.plan), str(self.approval_file), str(self.export),
                       str(self.witness), (b'k' * 32).hex(), (b'w' * 32).hex()):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        if result.returncode:
            self.assertEqual(result.stdout, b'')
        return result

    def copy_accepted(self, action, **options):
        result = self.copy_owner(action, **options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split('=', 1) for line in result.stdout.decode().splitlines())

    def prepare_copy(self):
        before = self.current(), self.map_current()
        data = self.copy_accepted('--prepare')
        self.digest = data['plan-digest']
        self.assertEqual(self.digest, hashlib.sha256(self.plan.read_bytes()).hexdigest())
        self.assertEqual((self.current(), self.map_current()), before)
        self.assertEqual(self.plan.stat().st_mode & 0o7777, 0o600)
        return data

    def copy_web_entry(self):
        pins = {'approval.digest': hashlib.sha256(self.approval_file.read_bytes()).hexdigest(),
                'w0.token': self.retained}
        if self.digest:
            pins['plan.digest'] = self.digest
        for name, value in pins.items():
            path = self.root / name
            path.write_text(value + '\n')
            path.chmod(0o600)
        entry = dict(deployment=self.anchor.deployment, organization=self.anchor.organization,
                     registryDirectory=self.authority.name, registryKey=self.key.name,
                     witnessDirectory=self.witness.name, witnessKey=self.witness_key.name,
                     exportDirectory=self.export.name, custodyDirectory=self.custody.name,
                     planFile=self.plan.name, approvalFile=self.approval_file.name,
                     approvalDigestFile='approval.digest', planDigestFile='plan.digest', witnessTokenFile='w0.token')
        return entry, pins

    def prepare_install_catalog(self):
        for action in ('shuffle-init', 'shuffle-pair-init'):
            self.assertEqual(self.command(action, self.current(), self.map_current()).returncode, 0)
            result = self.command('witness-advance', self.current(), self.map_current(), self.retained,
                                  directory=self.witness)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.retained = result.stdout.decode().strip()
        self.approval['catalog'] = self.map_current()
        self.write_copy_approval()

    def test_web_admin_install_initialization(self):
        self.prepare_install_catalog()
        entry, pins = self.copy_web_entry()
        del entry['planDigestFile']
        catalog = {'copyInstallInitializations': {'allocation': entry}}
        target = '/api/copy-plan/init-install-target'
        initialize = '/api/copy-plan/init-install'
        selection = dict(copyPlan='allocation')
        before = self.map_current()
        witness = self.witness / 'witness.sqlite'
        snapshot = witness.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyInstallInitializations'], ['allocation'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['approvalDigest'], pins['approval.digest'])
            self.assertEqual(review['catalog'], before)
            self.assertEqual(review['planFile'], 'custody/allocation.plan')
            approval = dict(selection, confirmedOffline=True, confirmedInitialization=True,
                            approvalId=review['approvalId'])
            post(initialize, approval, 403, Origin='http://other-host.example')
            post(initialize, approval | {'confirmedInitialization': False}, 400)
            post(initialize, approval | {'confirmedOffline': False}, 400)
            post(initialize, approval | {'catalog': before}, 400)
            token = self.root / 'w0.token'
            token.write_text('0' * 80)
            post(initialize, approval, 409)
            stale = post(target, selection)
            post(initialize, approval | {'approvalId': stale['approvalId']}, 422)
            token.write_text(self.retained)
            self.plan.symlink_to('missing')
            post(initialize, approval, 409)
            self.plan.unlink()
            self.assertEqual(self.map_current(), before)
            result = post(initialize, approval)
            self.assertEqual(result, dict(state='install-initialized', catalog=self.map_current(),
                                          witnessState='advance-required'))
            self.assertNotEqual(self.map_current(), before)
            post(initialize, approval, 422)
            self.assertEqual(self.map_current(), result['catalog'])
            self.assertEqual(witness.read_bytes(), snapshot)
            self.assertFalse(self.plan.exists())
            self.assertEqual(self.copy_owner('--prepare').returncode, 2)

    def test_web_admin_copy_preparation(self):
        entry, pins = self.copy_web_entry()
        del entry['planDigestFile']
        selection = dict(copyPlan='allocation')
        target = '/api/copy-plan/preparation-target'
        prepare = '/api/copy-plan/prepare'
        before = self.copy_snapshot(), self.map_current(), (self.witness / 'witness.sqlite').read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'copyPlanPreparations': {'allocation': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPlanPreparations'], ['allocation'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['planFile'], 'custody/allocation.plan')
            self.assertEqual(review['approvalDigest'], pins['approval.digest'])
            approval = dict(selection, confirmedOffline=True, confirmedPreparation=True,
                            approvalId=review['approvalId'])
            post(prepare, approval, 403, Origin='http://other-host.example')
            post(prepare, approval | {'confirmedPreparation': False}, 400)
            post(prepare, approval | {'confirmedOffline': False}, 400)
            post(prepare, approval | {'planFile': 'other'}, 400)
            (self.root / 'w0.token').write_text('0'*80)
            post(prepare, approval, 409)
            (self.root / 'w0.token').write_text(self.retained)
            self.plan.symlink_to('missing')
            post(prepare, approval, 409)
            self.plan.unlink()
            self.assertFalse(self.plan.exists())
            result = post(prepare, approval)
            post(prepare, approval, 409)
            self.assertEqual(self.plan.stat().st_mode & 0o7777, 0o600)
            self.digest = hashlib.sha256(self.plan.read_bytes()).hexdigest()
            cli = self.copy_accepted('--status')
            self.assertEqual(result, dict(state='prepared', witnessState='current', planDigest=self.digest,
                                          registry=cli['registry'], catalog=cli['catalog']))
            self.assertEqual(cli['state'], 'ready')
            self.assertEqual((self.copy_snapshot(), self.map_current(),
                              (self.witness / 'witness.sqlite').read_bytes()), before)

    def test_web_admin_copy_advance(self):
        prepared = self.prepare_copy()
        entry, _ = self.copy_web_entry()
        approved = self.root / 'registry.token'
        approved.write_text(prepared['registry'] + '\n')
        approved.chmod(0o600)
        entry['approvedRegistryFile'] = approved.name
        selection = dict(copyPlan='allocation')
        target = '/api/copy-plan/advance-target'
        advance = '/api/copy-plan/advance'
        witness = self.witness / 'witness.sqlite'
        before = witness.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'copyPlanAdvances': {'allocation': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPlanAdvances'], ['allocation'])
            post(target, selection, 409)
            self.copy_accepted('--commit')
            approved.write_text(self.approval['registry'])
            post(target, selection, 409)
            approved.write_text(prepared['registry'])
            review = post(target, selection)
            self.assertEqual(review['approvedRegistry'], prepared['registry'])
            self.assertEqual(review['witnessState'], 'advance-required')
            approval = dict(selection, confirmedOffline=True, confirmedAdvance=True, approvalId=review['approvalId'])
            post(advance, approval, 401, Authorization='Bearer invalid')
            post(advance, approval, 403, Origin='http://other-host.example')
            post(advance, approval | {'confirmedOffline': False}, 400)
            post(advance, approval | {'confirmedAdvance': False}, 400)
            post(advance, approval | {'approvedRegistry': prepared['registry']}, 400)
            approved.write_text('0'*146)
            post(advance, approval, 409)
            approved.write_text(prepared['registry'])
            self.assertEqual(witness.read_bytes(), before)
            result = post(advance, approval)
            self.assertEqual(result['state'], 'witness-advanced')
            self.assertEqual(result['witnessState'], 'current')
            self.assertEqual(result['registry'], prepared['registry'])
            self.assertEqual(result['planDigest'], self.digest)
            self.assertEqual(result['catalog'], prepared['catalog'])
            after = witness.read_bytes()
            self.assertNotEqual(after, before)
            post(advance, approval, 409)
            retry = post(target, selection)
            self.assertEqual(retry['witnessState'], 'already-advanced')
            repeated = post(advance, approval | {'approvalId': retry['approvalId']})
            self.assertEqual(repeated, result | {'witnessState': 'already-advanced'})
            cli = self.copy_accepted('--advance-witness', extra=('--approved-registry', prepared['registry']))
            self.assertEqual(result['witnessToken'], cli['witness-token'])
            self.assertEqual(witness.read_bytes(), after)
            self.assertEqual(self.current(), prepared['registry'])

    def test_web_admin_copy_commit(self):
        prepared = self.prepare_copy()
        entry, pins = self.copy_web_entry()
        selection = dict(copyPlan='allocation')
        target = '/api/copy-plan/commit-target'
        commit = '/api/copy-plan/commit'
        witness = self.witness / 'witness.sqlite'
        before = self.copy_snapshot(), self.map_current(), witness.read_bytes(), self.plan.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'copyPlanCommits': {'allocation': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPlanCommits'], ['allocation'])
            review = post(target, selection)
            self.assertEqual(review['state'], 'ready')
            self.assertEqual(review['registry'], prepared['registry'])
            self.assertEqual(review['planDigest'], self.digest)
            approval = dict(selection, confirmedOffline=True, confirmedCommit=True, approvalId=review['approvalId'])
            post(commit, approval, 401, Authorization='Bearer invalid')
            post(commit, approval, 403, Origin='http://other-host.example')
            post(commit, approval | {'confirmedCommit': False}, 400)
            post(commit, approval | {'confirmedOffline': False}, 400)
            post(commit, approval | {'registry': prepared['registry']}, 400)
            post(commit, approval | {'approvalId': 'stale'}, 409)
            (self.root / 'plan.digest').write_text('0'*64)
            post(commit, approval, 400)
            (self.root / 'plan.digest').write_text(pins['plan.digest'])
            self.assertEqual((self.copy_snapshot(), self.map_current(), witness.read_bytes(),
                              self.plan.read_bytes()), before)
            result = post(commit, approval)
            self.assertEqual(result, dict(state='committed', witnessState='advance-required',
                                          registry=prepared['registry'], catalog=prepared['catalog'],
                                          planDigest=self.digest))
            self.assertEqual(self.current(), prepared['registry'])
            self.assertEqual((self.map_current(), witness.read_bytes(), self.plan.read_bytes()), before[1:])
            post(commit, approval, 409)
            retry = post(target, selection)
            self.assertEqual(retry['state'], 'committed')
            self.assertEqual(post(commit, approval | {'approvalId': retry['approvalId']}), result)
            self.assertEqual(self.current(), prepared['registry'])
            self.assertEqual(witness.read_bytes(), before[2])

    def test_web_admin_copy_status(self):
        self.prepare_copy()
        entry, pins = self.copy_web_entry()
        route = '/api/copy-plan/status'
        query = dict(copyPlan='allocation', confirmedOffline=True)
        with serve_web_admin(self, self.root, ADMIN, {'copyPlans': {'allocation': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPlans'], ['allocation'])
            post(route, query, 401, Authorization='Bearer invalid')
            post(route, query, 403, Origin='http://other-host.example')
            post(route, query | {'confirmedOffline': False}, 400)
            post(route, query | {'copyPlan': 'unknown'}, 400)
            post(route, query | {'action': '--commit'}, 400)
            post(route, query | {'planFile': 'other'}, 400)
            for name in ('approval.digest', 'plan.digest'):
                (self.root / name).write_text('0' * 64)
                post(route, query, 400)
                (self.root / name).write_text(pins[name])
            self.plan.chmod(0o644)
            post(route, query, 400)
            self.plan.chmod(0o600)
            self.approval['plan'] = str(self.root.parent / 'outside.plan')
            self.write_copy_approval()
            (self.root / 'approval.digest').write_text(hashlib.sha256(self.approval_file.read_bytes()).hexdigest())
            post(route, query, 400)
            self.approval['plan'] = str(self.plan)
            self.write_copy_approval()
            (self.root / 'approval.digest').write_text(pins['approval.digest'])
            for state, witness in [('ready', 'current'), ('committed', 'advance-required'),
                                   ('committed', 'already-advanced')]:
                if witness == 'advance-required':
                    committed = self.copy_accepted('--commit')
                elif witness == 'already-advanced':
                    self.copy_accepted('--advance-witness', extra=('--approved-registry', committed['registry']))
                before = self.copy_snapshot(), self.map_current(), (self.witness / 'witness.sqlite').read_bytes()
                plan = self.plan.read_bytes()
                cli = self.copy_accepted('--status')
                result = post(route, query)
                self.assertEqual(result, dict(state=state, witnessState=witness, planDigest=cli['plan-digest'],
                                              registry=cli['registry'], catalog=cli['catalog']))
                self.assertEqual(self.plan.read_bytes(), plan)
                self.assertEqual((self.copy_snapshot(), self.map_current(),
                                  (self.witness / 'witness.sqlite').read_bytes()), before)

    def test_copy_command_prepare_status_commit_and_explicit_witness_advance(self):
        prepared = self.prepare_copy()
        witness_bytes = (self.witness / 'witness.sqlite').read_bytes()
        self.assertEqual(self.copy_accepted('--status')['state'], 'ready')
        committed = self.copy_accepted('--commit')
        self.assertEqual(committed['registry'], prepared['registry'])
        self.assertEqual(committed['witness-state'], 'advance-required')
        self.assertEqual((self.witness / 'witness.sqlite').read_bytes(), witness_bytes)
        before = self.copy_snapshot()
        for action in ('--status', '--commit'):
            self.assertEqual(self.copy_accepted(action)['state'], 'committed')
            self.assertEqual(self.copy_snapshot(), before)
        self.assertEqual(self.map_current(), self.approval['catalog'])
        advanced = self.copy_accepted('--advance-witness', extra=('--approved-registry', committed['registry']))
        self.assertEqual(advanced['state'], 'witness-advanced')
        self.assertIn('witness-token', advanced)
        witness_bytes = (self.witness / 'witness.sqlite').read_bytes()
        for retained in (self.retained, advanced['witness-token']):
            self.copy_accepted('--advance-witness', token=retained, extra=('--approved-registry', committed['registry']))
            self.assertEqual((self.witness / 'witness.sqlite').read_bytes(), witness_bytes)

    def test_copy_prepare_never_overwrites_even_after_lost_acknowledgement(self):
        self.prepare_copy()
        plan = self.plan.read_bytes()
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)
        self.assertEqual(self.plan.read_bytes(), plan)
        self.digest = hashlib.sha256(plan).hexdigest()  # Independently review/retain after a lost prepare acknowledgement.
        self.copy_accepted('--commit')

    def test_copy_missing_receipt_never_allocates_or_recreates(self):
        before = self.copy_snapshot()
        for action in ('--status', '--commit'):
            self.assertEqual(self.copy_owner(action, digest='00' * 32).returncode, 1)
            self.assertFalse(self.plan.exists())
            self.assertEqual(self.copy_snapshot(), before)

    def test_copy_partial_write_retains_private_file_and_no_ids(self):
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (128, 128))

        before = self.copy_snapshot()
        result = self.copy_owner('--prepare', preexec_fn=limit_file_size)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.plan.stat().st_size, 128)
        self.assertEqual(self.plan.stat().st_mode & 0o7777, 0o600)
        retained = self.plan.read_bytes()
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)
        self.assertEqual(self.plan.read_bytes(), retained)
        self.assertEqual(self.copy_owner('--commit', digest=hashlib.sha256(retained).hexdigest()).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)

    def test_copy_tampered_or_substituted_plan_digest_cannot_commit(self):
        self.prepare_copy()
        before = self.copy_snapshot()
        self.assertEqual(self.copy_owner('--commit', digest='00' * 32).returncode, 1)
        plan = bytearray(self.plan.read_bytes())
        plan[-1] ^= 1
        self.plan.write_bytes(plan)
        self.assertEqual(self.copy_owner('--commit', digest=hashlib.sha256(plan).hexdigest()).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)

    def test_copy_request_match_rejects_changed_source_and_lookup_order(self):
        self.assertEqual(self.map_store(self.source_slots, name='alias').returncode, 0)
        advanced = self.command('witness-advance', self.current(), self.map_current(), self.retained, directory=self.witness)
        self.assertEqual(advanced.returncode, 0)
        self.retained = advanced.stdout.decode().strip()
        self.approval['catalog'] = self.map_current()
        self.write_copy_approval()
        self.prepare_copy()
        for key, value in (('map', 'alias'), ('lookups', list(reversed(self.lookups))),
                           ('lookups', self.lookups[:-1]), ('lookups', ['different', *self.lookups[1:]])):
            with self.subTest(key=key, value=value):
                old = self.approval[key]
                self.approval[key] = value
                self.write_copy_approval()
                self.assertEqual(self.copy_owner('--commit').returncode, 1)
                self.approval[key] = old
        self.write_copy_approval()
        self.copy_accepted('--commit')

    def test_copy_advance_requires_committed_plan_and_exact_separate_pin(self):
        prepared = self.prepare_copy()
        self.assertEqual(self.copy_owner('--advance-witness').returncode, 1)
        self.assertEqual(self.copy_owner('--advance-witness', extra=('--approved-registry', prepared['registry'])).returncode, 1)
        self.copy_accepted('--commit')
        witness_bytes = (self.witness / 'witness.sqlite').read_bytes()
        self.assertEqual(self.copy_owner('--advance-witness', extra=('--approved-registry', self.approval['registry'])).returncode, 1)
        self.assertEqual((self.witness / 'witness.sqlite').read_bytes(), witness_bytes)

    def test_copy_unsafe_receipt_types_modes_and_links_fail_closed(self):
        self.prepare_copy()
        content = self.plan.read_bytes()
        for kind in ('public', 'symlink', 'hardlink', 'fifo', 'directory'):
            with self.subTest(kind=kind):
                self.plan.unlink()
                other = self.custody / 'other'
                if other.exists():
                    other.unlink()
                if kind == 'public':
                    self.plan.write_bytes(content)
                    self.plan.chmod(0o644)
                elif kind in ('symlink', 'hardlink'):
                    other.write_bytes(content)
                    other.chmod(0o600)
                    if kind == 'symlink':
                        self.plan.symlink_to(other)
                    else:
                        os.link(other, self.plan)
                elif kind == 'fifo':
                    os.mkfifo(self.plan, 0o600)
                else:
                    self.plan.mkdir(mode=0o700)
                self.assertEqual(self.copy_owner('--commit').returncode, 1)
                if kind == 'directory':
                    self.plan.rmdir()
                    self.plan.touch(mode=0o600)
        self.assertEqual(self.current(), self.approval['registry'])

    def test_copy_prepare_refuses_existing_unsafe_receipt_names(self):
        for kind in ('file', 'symlink', 'fifo', 'directory'):
            with self.subTest(kind=kind):
                if kind == 'file':
                    self.plan.write_bytes(b'retained owner evidence')
                elif kind == 'symlink':
                    self.plan.symlink_to(self.key)
                elif kind == 'fifo':
                    os.mkfifo(self.plan, 0o600)
                else:
                    self.plan.mkdir(mode=0o700)
                self.assertEqual(self.copy_owner('--prepare').returncode, 1)
                if kind == 'directory':
                    self.plan.rmdir()
                else:
                    self.plan.unlink()
        self.assertEqual(self.current(), self.approval['registry'])

    def test_copy_receipt_and_authority_directories_must_be_disjoint(self):
        for directory in (self.authority, self.witness, self.export):
            self.approval['plan'] = str(directory / 'allocation.plan')
            self.write_copy_approval()
            self.assertEqual(self.copy_owner('--prepare').returncode, 1)
            self.assertFalse((directory / 'allocation.plan').exists())
        self.approval['plan'] = str(self.plan)
        for directory in (self.authority, self.witness, self.custody):
            self.approval['export'] = str(directory)
            self.write_copy_approval()
            self.assertEqual(self.copy_owner('--prepare').returncode, 1)

    def test_copy_noncanonical_private_directory_and_key_rules(self):
        self.custody.chmod(0o755)
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)
        self.custody.chmod(0o700)
        self.approval['plan'] = str(self.custody) + '/../custody/allocation.plan'
        self.write_copy_approval()
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)
        self.approval['plan'] = str(self.plan)
        self.write_copy_approval()
        self.key.chmod(0o644)
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)
        self.key.chmod(0o600)
        self.witness_key.write_bytes(self.key.read_bytes())
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)

    def test_copy_strict_schema_and_invalid_lookup_types(self):
        original = copy.deepcopy(self.approval)
        for key, value in (('schema', True), ('schema', 1.0), ('schema', 2), ('lookups', []),
                           ('lookups', [False]), ('lookups', ['same'] * len(self.lookups)),
                           ('lookups', ['invalid lookup']), ('extra', 'unsupported'), ('registry', '00' * 73)):
            self.approval = dict(original, **{key: value})
            self.write_copy_approval()
            self.assertEqual(self.copy_owner('--prepare').returncode, 1)
            self.assertFalse(self.plan.exists())
        self.approval = original
        self.write_copy_approval()
        text = self.approval_file.read_text()
        self.approval_file.write_text(text[:-1] + ',"schema":1}')
        self.assertEqual(self.copy_owner('--prepare').returncode, 1)

    def test_copy_strict_options_require_independent_approvals(self):
        for action, extra in (('--prepare', ('--prepare',)), ('--prepare', ('--plan-digest', '00' * 32)),
                              ('--prepare', ('--approved-registry', self.approval['registry'])),
                              ('--prepare', ('--unknown', 'value')), ('--status', ())):
            self.assertEqual(self.copy_owner(action, extra=extra).returncode, 1)
        self.assertEqual(self.copy_owner('--prepare', token='00' * 40).returncode, 1)

    def test_copy_stale_registry_or_catalog_refuses_without_publication(self):
        self.prepare_copy()
        self.assertEqual(self.command('revoke', 'first', self.current()).returncode, 0)
        self.assertEqual(self.copy_owner('--commit').returncode, 2)
        self.assertFalse(any(e['lookup'].startswith('copy/') for e in self.copy_snapshot()['entries']))

    def test_copy_committed_receipt_expires_after_catalog_publication(self):
        self.prepare_copy()
        self.copy_accepted('--commit')
        slots = [(lookup, *source[1:]) for lookup, source in zip(self.lookups, self.ordered)]
        self.assertEqual(self.map_store(slots, name='copy', resource=self.lookups[0]).returncode, 0)
        self.assertEqual(self.copy_owner('--status').returncode, 2)
        self.assertEqual(self.copy_owner('--commit').returncode, 2)

    def test_copy_missing_authority_is_never_reinitialized(self):
        self.prepare_copy()
        database = self.witness / 'witness.sqlite'
        database.rename(self.witness / 'retained.sqlite')
        self.assertEqual(self.copy_owner('--commit').returncode, 1)
        self.assertFalse(database.exists())

    def test_copy_retained_witness_rejects_replayed_checkpoint(self):
        prepared = self.prepare_copy()
        old = (self.witness / 'witness.sqlite').read_bytes()
        self.copy_accepted('--commit')
        advanced = self.copy_accepted('--advance-witness', extra=('--approved-registry', prepared['registry']))
        (self.witness / 'witness.sqlite').write_bytes(old)
        self.assertEqual(self.copy_owner('--commit', token=advanced['witness-token']).returncode, 2)

    def test_copy_help_names_offline_boundaries(self):
        result = subprocess.run([ADMIN, 'context-copy-plan', '--help'], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'no V2 writes', result.stdout)
        self.assertIn(b'--prepare-install', result.stdout)

    def check_installed_copy_crash_recovery(self, point):
        self.prepare_copy()
        result = self.command('copy-plan-guard', self.plan, self.digest, self.approval['registry'],
                              self.approval['catalog'], self.witness, self.retained,
                              env={'CDSE_CONTEXT_MANAGER_CRASH': point})
        self.assertEqual(result.returncode, 86)
        self.assertEqual(self.copy_accepted('--status')['state'], 'committed' if point == 'after-commit' else 'ready')
        self.copy_accepted('--commit')
        committed = self.copy_snapshot()
        self.copy_accepted('--commit')
        self.assertEqual(self.copy_snapshot(), committed)


for _name in vars(manager_tests.CopyProvisionTests):
    if _name.startswith('test_'):
        setattr(CopyOwnerTests, _name, None)

for _point in ('after-write', 'after-commit'):
    def _copy_owner_crash(self, point=_point):
        self.check_installed_copy_crash_recovery(point)
    setattr(CopyOwnerTests, 'test_copy_installed_recovery_' + _point.replace('-', '_'), _copy_owner_crash)


class CopyCandidateTests(CopyOwnerTests):
    def setUp(self):
        super().setUp()
        self.profile = 'aes-256-cbc' if self._testMethodName.endswith('_cbc') else 'aes-256-gcm'
        self.source_file = self.export / 'source.sqlite'
        self.candidate_directory = self.root / 'candidates'
        self.candidate_directory.mkdir(mode=0o700)
        self.candidate_file = self.candidate_directory / 'candidate.sqlite'
        self.org_key = self.root / 'org.key'
        self.org_key.write_text('fixture-source-key\n')
        self.org_key.chmod(0o600)
        env = dict(os.environ, CDSE_DEFAULT_ENC_ALG=self.profile)
        result = subprocess.run([PAYLOAD, str(self.source_file), 'registered-column'], capture_output=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 0, 'synthetic legacy ColumnFile creation failed')
        self.source_file.chmod(0o600)
        self.cells = []
        seed = None
        for table, fields in (('data', ('value', 'userId', 'orgId', 'rowOrder')),
                              ('meta', ('attribute', 'attributeData', 'userId', 'orgId'))):
            for row in (1, 2):
                record = None
                for field in fields:
                    if self._testMethodName.endswith('_unknown_field') and table == 'data' and row == 1 and field == 'value':
                        field = 'salt'
                    lookup = f'preflight/{table}/{row}/{field}'
                    self.allocated(lookup=lookup, level=2 if seed is None else (3 if record is None else 4),
                                   parent=(seed or 'first') if record is None else record, table=table, field=field, expected=self.current())
                    seed = seed or lookup
                    record = record or lookup
                    self.cells.append((lookup, table, row, field))
        if self._testMethodName.endswith('_partial_map'):
            self.cells = [cell for cell in self.cells if cell[3] in ('value', 'attribute')]
        elif self._testMethodName.endswith('_missing_row'):
            self.cells = [cell for cell in self.cells if cell[1:3] != ('meta', 2)]
        self.assertEqual(self.map_store(self.cells, name='inventory', resource=seed).returncode, 0)
        self.approval.update(map='inventory', registry=self.current(), catalog=self.map_current(),
                             lookups=[f'candidate/{i}' for i in range(len(self.cells))])
        self.lookups = self.approval['lookups']
        # Establish a fresh synthetic checkpoint AFTER constructing this test's source authority.
        self.witness = self.root / 'preflight-witness'
        self.witness.mkdir(mode=0o700)
        checkpoint = self.command('witness-init', self.current(), self.map_current(), directory=self.witness)
        self.assertEqual(checkpoint.returncode, 0)
        self.retained = checkpoint.stdout.decode().strip()
        self.approval['witness'] = str(self.witness)
        self.write_copy_approval()
        self.prepare_copy()
        self.allocation_approval = copy.deepcopy(self.approval)
        self.approval.update(schema=2, source=str(self.source_file), candidate=str(self.candidate_file), profile=self.profile)
        self.clone_and_pin()

    def clone_and_pin(self):
        shutil.copyfile(self.source_file, self.candidate_file)
        self.candidate_file.chmod(0o600)
        self.pin_candidates()

    def pin_candidates(self):
        self.approval.update(sourceDigest=hashlib.sha256(self.source_file.read_bytes()).hexdigest(),
                             candidateDigest=hashlib.sha256(self.candidate_file.read_bytes()).hexdigest())
        self.write_copy_approval()

    def candidate(self, **options):
        return self.copy_owner('--check-candidate', extra=('--org-key-file', str(self.org_key)), **options)

    def verified_candidate(self):
        result = self.candidate()
        self.assertEqual(result.returncode, 0, result.stderr)
        for secret in ('fixture-source-key', 'fixture-alpha', 'fixture-beta', str(self.source_file), str(self.candidate_file)):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(data['state'], 'verified-legacy-candidate')
        self.assertEqual(data['publication'], 'disabled')
        self.assertEqual(data['context-authentication'], 'absent')
        return data

    def commit_allocation(self):
        selection = self.approval
        self.approval = self.allocation_approval
        self.write_copy_approval()
        result = self.copy_accepted('--commit')
        self.approval = selection
        self.write_copy_approval()
        return result

    def check_web_candidate(self):
        entry, pins = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name)
        route = '/api/copy-plan/check-candidate'
        query = dict(copyPlan='candidate', confirmedOffline=True)
        with serve_web_admin(self, self.root, ADMIN, {'copyCandidates': {'candidate': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyCandidates'], ['candidate'])
            post(route, query, 401, Authorization='Bearer invalid')
            post(route, query, 403, Origin='http://other-host.example')
            post(route, query | {'confirmedOffline': False}, 400)
            post(route, query | {'candidate': 'other'}, 400)
            post(route, query | {'copyPlan': 'unknown'}, 400)
            (self.root / 'plan.digest').write_text('0'*64)
            post(route, query, 400)
            (self.root / 'plan.digest').write_text(pins['plan.digest'])
            self.org_key.chmod(0o644)
            post(route, query, 400)
            self.org_key.chmod(0o600)
            cli = self.verified_candidate()
            self.assertEqual(post(route, query), dict(state=cli['state'], publication=cli['publication'],
                             inventory=cli['inventory'], contextAuthentication=cli['context-authentication'],
                             planDigest=cli['plan-digest']))
            self.approval['candidate'] = str(self.root.parent / 'outside.sqlite')
            self.write_copy_approval()
            (self.root / 'approval.digest').write_text(hashlib.sha256(self.approval_file.read_bytes()).hexdigest())
            post(route, query, 400)
            self.approval['candidate'] = str(self.candidate_file)
            self.write_copy_approval()

    def test_candidate_complete_ready_preflight_is_read_only(self):
        paths = (self.source_file, self.candidate_file, self.plan,
                 self.authority / 'registry.sqlite', self.witness / 'witness.sqlite')
        before = [path.read_bytes() for path in paths]
        self.check_web_candidate()
        self.assertEqual([path.read_bytes() for path in paths], before)
        self.assertEqual(self.current(), self.approval['registry'])
        self.assertEqual(self.map_current(), self.approval['catalog'])

    def test_candidate_complete_preflight_cbc(self):
        self.check_web_candidate()

    def test_candidate_committed_allocation_still_requires_witness_and_plan(self):
        self.commit_allocation()
        before = self.copy_snapshot()
        self.verified_candidate()
        self.assertEqual(self.copy_snapshot(), before)
        self.assertEqual(self.command('witness-check', self.current(), self.map_current(), directory=self.witness).returncode, 2)
        self.assertEqual(self.candidate(digest='00' * 32).returncode, 1)

    def test_candidate_rejects_partial_map(self):
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_missing_row(self):
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_unknown_field(self):
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_unmapped_rows_even_with_approved_hashes(self):
        with closing(sqlite3.connect(self.source_file)) as db, db:
            db.execute("insert into data select 3,userId,orgId,salt,value,'3',MAC,sign,MACProtected,signProtected,otphDKey from data where id=1")
        self.clone_and_pin()
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_cryptographic_tampering_even_in_equal_copies(self):
        for value in ('invalid ciphertext', base64.b64encode(b'CDSEHKX2' + b'\0' * 64).decode()):
            with closing(sqlite3.connect(self.source_file)) as db, db:
                db.execute('update data set value=? where id=1', (value,))
            self.clone_and_pin()
            result = self.candidate()
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b'invalid ciphertext', result.stdout + result.stderr)
            self.assertNotIn(b'fixture-source-key', result.stdout + result.stderr)

    def test_candidate_rejects_rehashed_nonidentical_clone(self):
        with closing(sqlite3.connect(self.candidate_file)) as db, db:
            db.execute('update data set id=3 where id=1')
        self.pin_candidates()
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_stale_file_pins(self):
        self.approval['sourceDigest'] = '00' * 32
        self.write_copy_approval()
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_unknown_schema_objects(self):
        with closing(sqlite3.connect(self.source_file)) as db, db:
            db.execute('create table unexpected(value text)')
        self.clone_and_pin()
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_sidecars_public_files_and_links(self):
        self.candidate_file.chmod(0o644)
        self.assertEqual(self.candidate().returncode, 1)
        self.candidate_file.chmod(0o600)
        sidecar = Path(str(self.candidate_file) + '-wal')
        sidecar.touch(mode=0o600)
        self.assertEqual(self.candidate().returncode, 1)
        sidecar.unlink()
        self.candidate_file.unlink()
        self.candidate_file.symlink_to(self.source_file)
        self.assertEqual(self.candidate().returncode, 1)
        self.candidate_file.unlink()
        os.link(self.source_file, self.candidate_file)
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_paths_cannot_alias_export_custody_or_authority(self):
        for directory in (self.export, self.custody, self.authority, self.witness):
            self.approval['candidate'] = str(directory / 'candidate.sqlite')
            self.write_copy_approval()
            self.assertEqual(self.candidate().returncode, 1)
            self.assertFalse((directory / 'candidate.sqlite').exists())

    def test_candidate_rejects_wrong_or_public_org_key(self):
        self.org_key.write_text('wrong-organization-key\n')
        self.assertEqual(self.candidate().returncode, 1)
        self.org_key.write_text('fixture-source-key\n')
        self.org_key.chmod(0o644)
        self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_schema_cannot_authorize_allocation_or_witness_mutations(self):
        before = self.copy_snapshot()
        for action in ('--commit', '--prepare', '--status', '--advance-witness'):
            self.assertEqual(self.copy_owner(action).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)

    def test_candidate_rejects_v2_and_unapproved_profiles(self):
        for profile in ('aes-128-gcm', 'herradura-hske-nla1-aead-256', 'CDSEHKX2', 'unknown'):
            self.approval['profile'] = profile
            self.write_copy_approval()
            self.assertEqual(self.candidate().returncode, 1)

    def test_candidate_rejects_stale_authority(self):
        self.assertEqual(self.command('revoke', self.cells[0][0], self.current()).returncode, 0)
        self.assertEqual(self.candidate().returncode, 2)

    def test_candidate_request_substitution_is_rejected(self):
        self.approval['lookups'] = list(reversed(self.lookups))
        self.write_copy_approval()
        self.assertEqual(self.candidate().returncode, 1)


for _name in vars(CopyOwnerTests):
    if _name.startswith('test_'):
        setattr(CopyCandidateTests, _name, None)


class CopyRegistrationTests(CopyCandidateTests):
    def setUp(self):
        super().setUp()
        self.resources = self.export / 'ResourcesDB'
        fixture_root = Path(__file__).resolve().parents[1] / 'TEST' / 'testDB_opt_cdse'
        for name in ('ResourcesDB', 'RolesDB', 'LogsDB'):
            with closing(sqlite3.connect(fixture_root / name)) as original, \
                    closing(sqlite3.connect(self.export / name)) as target, target:
                for sql, in original.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_meta'"):
                    target.execute(sql)
                if name != 'ResourcesDB':
                    continue
                for field in ('documentIdLookup', 'storageIdLookup', 'orgResourceIdLookup'):
                    target.execute(f'alter table documents add column {field} TEXT')
                for table in ('documents', 'storage', 'users'):
                    columns = [row[1] for row in target.execute(f'pragma table_info({table})')]
                    values = dict.fromkeys(columns, '')
                    values.update(id=1, userId='fixtureUser', orgId='fixtureOrg', orgResourceId='fixtureOrg')
                    if table == 'documents':
                        values.update(columnFile=self.source_file.name, type='file.csv', documentId='fixture-document',
                                      storageId='fixtureStorage', columnId='1', partId='1', totalParts='1')
                        for field in columns:
                            if field.endswith('Lookup'):
                                values[field] = None
                        if self._testMethodName.endswith('_multipart'):
                            values['totalParts'] = '2'
                        if self._testMethodName.endswith('_wrong_filename'):
                            values['columnFile'] = 'other.sqlite'
                            shutil.copyfile(self.source_file, self.export / 'other.sqlite')
                    elif table == 'storage':
                        values.update(storageId='fixtureStorage', type='local', accessPath='/offline-original/')
                        if self._testMethodName.endswith('_remote_storage'):
                            values['type'] = 'remote'
                        if self._testMethodName.endswith('_wrong_storage_org'):
                            values['orgResourceId'] = 'another-org'
                    rows = [values]
                    if table == 'documents' and (self._testMethodName.endswith('_duplicate_filename') or
                                                  self._testMethodName.endswith('_duplicate_selector')):
                        duplicate = dict(values, id=2)
                        if self._testMethodName.endswith('_duplicate_selector'):
                            duplicate['columnFile'] = 'other.sqlite'
                            shutil.copyfile(self.source_file, self.export / 'other.sqlite')
                        rows.append(duplicate)
                    if table == 'storage' and self._testMethodName.endswith('_duplicate_storage'):
                        rows.append(dict(values, id=2))
                    for row in rows:
                        target.execute(f"insert into {table} ({','.join(columns)}) values ({','.join('?' for _ in columns)})",
                                       [row[field] for field in columns])
        self.prepare_registration_inventory()
        self.registration_fixture('bundle')
        with closing(sqlite3.connect(self.resources)) as db:
            db.execute('pragma journal_mode=DELETE')
        self.registration_fixture('registered-lookups')
        self.resources.chmod(0o600)
        self.approval.update(schema=3, resources=str(self.resources), registration=[
            1, 'fixture-document', 'fixtureStorage', 'fixtureOrg', '1'], storageAccessPath='/offline-original/')
        self.pin_resources()

    def prepare_registration_inventory(self):
        pass

    def registration_fixture(self, action):
        result = subprocess.run([PAYLOAD, str(self.export), action], capture_output=True, timeout=30,
                                env=dict(os.environ, CDSE_DEFAULT_ENC_ALG=self.profile))
        self.assertEqual(result.returncode, 0, f'synthetic registration {action} failed')

    def pin_resources(self):
        self.approval['resourcesDigest'] = hashlib.sha256(self.resources.read_bytes()).hexdigest()
        self.write_copy_approval()

    def registration_check(self, **options):
        result = self.copy_owner('--check-registration', extra=('--org-key-file', str(self.org_key)), **options)
        for secret in ('fixture-document', 'fixtureStorage', 'fixtureOrg', 'fixture-source-key', '/offline-original/'):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        return result

    def verified_registration(self):
        result = self.registration_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(data['state'], 'verified-legacy-registration')
        self.assertEqual(data['registration'], 'selected-source-columnfile')
        self.assertEqual(data['resources-digest'], self.approval['resourcesDigest'])
        self.assertEqual(data['publication'], 'disabled')
        self.assertEqual(data['context-authentication'], 'absent')
        return data

    def check_web_registration(self):
        entry, pins = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name)
        route = '/api/copy-plan/check-registration'
        query = dict(copyPlan='registered', confirmedOffline=True)
        with serve_web_admin(self, self.root, ADMIN, {'copyRegistrations': {'registered': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyRegistrations'], ['registered'])
            post(route, query, 401, Authorization='Bearer invalid')
            post(route, query, 403, Origin='http://other-host.example')
            post(route, query | {'confirmedOffline': False}, 400)
            post(route, query | {'resources': 'other'}, 400)
            post('/api/copy-plan/check-candidate', query, 400)
            cli = self.verified_registration()
            self.assertEqual(post(route, query), dict(state=cli['state'], publication=cli['publication'],
                             inventory=cli['inventory'], contextAuthentication=cli['context-authentication'],
                             planDigest=cli['plan-digest'], registration=cli['registration'],
                             resourcesDigest=cli['resources-digest']))
            self.approval['resources'] = str(self.root.parent / 'ResourcesDB')
            self.write_copy_approval()
            pin = self.root / 'approval.digest'
            post(route, query, 400)
            pin.write_text(hashlib.sha256(self.approval_file.read_bytes()).hexdigest())
            post(route, query, 400)
            self.approval['resources'] = str(self.resources)
            self.write_copy_approval()
            pin.write_text(pins['approval.digest'])

    def test_registration_ready_preflight_is_read_only(self):
        paths = (self.resources, self.source_file, self.candidate_file, self.plan,
                 self.authority / 'registry.sqlite', self.witness / 'witness.sqlite')
        before = [path.read_bytes() for path in paths]
        self.check_web_registration()
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_registration_preflight_cbc(self):
        self.check_web_registration()

    def test_registration_committed_preflight_does_not_advance_witness(self):
        self.commit_allocation()
        before = self.copy_snapshot()
        self.verified_registration()
        self.assertEqual(self.copy_snapshot(), before)
        self.assertEqual(self.command('witness-check', self.current(), self.map_current(), directory=self.witness).returncode, 2)

    def test_registration_rejects_wrong_independent_selector(self):
        original = list(self.approval['registration'])
        for index, value in enumerate((2, 'another-document', 'another-storage', 'another-org', '2')):
            self.approval['registration'] = list(original)
            self.approval['registration'][index] = value
            self.write_copy_approval()
            self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_lookup_tampering_despite_reapproved_hash(self):
        original = self.resources.read_bytes()
        for field in ('documentIdLookup', 'storageIdLookup', 'orgResourceIdLookup'):
            self.resources.write_bytes(original)
            with closing(sqlite3.connect(self.resources)) as db, db:
                db.execute(f'update documents set {field}=? where id=1', ('00' * 32,))
            self.pin_resources()
            self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_valid_new_ciphertext_with_old_file_mac(self):
        self.source_file.unlink()
        result = subprocess.run([PAYLOAD, str(self.source_file), 'registered-column'], capture_output=True, timeout=30,
                                env=dict(os.environ, CDSE_DEFAULT_ENC_ALG=self.profile))
        self.assertEqual(result.returncode, 0)
        self.source_file.chmod(0o600)
        self.clone_and_pin()
        registered = self.approval
        self.approval = {key: value for key, value in registered.items() if key not in (
            'resources', 'resourcesDigest', 'registration', 'storageAccessPath')}
        self.approval['schema'] = 2
        self.write_copy_approval()
        self.verified_candidate()  # Full ColumnFile crypto/inventory remains valid.
        self.approval = registered
        self.write_copy_approval()
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_wrong_filename(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_duplicate_filename(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_duplicate_selector(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_multipart(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_remote_storage(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_duplicate_storage(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_wrong_storage_org(self):
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_unapproved_stored_access_path(self):
        self.approval['storageAccessPath'] = '/different-original/'
        self.write_copy_approval()
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_stale_resources_digest(self):
        self.approval['resourcesDigest'] = '00' * 32
        self.write_copy_approval()
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_public_sidecar_and_linked_resources(self):
        self.resources.chmod(0o644)
        self.assertEqual(self.registration_check().returncode, 1)
        self.resources.chmod(0o600)
        sidecar = Path(str(self.resources) + '-wal')
        sidecar.touch(mode=0o600)
        self.assertEqual(self.registration_check().returncode, 1)
        sidecar.unlink()
        retained = self.custody / 'retained-resources'
        self.resources.rename(retained)
        self.resources.symlink_to(retained)
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_unapproved_resources_path(self):
        self.approval['resources'] = str(self.source_file)
        self.write_copy_approval()
        self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_rejects_schema_objects_and_metadata_downgrade(self):
        original = self.resources.read_bytes()
        for sql in ("create table unexpected(value text)", "update schema_meta set value='0' where key='definitionsVersion'"):
            self.resources.write_bytes(original)
            with closing(sqlite3.connect(self.resources)) as db, db:
                db.execute(sql)
            self.pin_resources()
            self.assertEqual(self.registration_check().returncode, 1)

    def test_registration_strict_schema_cannot_publish_or_skip_plan_approval(self):
        before = self.copy_snapshot()
        for action in ('--prepare', '--commit', '--status', '--advance-witness', '--check-candidate'):
            self.assertEqual(self.copy_owner(action, extra=('--org-key-file', str(self.org_key))).returncode, 1)
        original = copy.deepcopy(self.approval)
        for key, value in (('registration', [True, 'd', 's', 'o', '1']), ('registration', [1.0, 'd', 's', 'o', '1']),
                           ('registration', [2**63, 'd', 's', 'o', '1']), ('registration', [1, '', 's', 'o', '1']),
                           ('resourcesDigest', 'not-hex'), ('storageAccessPath', 'relative/path')):
            self.approval = dict(original, **{key: value})
            self.write_copy_approval()
            self.assertEqual(self.registration_check().returncode, 1)
        self.approval = original
        self.write_copy_approval()
        self.assertEqual(self.registration_check(digest='00' * 32).returncode, 1)
        self.assertEqual(self.registration_check(token='00' * 40).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)


for _name in vars(CopyCandidateTests):
    if _name.startswith('test_'):
        setattr(CopyRegistrationTests, _name, None)


class CopyExportTests(CopyRegistrationTests):
    def prepare_registration_inventory(self):
        with closing(sqlite3.connect(self.resources)) as db, db:
            db.row_factory = sqlite3.Row
            original = dict(db.execute('select * from documents').fetchone())
            for part in (1, 2):
                name = f'raw-{part}.bin'
                if self._testMethodName.endswith('_path_traversal') and part == 1:
                    name = '../outside.bin'
                (self.export / name).write_bytes(b'private raw payload\x00' + bytes([part]))
                values = dict(original, id=part + 1, columnFile=name, type='file.raw',
                              documentId='raw-document', columnId='0', partId=str(part), totalParts='2')
                if self._testMethodName.endswith('_missing_part'):
                    values['totalParts'] = '3'
                if self._testMethodName.endswith('_duplicate_part'):
                    values['partId'] = '1'
                if self._testMethodName.endswith('_inconsistent_total') and part == 2:
                    values['totalParts'] = '3'
                if self._testMethodName.endswith('_invalid_part') and part == 2:
                    values['partId'] = '2x'
                if self._testMethodName.endswith('_orphan_storage'):
                    values['storageId'] = 'unregistered-storage'
                columns = list(values)
                db.execute(f"insert into documents ({','.join(columns)}) values ({','.join('?' for _ in columns)})",
                           [values[field] for field in columns])
            if self._testMethodName.endswith('_duplicate_name'):
                values = dict(original, id=4, documentId='duplicate-document')
                columns = list(values)
                db.execute(f"insert into documents ({','.join(columns)}) values ({','.join('?' for _ in columns)})",
                           [values[field] for field in columns])
            if self._testMethodName.endswith('_unrelated_remote') or self._testMethodName.endswith('_unrelated_path'):
                storage = dict(db.execute('select * from storage').fetchone())
                storage.update(id=2, storageId='unused-storage')
                if self._testMethodName.endswith('_unrelated_remote'):
                    storage['type'] = 'remote'
                else:
                    storage['accessPath'] = '/different-root/'
                columns = list(storage)
                db.execute(f"insert into storage ({','.join(columns)}) values ({','.join('?' for _ in columns)})",
                           [storage[field] for field in columns])

    def setUp(self):
        super().setUp()
        for path in self.export.iterdir():
            path.chmod(0o600)
            if path.name in ('RolesDB', 'LogsDB'):
                with closing(sqlite3.connect(path)) as db:
                    db.execute('pragma journal_mode=DELETE')
        self.approval['schema'] = 4
        self.write_copy_approval()

    def export_check(self, **options):
        return self.copy_owner('--check-export', extra=('--org-key-file', str(self.org_key)), **options)

    def verified_export(self):
        result = self.export_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(data['state'], 'verified-legacy-export')
        self.assertEqual(data['export-inventory'], 'complete-registered-payloads')
        self.assertEqual(data['payload-authentication'], 'registered-file-macs')
        self.assertEqual(data['publication'], 'disabled')
        self.assertEqual(data['context-authentication'], 'absent')
        for secret in ('raw-document', 'fixtureStorage', 'fixtureOrg', 'fixture-source-key', '/offline-original/'):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)

    def check_web_export(self):
        entry, _ = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name)
        route = '/api/copy-plan/check-export'
        query = dict(copyPlan='source', confirmedOffline=True)
        with serve_web_admin(self, self.root, ADMIN, {'copyExports': {'source': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyExports'], ['source'])
            post(route, query, 401, Authorization='Bearer invalid')
            post(route, query, 403, Origin='http://other-host.example')
            post(route, query | {'confirmedOffline': False}, 400)
            post(route, query | {'exportDirectory': 'other'}, 400)
            post('/api/copy-plan/check-registration', query, 400)
            self.verified_export()
            self.assertEqual(post(route, query), dict(state='verified-legacy-export', publication='disabled',
                             inventory='complete-columnfile-cells', contextAuthentication='absent',
                             planDigest=self.digest, registration='selected-source-columnfile',
                             resourcesDigest=self.approval['resourcesDigest'],
                             exportInventory='complete-registered-payloads', payloadAuthentication='registered-file-macs'))
            extra = self.export / 'unregistered.sqlite'
            extra.touch(mode=0o600)
            post(route, query, 422)
            extra.unlink()

    def test_export_complete_inventory_is_read_only(self):
        paths = [*self.export.iterdir(), self.candidate_file, self.plan,
                 self.authority / 'registry.sqlite', self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        self.check_web_export()
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_export_complete_inventory_cbc(self):
        self.check_web_export()

    def test_export_committed_inventory_does_not_advance_witness(self):
        self.commit_allocation()
        before = self.copy_snapshot()
        self.verified_export()
        self.assertEqual(self.copy_snapshot(), before)

    def test_export_missing_payload(self):
        (self.export / 'raw-2.bin').unlink()
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_extra_file_and_directory(self):
        extra = self.export / 'unregistered'
        extra.write_text('extra')
        self.assertEqual(self.export_check().returncode, 1)
        extra.unlink()
        extra.mkdir()
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_tampered_payload_despite_approved_resources(self):
        path = self.export / 'raw-2.bin'
        payload = bytearray(path.read_bytes())
        payload[-1] ^= 1
        path.write_bytes(payload)
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_unrelated_lookup_and_field_tampering(self):
        original = self.resources.read_bytes()
        for sql in ("update documents set storageIdLookup=printf('%064d',0) where id=2",
                    "update documents set resourceInfo=resourceInfo||'x' where id=2"):
            self.resources.write_bytes(original)
            with closing(sqlite3.connect(self.resources)) as db, db:
                db.execute(sql)
            self.pin_resources()
            self.assertEqual(self.export_check().returncode, 1)

    def test_export_missing_part(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_duplicate_part(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_inconsistent_total(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_invalid_part(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_orphan_storage(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_unrelated_remote(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_unrelated_path(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_duplicate_name(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_path_traversal(self):
        self.assertEqual(self.export_check().returncode, 1)

    def test_export_unsafe_payload_modes_links_sidecars_and_fifo(self):
        path = self.export / 'raw-2.bin'
        content = path.read_bytes()
        path.chmod(0o644)
        self.assertEqual(self.export_check().returncode, 1)
        path.chmod(0o600)
        sidecar = Path(str(path) + '-wal')
        sidecar.touch()
        self.assertEqual(self.export_check().returncode, 1)
        sidecar.unlink()
        path.unlink()
        path.symlink_to(self.export / 'raw-1.bin')
        self.assertEqual(self.export_check().returncode, 1)
        path.unlink()
        os.link(self.export / 'raw-1.bin', path)
        self.assertEqual(self.export_check().returncode, 1)
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.export_check().returncode, 1)
        path.unlink()
        path.write_bytes(content)
        path.chmod(0o600)
        self.verified_export()

    def test_export_requires_private_internal_databases(self):
        for name in ('RolesDB', 'LogsDB'):
            path = self.export / name
            path.chmod(0o644)
            self.assertEqual(self.export_check().returncode, 1)
            path.chmod(0o600)
            content = path.read_bytes()
            path.unlink()
            self.assertEqual(self.export_check().returncode, 1)
            path.write_bytes(content)
            path.chmod(0o600)

    def test_export_schema_action_and_retained_approval_isolation(self):
        before = self.copy_snapshot()
        for action in ('--prepare', '--commit', '--status', '--advance-witness', '--check-candidate', '--check-registration'):
            self.assertEqual(self.copy_owner(action, extra=('--org-key-file', str(self.org_key))).returncode, 1)
        for schema in (1, 2, 3):
            self.approval['schema'] = schema
            self.write_copy_approval()
            self.assertEqual(self.export_check().returncode, 1)
        self.approval['schema'] = 4
        self.write_copy_approval()
        self.assertEqual(self.export_check(digest='00' * 32).returncode, 1)
        self.assertEqual(self.export_check(token='00' * 40).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)


for _name in vars(CopyRegistrationTests):
    if _name.startswith('test_'):
        setattr(CopyExportTests, _name, None)


class CopyDestinationTests(CopyExportTests):
    def setUp(self):
        super().setUp()
        self.destination_resources = self.candidate_directory / 'ResourcesDB'
        self.registration_scratch = self.root / 'new-registration'
        self.registration_scratch.mkdir(mode=0o700)
        fixture_root = Path(__file__).resolve().parents[1] / 'TEST' / 'testDB_opt_cdse'
        for name in ('ResourcesDB', 'RolesDB', 'LogsDB'):
            with closing(sqlite3.connect(fixture_root / name)) as source, \
                    closing(sqlite3.connect(self.registration_scratch / name)) as target, target:
                for sql, in source.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_meta'"):
                    target.execute(sql)
                if name != 'ResourcesDB':
                    continue
                for field in ('documentIdLookup', 'storageIdLookup', 'orgResourceIdLookup'):
                    target.execute(f'alter table documents add column {field} TEXT')
                columns = [row[1] for row in target.execute('pragma table_info(documents)')]
                values = dict.fromkeys(columns, '')
                values.update(id=4, userId='fixtureUser', orgId='fixtureOrg', columnFile=self.candidate_file.name,
                              type='file.csv', documentId='copy-document', storageId='fixtureStorage',
                              orgResourceId='fixtureOrg', columnId='1', partId='1', totalParts='1')
                for field in columns:
                    if field.endswith('Lookup'):
                        values[field] = None
                if self._testMethodName.endswith('_changed_metadata'):
                    values['userId'] = 'changed-user'
                if self._testMethodName.endswith('_multipart_copy'):
                    values['totalParts'] = '2'
                if self._testMethodName.endswith('_wrong_basename'):
                    values['columnFile'] = 'wrong.sqlite'
                if self._testMethodName.endswith('_existing_document_id'):
                    values['documentId'] = 'raw-document'
                payload = self.registration_scratch / values['columnFile']
                shutil.copyfile(self.candidate_file, payload)
                if self._testMethodName.endswith('_wrong_file_mac'):
                    data = bytearray(payload.read_bytes())
                    data[-1] ^= 1
                    payload.write_bytes(data)
                target.execute(f"insert into documents ({','.join(columns)}) values ({','.join('?' for _ in columns)})",
                               [values[field] for field in columns])
        for action in ('bundle', 'registered-lookups'):
            result = subprocess.run([PAYLOAD, str(self.registration_scratch), action], capture_output=True,
                                    timeout=30, env=dict(os.environ, CDSE_DEFAULT_ENC_ALG=self.profile))
            self.assertEqual(result.returncode, 0, 'synthetic destination registration failed')
        shutil.copyfile(self.resources, self.destination_resources)
        self.destination_resources.chmod(0o600)
        with closing(sqlite3.connect(self.registration_scratch / 'ResourcesDB')) as generated, \
                closing(sqlite3.connect(self.destination_resources)) as target, target:
            row = generated.execute('select * from documents where id=4').fetchone()
            target.execute(f"insert into documents values ({','.join('?' for _ in row)})", row)
        self.approval.update(schema=5, destinationResources=str(self.destination_resources),
                             destinationRegistration=[4, 'copy-document', 'fixtureStorage', 'fixtureOrg', '1'],
                             destinationStorageAccessPath='/offline-original/')
        if self._testMethodName.endswith('_existing_document_id'):
            self.approval['destinationRegistration'][1] = 'raw-document'
        self.pin_destination()

    def pin_destination(self):
        self.approval['destinationResourcesDigest'] = hashlib.sha256(self.destination_resources.read_bytes()).hexdigest()
        self.write_copy_approval()

    def destination_check(self, **options):
        result = self.copy_owner('--check-destination', extra=('--org-key-file', str(self.org_key)), **options)
        for secret in ('copy-document', 'fixture-document', 'fixtureStorage', 'fixtureOrg',
                       'fixture-source-key', '/offline-original/', str(self.destination_resources)):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        return result

    def verified_destination(self):
        result = self.destination_check()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(data['state'], 'verified-legacy-destination')
        self.assertEqual(data['destination-registration'], 'verified-add-only-copy')
        self.assertEqual(data['destination-resources-digest'], self.approval['destinationResourcesDigest'])
        self.assertEqual(data['export-inventory'], 'complete-registered-payloads')
        self.assertEqual(data['context-authentication'], 'absent')
        self.assertEqual(data['publication'], 'disabled')

    def check_web_destination(self):
        entry, _ = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name)
        route = '/api/copy-plan/check-destination'
        query = dict(copyPlan='staged', confirmedOffline=True)
        with serve_web_admin(self, self.root, ADMIN, {'copyDestinations': {'staged': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyDestinations'], ['staged'])
            post(route, query, 401, Authorization='Bearer invalid')
            post(route, query, 403, Origin='http://other-host.example')
            post(route, query | {'confirmedOffline': False}, 400)
            post(route, query | {'destinationResources': 'other'}, 400)
            post('/api/copy-plan/check-export', query, 400)
            self.verified_destination()
            self.assertEqual(post(route, query), dict(state='verified-legacy-destination', publication='disabled',
                             inventory='complete-columnfile-cells', contextAuthentication='absent',
                             planDigest=self.digest, registration='selected-source-columnfile',
                             resourcesDigest=self.approval['resourcesDigest'],
                             exportInventory='complete-registered-payloads', payloadAuthentication='registered-file-macs',
                             destinationRegistration='verified-add-only-copy',
                             destinationResourcesDigest=self.approval['destinationResourcesDigest']))
            self.approval['destinationResources'] = str(self.resources)
            self.write_copy_approval()
            pin = self.root / 'approval.digest'
            pin.write_text(hashlib.sha256(self.approval_file.read_bytes()).hexdigest())
            post(route, query, 400)
            self.approval['destinationResources'] = str(self.destination_resources)
            self.write_copy_approval()
            pin.write_text(hashlib.sha256(self.approval_file.read_bytes()).hexdigest())

    def test_destination_ready_preflight_is_read_only(self):
        paths = [*self.export.iterdir(), self.destination_resources, self.candidate_file, self.plan,
                 self.authority / 'registry.sqlite', self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        self.check_web_destination()
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_destination_preflight_cbc(self):
        self.check_web_destination()

    def test_destination_committed_preflight_does_not_advance_witness(self):
        self.commit_allocation()
        before = self.copy_snapshot()
        self.verified_destination()
        self.assertEqual(self.copy_snapshot(), before)

    def test_destination_requires_independent_selectors(self):
        original = list(self.approval['destinationRegistration'])
        for index, value in enumerate((5, 'another-document', 'another-storage', 'another-org', '2')):
            self.approval['destinationRegistration'] = list(original)
            self.approval['destinationRegistration'][index] = value
            self.write_copy_approval()
            self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_requires_same_approved_storage_path(self):
        self.approval['destinationStorageAccessPath'] = '/another-storage/'
        self.write_copy_approval()
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_lookup_tampering_despite_reapproved_digest(self):
        original = self.destination_resources.read_bytes()
        for field in ('documentIdLookup', 'storageIdLookup', 'orgResourceIdLookup'):
            self.destination_resources.write_bytes(original)
            with closing(sqlite3.connect(self.destination_resources)) as db, db:
                db.execute(f"update documents set {field}=printf('%064d',0) where id=4")
            self.pin_destination()
            self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_wrong_file_mac(self):
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_changed_metadata(self):
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_multipart_copy(self):
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_wrong_basename(self):
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_existing_document_id(self):
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_rejects_missing_new_registration(self):
        with closing(sqlite3.connect(self.destination_resources)) as db, db:
            db.execute('delete from documents where id=4')
        self.pin_destination()
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_rejects_extra_and_replaced_rows(self):
        original = self.destination_resources.read_bytes()
        for sql in ('insert into documents select 5,' + ','.join(f'"{field}"' for field in (
                        'userId', 'orgId', 'salt', 'resourceInfo', 'columnFile', 'type', 'documentId', 'storageId',
                        'orgResourceId', 'partMAC', 'totalParts', 'partId', 'lastModified', 'columnId',
                        'documentIdLookup', 'storageIdLookup', 'orgResourceIdLookup')) + ' from documents where id=4',
                    'delete from documents where id=1',
                    "update documents set resourceInfo=resourceInfo||'x' where id=2",
                    "update users set userId=userId||'x' where id=1",
                    "update storage set accessPath=accessPath||'x' where id=1"):
            self.destination_resources.write_bytes(original)
            with closing(sqlite3.connect(self.destination_resources)) as db, db:
                db.execute(sql)
            self.pin_destination()
            self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_preserves_sql_types_and_schema(self):
        original = self.destination_resources.read_bytes()
        for sql in ("update users set resourceInfo=NULL where id=1",
                    'create index extra_index on documents(type)',
                    'create view unapproved as select * from documents',
                    "update schema_meta set value='0' where key='schemaVersion'"):
            self.destination_resources.write_bytes(original)
            with closing(sqlite3.connect(self.destination_resources)) as db, db:
                db.execute(sql)
            self.pin_destination()
            self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_stale_digest(self):
        self.approval['destinationResourcesDigest'] = '00' * 32
        self.write_copy_approval()
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_private_paths_modes_links_and_sidecars(self):
        path = self.destination_resources
        path.chmod(0o644)
        self.assertEqual(self.destination_check().returncode, 1)
        path.chmod(0o600)
        sidecar = Path(str(path) + '-wal')
        sidecar.touch()
        self.assertEqual(self.destination_check().returncode, 1)
        sidecar.unlink()
        content = path.read_bytes()
        path.unlink()
        path.symlink_to(self.resources)
        self.assertEqual(self.destination_check().returncode, 1)
        path.unlink()
        os.link(self.resources, path)
        self.assertEqual(self.destination_check().returncode, 1)
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.destination_check().returncode, 1)
        path.unlink()
        path.write_bytes(content)
        path.chmod(0o600)
        self.verified_destination()

    def test_destination_cannot_substitute_source_or_arbitrary_db_path(self):
        for path in (self.resources, self.candidate_file, self.registration_scratch / 'ResourcesDB'):
            self.approval['destinationResources'] = str(path)
            self.write_copy_approval()
            self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_requires_full_source_export_inventory(self):
        (self.export / 'raw-2.bin').unlink()
        self.assertEqual(self.destination_check().returncode, 1)

    def test_destination_strict_approval_and_action_isolation(self):
        before = self.copy_snapshot()
        for action in ('--prepare', '--commit', '--status', '--advance-witness', '--check-candidate',
                       '--check-registration', '--check-export'):
            self.assertEqual(self.copy_owner(action, extra=('--org-key-file', str(self.org_key))).returncode, 1)
        original = copy.deepcopy(self.approval)
        serialized = json.dumps(original)
        for key in ('destinationResources', 'destinationResourcesDigest', 'destinationRegistration', 'destinationStorageAccessPath'):
            self.approval_file.write_text(serialized[:-1] + ',' + json.dumps(key) + ':' + json.dumps(original[key]) + '}')
            self.assertEqual(self.destination_check().returncode, 1)
        self.write_copy_approval()
        for key, value in (('destinationRegistration', [True, 'd', 's', 'o', '1']),
                           ('destinationRegistration', [4.0, 'd', 's', 'o', '1']),
                           ('destinationRegistration', [2**63, 'd', 's', 'o', '1']),
                           ('destinationRegistration', [0, 'd', 's', 'o', '1']),
                           ('destinationRegistration', [4, '', 'fixtureStorage', 'fixtureOrg', '1']),
                           ('destinationRegistration', [1, 'fixture-document', 'fixtureStorage', 'fixtureOrg', '1']),
                           ('destinationResourcesDigest', 'invalid'), ('unexpected', 'value')):
            self.approval = dict(original, **{key: value})
            self.write_copy_approval()
            self.assertEqual(self.destination_check().returncode, 1)
        self.approval = original
        del self.approval['destinationRegistration']
        self.write_copy_approval()
        self.assertEqual(self.destination_check().returncode, 1)
        self.approval = original
        self.approval['destinationRegistration'] = [4, 'copy-document', 'fixtureStorage', 'fixtureOrg', '1']
        self.write_copy_approval()
        self.assertEqual(self.destination_check(digest='00' * 32).returncode, 1)
        self.assertEqual(self.destination_check(token='00' * 40).returncode, 1)
        self.assertEqual(self.copy_snapshot(), before)


for _name in vars(CopyExportTests):
    if _name.startswith('test_'):
        setattr(CopyDestinationTests, _name, None)


class CopyPublicationTests(CopyDestinationTests):
    def setUp(self):
        super().setUp()
        self.publication_plan = self.custody / 'publication.plan'
        self.publication_digest = None
        self.previous_retained = self.retained
        if not self._testMethodName.endswith('_uncommitted'):
            committed = self.commit_allocation()
            if not self._testMethodName.endswith('_unadvanced'):
                selected = self.approval
                self.approval = self.allocation_approval
                self.write_copy_approval()
                data = self.copy_accepted('--advance-witness', extra=('--approved-registry', committed['registry']))
                self.retained = data['witness-token']
                self.approval = selected
        self.approval.update(schema=6, publicationPlan=str(self.publication_plan), destinationMap='copied-inventory')
        self.write_copy_approval()

    def publication(self, action='--publication-status', *, retained_digest=None, omit_digest=False, **options):
        extra = ['--org-key-file', str(self.org_key)]
        if not omit_digest and action != '--prepare-publication' and (retained_digest or self.publication_digest):
            extra.extend(['--publication-digest', retained_digest or self.publication_digest])
        result = self.copy_owner(action, extra=extra, **options)
        for secret in ('copy-document', 'copied-inventory', 'fixtureStorage', 'fixtureOrg', 'fixture-source-key',
                       '/offline-original/', str(self.publication_plan)):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        return result

    def publication_prepared(self):
        result = self.publication('--prepare-publication')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.publication_digest = data['publication-plan-digest']
        self.assertEqual(data['state'], 'publication-prepared')
        self.assertEqual(data['publication'], 'disabled')
        self.assertEqual(data['context-authentication'], 'absent')
        self.assertEqual(data['plan-digest'], self.digest)
        self.assertEqual(self.publication_digest, hashlib.sha256(self.publication_plan.read_bytes()).hexdigest())
        self.assertLessEqual(self.publication_plan.stat().st_size, 512)
        self.assertEqual(self.publication_plan.stat().st_mode & 0o7777, 0o600)
        return data

    def prepare_web_publication(self):
        entry, _ = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name,
                     publicationFile=self.publication_plan.name)
        target = '/api/copy-plan/publication-target'
        prepare = '/api/copy-plan/prepare-publication'
        selection = dict(copyPlan='publication')
        catalog = {'copyPublicationPreparations': {'publication': entry}}
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPublicationPreparations'], ['publication'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['destinationMap'], self.approval['destinationMap'])
            self.assertEqual(review['publicationFile'], 'custody/publication.plan')
            self.assertEqual(review['planDigest'], self.digest)
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True,
                            confirmedPublication=True)
            post(prepare, approval, 403, Origin='http://other-host.example')
            post(prepare, approval | {'confirmedPublication': False}, 400)
            post(prepare, approval | {'confirmedOffline': False}, 400)
            post(prepare, approval | {'publicationFile': 'other'}, 400)
            witness = self.root / 'w0.token'
            witness.write_text(self.previous_retained)
            post(prepare, approval, 409)
            stale = post(target, selection)
            post(prepare, approval | {'approvalId': stale['approvalId']}, 422)
            witness.write_text(self.retained)
            self.publication_plan.symlink_to('missing')
            post(prepare, approval, 409)
            self.publication_plan.unlink()
            result = post(prepare, approval)
            post(prepare, approval, 409)
            self.publication_digest = hashlib.sha256(self.publication_plan.read_bytes()).hexdigest()
            self.assertEqual(self.publication_plan.stat().st_mode & 0o7777, 0o600)
            self.assertEqual(result['publicationPlanDigest'], self.publication_digest)
            self.assertEqual(result['planDigest'], self.digest)
            self.assertEqual(result['state'], 'publication-prepared')
            self.assertEqual(result['publication'], 'disabled')
            self.assertEqual(result['contextAuthentication'], 'absent')
            status = self.publication()
            self.assertEqual(status.returncode, 0, status.stderr)
            self.assertIn(f"request-digest={result['requestDigest']}\n".encode(), status.stdout)

    def check_web_publication_status(self):
        entry, _ = self.copy_web_entry()
        pin = self.root / 'publication.digest'
        pin.write_text(self.publication_digest)
        pin.chmod(0o600)
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name,
                     publicationFile=self.publication_plan.name, publicationDigestFile=pin.name)
        catalog = {'copyPublications': {'publication': entry}}
        route = '/api/copy-plan/publication-status'
        selection = dict(copyPlan='publication', confirmedOffline=True)
        before = self.publication_plan.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyPublications'], ['publication'])
            post(route, selection, 401, Authorization='Bearer invalid')
            post(route, selection, 403, Origin='http://other-host.example')
            post(route, selection | {'confirmedOffline': False}, 400)
            post(route, selection | {'publicationDigestFile': 'other'}, 400)
            post(route, selection | {'copyPlan': '../other'}, 400)
            pin.write_text('0' * 64)
            post(route, selection, 400)
            pin.write_text(self.publication_digest)
            pin.chmod(0o644)
            post(route, selection, 400)
            pin.chmod(0o600)
            witness = self.root / 'w0.token'
            witness.write_text(self.previous_retained)
            post(route, selection, 422)
            witness.write_text(self.retained)
            cli = self.publication()
            self.assertEqual(cli.returncode, 0, cli.stderr)
            receipt = dict(line.split('=', 1) for line in cli.stdout.decode().splitlines())
            self.assertEqual(post(route, selection), dict(
                state=receipt['state'], publication=receipt['publication'],
                contextAuthentication=receipt['context-authentication'], planDigest=receipt['plan-digest'],
                publicationPlanDigest=receipt['publication-plan-digest'], requestDigest=receipt['request-digest']))
            self.assertEqual(self.publication_plan.read_bytes(), before)

    def test_publication_durable_handoff_and_read_only_status(self):
        paths = [*self.export.iterdir(), self.destination_resources, self.candidate_file, self.plan,
                 self.authority / 'registry.sqlite', self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        self.prepare_web_publication()
        self.check_web_publication_status()
        result = self.publication()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'state=publication-current', result.stdout)
        self.assertEqual([path.read_bytes() for path in paths], before)
        self.assertNotEqual(self.map_bind(name='copied-inventory').returncode, 0)

    def test_publication_handoff_cbc(self):
        self.publication_prepared()
        self.check_web_publication_status()

    def test_publication_requires_uncommitted(self):
        self.assertEqual(self.publication('--prepare-publication').returncode, 2)
        self.assertFalse(self.publication_plan.exists())

    def test_publication_requires_unadvanced(self):
        self.assertEqual(self.publication('--prepare-publication').returncode, 2)
        self.assertFalse(self.publication_plan.exists())

    def test_publication_requires_retained_current_witness(self):
        self.assertEqual(self.publication('--prepare-publication', token=self.previous_retained).returncode, 2)
        self.assertFalse(self.publication_plan.exists())

    def test_publication_never_overwrites_or_regenerates_missing_evidence(self):
        self.publication_prepared()
        retained = self.publication_plan.read_bytes()
        self.assertEqual(self.publication('--prepare-publication').returncode, 1)
        self.assertEqual(self.publication_plan.read_bytes(), retained)
        self.publication_plan.unlink()
        self.assertEqual(self.publication().returncode, 1)
        self.assertFalse(self.publication_plan.exists())

    def test_publication_partial_write_is_retained_and_never_accepted(self):
        def limit_file_size():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (128, 128))
        before = self.copy_snapshot(), self.map_current()
        self.assertEqual(self.publication('--prepare-publication', preexec_fn=limit_file_size).returncode, 1)
        self.assertEqual(self.publication_plan.stat().st_size, 128)
        retained = self.publication_plan.read_bytes()
        self.publication_digest = hashlib.sha256(retained).hexdigest()
        self.assertEqual(self.publication().returncode, 1)
        self.assertEqual(self.publication('--prepare-publication').returncode, 1)
        self.assertEqual(self.publication_plan.read_bytes(), retained)
        self.assertEqual((self.copy_snapshot(), self.map_current()), before)

    def test_publication_process_kill_before_acknowledgement(self):
        read_fd, write_fd = os.pipe()
        process = None
        try:
            os.set_blocking(write_fd, False)
            while True:
                try:
                    os.write(write_fd, b'x' * 4096)
                except BlockingIOError:
                    break
            os.set_blocking(write_fd, True)
            args = [ADMIN, 'context-copy-plan', '--approval', str(self.approval_file),
                    '--confirmed-offline', str(self.approval_file), '--registry-key-file', str(self.key),
                    '--witness-directory', str(self.witness), '--witness-key-file', str(self.witness_key),
                    '--retained-witness-token', self.retained, '--prepare-publication',
                    '--plan-digest', self.digest, '--org-key-file', str(self.org_key)]
            before = self.copy_snapshot(), self.map_current()
            process = subprocess.Popen(args, stdout=write_fd, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 30
            while not self.publication_plan.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(self.publication_plan.exists())
            time.sleep(0.1)
            self.assertIsNone(process.poll())  # Filled output pipe withholds the acknowledgement.
            process.kill()
            self.assertEqual(process.wait(timeout=5), -signal.SIGKILL)
            self.assertEqual(self.publication('--prepare-publication').returncode, 1)
            # Explicit independent owner review after the lost acknowledgement.
            self.publication_digest = hashlib.sha256(self.publication_plan.read_bytes()).hexdigest()
            self.assertEqual(self.publication().returncode, 0)
            self.assertEqual((self.copy_snapshot(), self.map_current()), before)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            os.close(read_fd)
            os.close(write_fd)

    def test_publication_tampering_despite_reapproved_digest(self):
        self.publication_prepared()
        value = bytearray(self.publication_plan.read_bytes())
        value[-1] ^= 1
        self.publication_plan.write_bytes(value)
        self.assertEqual(self.publication().returncode, 1)
        self.publication_digest = hashlib.sha256(value).hexdigest()
        self.assertEqual(self.publication().returncode, 1)

    def test_publication_request_and_custody_substitution(self):
        self.publication_prepared()
        self.approval['destinationMap'] = 'another-unused-map'
        self.write_copy_approval()
        self.assertEqual(self.publication().returncode, 1)
        self.approval['destinationMap'] = 'copied-inventory'
        relocated = self.custody / 'relocated.plan'
        shutil.copyfile(self.publication_plan, relocated)
        relocated.chmod(0o600)
        self.approval['publicationPlan'] = str(relocated)
        self.write_copy_approval()
        self.assertEqual(self.publication().returncode, 1)

    def test_publication_semantic_json_spelling_preserves_request(self):
        prepared = self.publication_prepared()
        self.approval_file.write_text(json.dumps(dict(reversed(list(self.approval.items()))), indent=4))
        result = self.publication()
        self.assertEqual(result.returncode, 0)
        self.assertIn(prepared['request-digest'].encode(), result.stdout)

    def test_publication_reapproved_destination_bytes_require_new_intent(self):
        self.publication_prepared()
        original = self.destination_resources.read_bytes()
        with closing(sqlite3.connect(self.destination_resources)) as db:
            db.execute('vacuum')
        self.assertNotEqual(self.destination_resources.read_bytes(), original)
        self.pin_destination()
        selected = self.approval
        self.approval = {key: value for key, value in selected.items() if key not in ('publicationPlan', 'destinationMap')}
        self.approval['schema'] = 5
        self.write_copy_approval()
        self.assertEqual(self.destination_check().returncode, 0)
        self.approval = selected
        self.write_copy_approval()
        self.assertEqual(self.publication().returncode, 1)

    def test_publication_requires_separate_digest_and_refuses_allocation_receipt(self):
        self.publication_prepared()
        for digest in ('00' * 32, self.digest):
            self.assertEqual(self.publication(retained_digest=digest).returncode, 1)
        self.assertEqual(self.publication(omit_digest=True).returncode, 1)
        self.publication_plan.write_bytes(self.plan.read_bytes())
        self.publication_digest = hashlib.sha256(self.publication_plan.read_bytes()).hexdigest()
        self.assertEqual(self.publication().returncode, 1)

    def test_publication_truncated_and_oversized_intents(self):
        self.publication_prepared()
        original = self.publication_plan.read_bytes()
        for value in (b'', original[:40], original + b'x' * 512):
            self.publication_plan.write_bytes(value)
            self.publication_digest = hashlib.sha256(value).hexdigest()
            self.assertEqual(self.publication().returncode, 1)

    def test_publication_private_modes_links_and_fifo(self):
        self.publication_prepared()
        original = self.publication_plan.read_bytes()
        self.publication_plan.chmod(0o644)
        self.assertEqual(self.publication().returncode, 1)
        self.publication_plan.chmod(0o600)
        self.publication_plan.unlink()
        self.publication_plan.symlink_to(self.plan)
        self.assertEqual(self.publication().returncode, 1)
        self.publication_plan.unlink()
        os.link(self.plan, self.publication_plan)
        self.assertEqual(self.publication().returncode, 1)
        self.publication_plan.unlink()
        os.mkfifo(self.publication_plan, 0o600)
        self.assertEqual(self.publication().returncode, 1)
        self.publication_plan.unlink()
        self.publication_plan.write_bytes(original)
        self.publication_plan.chmod(0o600)
        self.assertEqual(self.publication().returncode, 0)

    def test_publication_custody_must_match_allocation_directory(self):
        for path in (self.plan, self.export / 'publication.plan', self.candidate_directory / 'publication.plan',
                     self.root / 'publication.plan', self.authority / 'publication.plan'):
            self.approval['publicationPlan'] = str(path)
            self.write_copy_approval()
            self.assertEqual(self.publication('--prepare-publication').returncode, 1)
            if path != self.plan:
                self.assertFalse(path.exists())

    def test_publication_map_name_must_be_unused_and_valid(self):
        for name in ('inventory', 'view', 'invalid name', 'x' * 129):
            self.approval['destinationMap'] = name
            self.write_copy_approval()
            self.assertEqual(self.publication('--prepare-publication').returncode, 1)
            self.assertFalse(self.publication_plan.exists())

    def test_publication_stale_registry(self):
        self.publication_prepared()
        self.assertEqual(self.command('revoke', self.cells[0][0], self.current()).returncode, 0)
        self.assertEqual(self.publication().returncode, 2)

    def test_publication_stale_catalog(self):
        self.publication_prepared()
        self.assertEqual(self.map_store(self.cells, name='competing-source', resource=self.cells[0][0]).returncode, 0)
        self.assertEqual(self.publication().returncode, 2)

    def test_publication_allocation_and_candidate_must_remain_approved(self):
        self.publication_prepared()
        original = self.plan.read_bytes()
        self.plan.write_bytes(b'invalid')
        self.assertEqual(self.publication().returncode, 1)
        self.plan.write_bytes(original)
        (self.export / 'raw-2.bin').unlink()
        self.assertEqual(self.publication().returncode, 1)

    def test_publication_schema_and_options_cannot_publish(self):
        before = self.copy_snapshot(), self.map_current()
        for action in ('--prepare', '--commit', '--status', '--advance-witness', '--check-candidate',
                       '--check-registration', '--check-export', '--check-destination'):
            self.assertEqual(self.copy_owner(action, extra=('--org-key-file', str(self.org_key))).returncode, 1)
        original = copy.deepcopy(self.approval)
        for key, value in (('publicationPlan', ''), ('destinationMap', ''), ('unknown', 'value'), ('schema', 5)):
            self.approval = dict(original, **{key: value})
            self.write_copy_approval()
            self.assertEqual(self.publication('--prepare-publication').returncode, 1)
        self.approval = original
        del self.approval['publicationPlan']
        self.write_copy_approval()
        self.assertEqual(self.publication('--prepare-publication').returncode, 1)
        self.assertEqual((self.copy_snapshot(), self.map_current()), before)


for _name in vars(CopyDestinationTests):
    if _name.startswith('test_'):
        setattr(CopyPublicationTests, _name, None)


@unittest.skipUnless(sys.platform.startswith('linux'), 'copy installation requires Linux renameat2')
class CopyInstallTests(CopyPublicationTests):
    def prepare_copy(self):
        # Explicit upgrades and witness approvals precede allocation-plan pins.
        for action in ('shuffle-init', 'shuffle-pair-init', 'copy-install-init'):
            result = self.command(action, self.current(), self.map_current())
            self.assertEqual(result.returncode, 0, result.stderr)
            advanced = self.command('witness-advance', self.current(), self.map_current(), self.retained,
                                    directory=self.witness)
            self.assertEqual(advanced.returncode, 0, advanced.stderr)
            self.retained = advanced.stdout.decode().strip()
        self.approval['catalog'] = self.map_current()
        self.write_copy_approval()
        return super().prepare_copy()

    def setUp(self):
        super().setUp()
        self.intent = self.publication_prepared()
        self.installed_column = self.export / self.candidate_file.name
        self.initial_registry = self.current()
        self.initial_catalog = self.map_current()
        self.source_column_bytes = self.source_file.read_bytes()
        self.source_resources_bytes = self.resources.read_bytes()
        self.target_resources_bytes = self.destination_resources.read_bytes()

    def install_prepare(self, env=None, **changes):
        return self.command('copy-install-prepare', self.plan, changes.get('allocation_digest', self.digest),
                            self.approval['registry'], changes.get('catalog', self.approval['catalog']),
                            changes.get('request', self.intent['request-digest']), self.approval['destinationMap'],
                            self.publication_plan, changes.get('intent_digest', self.publication_digest),
                            changes.get('source', self.source_file), changes.get('staged', self.candidate_file),
                            self.resources, changes.get('resources', self.destination_resources),
                            self.approval['sourceDigest'], self.approval['resourcesDigest'],
                            self.approval['destinationResourcesDigest'], env=env)

    def install_prepared(self):
        result = self.install_prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.prepared_catalog = result.stdout.decode().strip()
        self.assertEqual(self.prepared_catalog, self.map_current())
        self.assertEqual(self.map_bind(name='inventory').returncode, 1)
        return self.prepared_catalog

    def install_read(self):
        result = self.command('copy-install-read', self.approval['destinationMap'], self.current(), self.map_current())
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def install_recover(self, complete=1, env=None, **changes):
        return self.command('copy-install-recover', self.approval['destinationMap'],
                            changes.get('job', self.publication_digest), complete,
                            changes['registry'] if 'registry' in changes else self.current(),
                            changes['catalog'] if 'catalog' in changes else self.map_current(), env=env)

    def advance_install_witness(self):
        result = self.command('witness-advance', self.current(), self.map_current(), self.retained, directory=self.witness)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.retained = result.stdout.decode().strip()

    def assert_installed(self):
        self.assertEqual(self.source_file.read_bytes(), self.source_column_bytes)
        self.assertEqual(self.installed_column.read_bytes(), self.source_column_bytes)
        self.assertEqual(self.resources.read_bytes(), self.target_resources_bytes)
        self.assertEqual(self.current(), self.initial_registry)
        self.assertFalse(self.candidate_file.exists())
        self.assertFalse(self.destination_resources.exists())
        self.assertEqual(self.map_bind(name='inventory').returncode, 0)
        self.assertEqual(self.map_bind(name='copied-inventory').returncode, 0)
        job = self.install_read()
        self.assertEqual(job['state'], 2)
        self.assertEqual(job['slots'], len(self.cells))
        with closing(sqlite3.connect(self.resources)) as db:
            self.assertEqual(db.execute('select count(*) from documents').fetchone()[0], 4)
        result = subprocess.run([PAYLOAD, str(self.installed_column), 'registered-readback'],
                                capture_output=True, timeout=30, env=dict(os.environ, CDSE_DEFAULT_ENC_ALG=self.profile))
        self.assertEqual(result.returncode, 0, 'installed encrypted legacy readback failed')

    def test_install_complete_preserves_source_and_requires_separate_witness_approval(self):
        self.install_prepared()
        self.assertEqual(self.command('witness-check', self.current(), self.map_current(), directory=self.witness).returncode, 2)
        self.advance_install_witness()
        self.assertEqual(self.install_read()['state'], 1)
        self.assertFalse(self.installed_column.exists())
        result = self.install_recover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_installed()
        self.assertEqual(self.command('witness-check', self.current(), self.map_current(), directory=self.witness).returncode, 2)
        self.advance_install_witness()
        before = self.map_current(), self.resources.read_bytes(), self.installed_column.read_bytes()
        self.assertEqual(self.install_recover().returncode, 0)
        self.assertEqual((self.map_current(), self.resources.read_bytes(), self.installed_column.read_bytes()), before)

    def test_install_complete_cbc(self):
        self.install_prepared()
        self.assertEqual(self.install_recover().returncode, 0)
        self.assert_installed()

    def test_install_catalog_output_aliases(self):
        result = self.install_prepare(env={'CDSE_CONTEXT_MANAGER_ALIAS': '1'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode().strip(), self.map_current())
        self.assertEqual(self.install_recover(env={'CDSE_CONTEXT_MANAGER_ALIAS': '1'}).returncode, 0)
        self.assert_installed()

    def test_install_abort_retains_artifacts_and_receipt(self):
        self.install_prepared()
        before = self.resources.read_bytes(), self.source_file.read_bytes(), self.candidate_file.read_bytes()
        self.assertEqual(self.install_recover(complete=0).returncode, 0)
        self.assertEqual(self.install_read()['state'], 3)
        self.assertEqual((self.resources.read_bytes(), self.source_file.read_bytes(), self.candidate_file.read_bytes()), before)
        self.assertFalse(self.installed_column.exists())
        self.assertEqual(self.map_bind(name='inventory').returncode, 0)
        self.assertEqual(self.install_recover(complete=0).returncode, 0)
        self.assertEqual(self.install_recover().returncode, 1)

    def test_install_blocks_all_stored_maps_and_writers(self):
        self.install_prepared()
        for name in ('inventory', 'view'):
            self.assertEqual(self.map_bind(name=name).returncode, 1)
        self.assertEqual(self.map_store(self.cells, name='other', resource=self.cells[0][0]).returncode, 1)
        self.assertEqual(self.command('revoke', self.cells[0][0], self.current()).returncode, 1)
        self.assertEqual(self.current(), self.initial_registry)
        self.assertEqual(self.map_current(), self.prepared_catalog)

    def test_install_does_not_overwrite_even_matching_existing_target(self):
        self.installed_column.write_bytes(self.source_column_bytes)
        self.installed_column.chmod(0o600)
        self.assertEqual(self.install_prepare().returncode, 1)
        self.assertEqual(self.installed_column.read_bytes(), self.source_column_bytes)
        self.assertEqual(self.map_current(), self.initial_catalog)

    def test_install_validates_both_candidates_before_first_move(self):
        self.install_prepared()
        with closing(sqlite3.connect(self.destination_resources)) as db, db:
            db.execute('create table unapproved(value text)')
        self.assertEqual(self.install_recover().returncode, 1)
        self.assertFalse(self.installed_column.exists())
        self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)
        self.assertEqual(self.install_read()['state'], 1)

    def test_install_wrong_intent_request_hashes_and_paths_do_not_prepare(self):
        for changes in ({'intent_digest': '00' * 32}, {'allocation_digest': '00' * 32}, {'request': '00' * 32},
                        {'staged': self.source_file}, {'resources': self.resources}):
            self.assertNotEqual(self.install_prepare(**changes).returncode, 0)
            self.assertEqual(self.map_current(), self.initial_catalog)
            self.assertFalse(self.installed_column.exists())

    def test_install_private_candidates_and_sidecars(self):
        self.candidate_file.chmod(0o644)
        self.assertEqual(self.install_prepare().returncode, 1)
        self.candidate_file.chmod(0o600)
        sidecar = Path(str(self.destination_resources) + '-wal')
        sidecar.touch()
        self.assertEqual(self.install_prepare().returncode, 1)
        self.assertEqual(self.map_current(), self.initial_catalog)

    def test_install_unknown_target_bytes_keep_block(self):
        self.install_prepared()
        self.installed_column.write_bytes(b'unapproved')
        self.installed_column.chmod(0o600)
        for complete in (0, 1):
            self.assertEqual(self.install_recover(complete=complete).returncode, 1)
        self.assertEqual(self.installed_column.read_bytes(), b'unapproved')
        self.assertEqual(self.map_bind(name='inventory').returncode, 1)
        self.assertEqual(self.map_current(), self.prepared_catalog)

    def test_install_concurrent_target_creation_cannot_overwrite(self):
        self.install_prepared()
        ready_read, ready_write = os.pipe()
        resume_read, resume_write = os.pipe()
        process = None
        try:
            environment = dict(os.environ, CDSE_CONTEXT_MANAGER_PAUSE='after-begin',
                               CDSE_CONTEXT_MANAGER_READY_FD=str(ready_write),
                               CDSE_CONTEXT_MANAGER_RESUME_FD=str(resume_read))
            args = self.args('copy-install-recover', self.approval['destinationMap'], self.publication_digest,
                             1, self.current(), self.prepared_catalog)
            process = subprocess.Popen(args, env=environment, pass_fds=(ready_write, resume_read),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertTrue(select.select([ready_read], [], [], 30)[0])
            self.assertEqual(os.read(ready_read, 1), b'1')
            self.installed_column.write_bytes(b'concurrent-owner-file')
            self.installed_column.chmod(0o600)
            os.write(resume_write, b'1')
            process.communicate(timeout=30)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(self.installed_column.read_bytes(), b'concurrent-owner-file')
            self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)
            self.assertEqual(self.map_current(), self.prepared_catalog)
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                if not process.stdout.closed or not process.stderr.closed:
                    process.communicate(timeout=5)
            for descriptor in (ready_read, ready_write, resume_read, resume_write):
                os.close(descriptor)

    def test_install_missing_candidate_can_abort_without_deletion(self):
        self.install_prepared()
        self.candidate_file.unlink()
        self.assertEqual(self.install_recover().returncode, 1)
        self.assertEqual(self.install_recover(complete=0).returncode, 0)
        self.assertTrue(self.destination_resources.exists())
        self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)

    def test_install_prepare_lost_acknowledgement_and_failure_atomicity(self):
        for point, committed in (('after-write', False), ('after-commit', True)):
            result = self.install_prepare(env={'CDSE_CONTEXT_MANAGER_CRASH': point})
            self.assertEqual(result.returncode, 86)
            if not committed:
                self.assertEqual(self.map_current(), self.initial_catalog)
            else:
                self.assertEqual(self.install_read()['state'], 1)
                self.assertEqual(self.install_prepare().returncode, 2)
                self.assertEqual(self.install_recover().returncode, 0)
                self.assert_installed()

    def test_install_interrupted_file_and_catalog_boundaries_roll_forward(self):
        self.install_prepared()
        paths = [self.authority / 'registry.sqlite', self.source_file, self.candidate_file,
                 self.resources, self.destination_resources]
        saved = {path: path.read_bytes() for path in paths}
        for variable, point in (('CDSE_CONTEXT_OFFLINE_CRASH', 'after-copy-create'),
                                ('CDSE_CONTEXT_MANAGER_CRASH', 'after-copy-column-install'),
                                ('CDSE_CONTEXT_MANAGER_CRASH', 'after-copy-resources-install'),
                                ('CDSE_CONTEXT_MANAGER_CRASH', 'after-write'),
                                ('CDSE_CONTEXT_MANAGER_CRASH', 'after-commit')):
            if self.installed_column.exists():
                self.installed_column.unlink()
            for suffix in ('-journal', '-wal', '-shm'):
                (Path(str(self.authority / 'registry.sqlite') + suffix)).unlink(missing_ok=True)
            for path, value in saved.items():
                path.write_bytes(value)
                path.chmod(0o600)
            result = self.install_recover(env={variable: point})
            self.assertEqual(result.returncode, 86, point)
            if point != 'after-commit':
                self.assertEqual(self.map_current(), self.prepared_catalog)
                self.assertEqual(self.map_bind(name='inventory').returncode, 1)
                self.assertEqual(self.install_recover(complete=0).returncode, 1)
            self.assertEqual(self.install_recover().returncode, 0)
            self.assert_installed()

    def test_install_finished_retry_rejects_changed_active_artifacts(self):
        self.install_prepared()
        self.assertEqual(self.install_recover().returncode, 0)
        original_column = self.installed_column.read_bytes()
        self.installed_column.write_bytes(b'wrong')
        self.assertEqual(self.install_recover().returncode, 1)
        self.installed_column.write_bytes(original_column)
        self.resources.write_bytes(self.source_resources_bytes)
        self.assertEqual(self.install_recover().returncode, 1)

    def test_install_finished_receipt_expires_on_later_catalog(self):
        self.install_prepared()
        self.assertEqual(self.install_recover().returncode, 0)
        self.assertEqual(self.map_store(self.cells, name='later', resource=self.cells[0][0]).returncode, 0)
        self.assertEqual(self.install_recover().returncode, 2)

    def test_install_wrong_job_and_stale_pins(self):
        self.install_prepared()
        self.assertEqual(self.install_recover(job='00' * 32).returncode, 1)
        self.assertEqual(self.install_recover(catalog=self.initial_catalog).returncode, 2)
        self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)
        self.assertFalse(self.installed_column.exists())

    def test_install_journal_and_version_tampering_fail_closed(self):
        self.install_prepared()
        database = self.authority / 'registry.sqlite'
        original = database.read_bytes()
        for sql in ("update context_copies set body=cast(body||x'00' as blob)",
                    "create trigger sabotage after update of state on context_copies begin "
                    "update context_copies set body=cast(body||x'00' as blob); end",
                    "create view unexpected as select * from context_copies",
                    "update context_copies set job=zeroblob(32)",
                    "update context_copies set state=2,finished=x'0000000000000001'",
                    "update context_copies set name='forged'", "drop table context_copies",
                    "pragma ignore_check_constraints=ON; update context_copies set state=4294967297",
                    "pragma ignore_check_constraints=ON; update registry_meta set copy_version=2"):
            database.write_bytes(original)
            with closing(sqlite3.connect(database)) as db, db:
                db.executescript(sql)
            self.assertEqual(self.command('map-anchor').returncode, 1)
            self.assertEqual(self.install_recover(registry=self.initial_registry, catalog=self.prepared_catalog).returncode, 1)
            self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)
        database.write_bytes(original)

    def test_install_init_is_explicit_and_never_repeated(self):
        before = self.map_current()
        self.assertEqual(self.command('copy-install-init', self.current(), before).returncode, 1)
        self.assertEqual(self.map_current(), before)

    def test_install_catalog_rejects_actual_v3_reader(self):
        executable = os.environ.get('CDSE_COPY_INSTALL_OLD_READER')
        if not executable:
            self.skipTest('optional retained catalog-v3 reader binary unavailable')
        result = subprocess.run([executable, *self.args('map-anchor')[1:]], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 1)


for _name in vars(CopyPublicationTests):
    if _name.startswith('test_'):
        setattr(CopyInstallTests, _name, None)


class CopyInstalledOwnerTests(CopyInstallTests):
    def prepare_copy(self):
        self.prepare_install_catalog()
        before = self.map_current()
        self.plan.write_bytes(b'uncertain prior allocation')
        self.plan.chmod(0o600)
        self.assertEqual(self.copy_owner('--init-install').returncode, 1)
        self.assertEqual(self.map_current(), before)
        self.plan.unlink()  # Remove only this test-created non-plan sentinel.
        self.assertEqual(self.copy_owner('--init-install', token='00'*40).returncode, 1)
        result = self.copy_owner('--init-install')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.copy_owner('--init-install').returncode, 2)
        self.assertEqual(self.copy_owner('--prepare').returncode, 2)
        result = self.command('witness-advance', self.current(), self.map_current(), self.retained,
                              directory=self.witness)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.retained = result.stdout.decode().strip()
        self.approval['catalog'] = self.map_current()
        self.write_copy_approval()
        return CopyOwnerTests.prepare_copy(self)

    def install_prepare(self, **options):
        return self.publication('--prepare-install', **options)

    def install_prepared(self):
        result = self.install_prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.prepared_catalog = data['catalog']
        self.assertEqual(self.prepared_catalog, self.map_current())
        self.assertEqual(self.map_bind(name='inventory').returncode, 1)
        return self.prepared_catalog

    def owner_install(self, action='--install-status', *, registry=None, catalog=None,
                      digest=None, intent_digest=None, token=None, extra=(), env=None, include_current=True):
        args = [ADMIN, 'context-copy-plan', '--approval', str(self.approval_file),
                '--confirmed-offline', str(self.approval_file), '--registry-key-file', str(self.key),
                '--witness-directory', str(self.witness), '--witness-key-file', str(self.witness_key),
                '--retained-witness-token', token or self.retained, action,
                '--plan-digest', digest or self.digest, '--publication-digest', intent_digest or self.publication_digest]
        if include_current:
            args.extend(['--current-registry', registry or self.current(), '--current-catalog', catalog or self.map_current()])
        result = subprocess.run([*args, *extra], capture_output=True, timeout=30,
                                env=dict(os.environ, **(env or {})))
        for secret in ('fixture-source-key', str(self.authority), str(self.plan), str(self.export),
                       str(self.approval_file), str(self.org_key), 'copied-inventory'):
            self.assertNotIn(secret.encode(), result.stdout + result.stderr)
        if result.returncode:
            self.assertEqual(result.stdout, b'')
        return result

    def owner_accepted(self, action='--install-status', **options):
        result = self.owner_install(action, **options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split('=', 1) for line in result.stdout.decode().splitlines())

    def owner_advance(self):
        data = self.owner_accepted('--advance-install-witness')
        self.retained = data['witness-token']
        return data

    def install_web_entry(self):
        entry, _ = self.copy_web_entry()
        entry.update(candidateDirectory=self.candidate_directory.name, publicationFile=self.publication_plan.name,
                     publicationDigestFile='publication.digest', currentRegistryFile='current.registry',
                     currentCatalogFile='current.catalog')
        for name, value in [('publication.digest', self.publication_digest), ('current.registry', self.current()),
                            ('current.catalog', self.map_current())]:
            path = self.root / name
            path.write_text(value)
            path.chmod(0o600)
        return entry

    def test_web_admin_complete_install(self):
        self.check_web_install_outcome('copyInstallCompletions', 'completion', 'complete',
                                       'confirmedInstallCompletion', 'install-completed')

    def test_web_admin_abort_install(self):
        self.check_web_install_outcome('copyInstallAborts', 'abort', 'abort',
                                       'confirmedInstallAbort', 'install-aborted')

    def check_web_install_outcome(self, section, review_action, action, confirmation, outcome):
        self.install_prepared()
        entry = self.install_web_entry()
        catalog = {section: {'installation': entry}}
        target = f'/api/copy-plan/install-{review_action}-target'
        route = f'/api/copy-plan/{action}-install'
        selection = dict(copyPlan='installation')
        token = self.root / 'w0.token'
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)[section], ['installation'])
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 409)
            self.owner_advance()
            token.write_text(self.retained)
            review = post(target, selection)
            self.assertEqual(review['state'], 'install-prepared')
            self.assertEqual(review['witnessState'], 'current')
            self.assertEqual(review['registry'], self.current())
            self.assertEqual(review['catalog'], self.prepared_catalog)
            self.assertEqual(review['publicationPlanDigest'], self.publication_digest)
            approval = dict(selection, confirmedOffline=True, approvalId=review['approvalId'])
            approval[confirmation] = True
            post(route, approval, 403, Origin='http://other-host.example')
            post(route, approval | {'confirmedOffline': False}, 400)
            post(route, approval | {confirmation: False}, 400)
            post(route, approval | {'approvalId': 'stale'}, 409)
            post(route, approval | {'currentCatalog': self.map_current()}, 400)
            self.assertEqual(self.map_current(), self.prepared_catalog)
            self.assertFalse(self.installed_column.exists())
            witness = self.witness / 'witness.sqlite'
            before = witness.read_bytes()
            if action == 'abort':
                paths = [self.source_file, self.resources, self.candidate_file, self.destination_resources]
                originals = [path.read_bytes() for path in paths]
                self.installed_column.write_bytes(self.source_column_bytes)
                post(route, approval, 422)
                self.assertEqual(self.map_current(), self.prepared_catalog)
                self.installed_column.unlink()
            result = post(route, approval)
            if action == 'abort':
                self.assertEqual([path.read_bytes() for path in paths], originals)
                self.assertFalse(self.installed_column.exists())
                self.assertEqual(self.map_bind(name='inventory').returncode, 0)
            else:
                self.assert_installed()
            self.assertEqual(witness.read_bytes(), before)
            self.assertEqual(result, dict(state=outcome, catalog=self.map_current(),
                                          witnessState='advance-required', contextAuthentication='absent'))
            post(route, approval, 422)
            (self.root / 'current.catalog').write_text(self.map_current())
            post(target, selection, 409)
            self.assertEqual(self.owner_accepted()['state'], outcome)
            self.assertEqual(self.map_current(), result['catalog'])

    def test_web_admin_install_witness(self):
        self.install_prepared()
        entry = self.install_web_entry()
        catalog = {'copyInstallAdvances': {'installation': entry}}
        target = '/api/copy-plan/install-witness-target'
        advance = '/api/copy-plan/advance-install-witness'
        selection = dict(copyPlan='installation')
        token = self.root / 'w0.token'
        pin = self.root / 'current.catalog'
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyInstallAdvances'], ['installation'])
            post(target, selection, 401, Authorization='Bearer invalid')
            for state in ('install-prepared', 'install-completed'):
                review = post(target, selection)
                self.assertEqual(review['state'], state)
                self.assertEqual(review['witnessState'], 'advance-required')
                self.assertEqual(review['registry'], self.current())
                self.assertEqual(review['catalog'], self.map_current())
                self.assertEqual(review['publicationPlanDigest'], self.publication_digest)
                approval = dict(selection, confirmedOffline=True, confirmedInstallAdvance=True,
                                approvalId=review['approvalId'])
                post(advance, approval, 403, Origin='http://other-host.example')
                post(advance, approval | {'confirmedOffline': False}, 400)
                post(advance, approval | {'confirmedInstallAdvance': False}, 400)
                post(advance, approval | {'currentRegistry': self.current()}, 400)
                post(advance, approval | {'approvalId': 'stale'}, 409)
                pin.write_text(self.initial_catalog)
                post(advance, approval, 422)
                pin.write_text(self.map_current())
                self.assertEqual(self.owner_accepted()['witness-state'], 'advance-required')
                result = post(advance, approval)
                self.assertEqual(token.read_text().strip(), self.retained)
                post(advance, approval, 409)
                retry = post(target, selection)
                self.assertEqual(retry['witnessState'], 'already-advanced')
                self.assertEqual(post(advance, approval | {'approvalId': retry['approvalId']}), result)
                cli = self.owner_advance()
                self.assertEqual(result, dict(state='witness-advanced', catalog=cli['catalog'],
                                              witnessState='current', contextAuthentication='absent',
                                              witnessToken=cli['witness-token']))
                token.write_text(self.retained)
                if state == 'install-prepared':
                    self.owner_accepted('--complete-install')
                    pin.write_text(self.map_current())

    def test_web_admin_install_status(self):
        self.install_prepared()
        entry = self.install_web_entry()
        catalog = {'copyInstallStatuses': {'installation': entry}}
        route = '/api/copy-plan/install-status'
        selection = dict(copyPlan='installation', confirmedOffline=True)
        token = self.root / 'w0.token'
        pin = self.root / 'current.catalog'
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyInstallStatuses'], ['installation'])
            post(route, selection, 401, Authorization='Bearer invalid')
            post(route, selection, 403, Origin='http://other-host.example')
            post(route, selection | {'confirmedOffline': False}, 400)
            post(route, selection | {'currentCatalog': self.map_current()}, 400)
            post(route, selection | {'copyPlan': '../other'}, 400)
            pin.write_text(self.initial_catalog)
            post(route, selection, 422)
            pin.write_text(self.map_current())
            pin.chmod(0o644)
            post(route, selection, 400)
            pin.chmod(0o600)
            for state, witness in [('install-prepared', 'advance-required'), ('install-prepared', 'current'),
                                   ('install-completed', 'advance-required'), ('install-completed', 'current')]:
                if witness == 'current':
                    self.owner_advance()
                    token.write_text(self.retained)
                elif state == 'install-completed':
                    self.owner_accepted('--complete-install')
                    pin.write_text(self.map_current())
                paths = [self.authority / 'registry.sqlite', self.witness / 'witness.sqlite',
                         self.plan, self.publication_plan, self.source_file, self.resources]
                before = [path.read_bytes() for path in paths]
                cli = self.owner_accepted()
                self.assertEqual(cli['state'], state)
                self.assertEqual(cli['witness-state'], witness)
                self.assertEqual(post(route, selection), dict(state=state, witnessState=witness,
                                 catalog=cli['catalog'], contextAuthentication=cli['context-authentication']))
                self.assertEqual([path.read_bytes() for path in paths], before)

    def test_web_admin_prepare_install(self):
        entry, _ = self.copy_web_entry()
        pin = self.root / 'publication.digest'
        pin.write_text(self.publication_digest)
        pin.chmod(0o600)
        entry.update(candidateDirectory=self.candidate_directory.name, organizationKey=self.org_key.name,
                     publicationFile=self.publication_plan.name, publicationDigestFile=pin.name)
        catalog = {'copyInstallPreparations': {'installation': entry}}
        target = '/api/copy-plan/install-preparation-target'
        prepare = '/api/copy-plan/prepare-install'
        selection = dict(copyPlan='installation')
        paths = [self.plan, self.publication_plan, self.candidate_file, self.destination_resources,
                 self.source_file, self.resources, self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyInstallPreparations'], ['installation'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['catalog'], self.initial_catalog)
            self.assertEqual(review['publicationPlanDigest'], self.publication_digest)
            self.assertEqual(review['requestDigest'], self.intent['request-digest'])
            self.assertEqual(review['planDigest'], self.digest)
            approval = dict(selection, confirmedOffline=True, confirmedInstallPreparation=True,
                            approvalId=review['approvalId'])
            post(prepare, approval, 403, Origin='http://other-host.example')
            post(prepare, approval | {'confirmedOffline': False}, 400)
            post(prepare, approval | {'confirmedInstallPreparation': False}, 400)
            post(prepare, approval | {'publicationDigestFile': 'other'}, 400)
            post(prepare, approval | {'approvalId': 'stale'}, 409)
            pin.write_text('0' * 64)
            post(prepare, approval, 400)
            pin.write_text(self.publication_digest)
            token = self.root / 'w0.token'
            token.write_text(self.previous_retained)
            post(prepare, approval, 409)
            post(target, selection, 422)
            token.write_text(self.retained)
            self.assertEqual(self.map_current(), self.initial_catalog)
            result = post(prepare, approval)
            self.assertEqual(result, dict(state='install-prepared', catalog=self.map_current(),
                                          witnessState='advance-required', contextAuthentication='absent'))
            self.assertNotEqual(result['catalog'], self.initial_catalog)
            post(prepare, approval, 422)
            self.assertEqual(self.map_current(), result['catalog'])
            self.assertEqual(self.owner_accepted()['witness-state'], 'advance-required')
            self.assertEqual(self.map_bind(name='inventory').returncode, 1)
            self.assertEqual([path.read_bytes() for path in paths], before)
            self.assertFalse(self.installed_column.exists())

    def test_installed_owner_complete_and_explicit_advancement(self):
        witness = (self.witness / 'witness.sqlite').read_bytes()
        self.install_prepared()
        self.assertEqual((self.witness / 'witness.sqlite').read_bytes(), witness)
        paths = [self.authority / 'registry.sqlite', self.witness / 'witness.sqlite', self.plan,
                 self.publication_plan, self.source_file, self.candidate_file, self.resources, self.destination_resources]
        before = [path.read_bytes() for path in paths]
        self.assertEqual(self.owner_accepted()['witness-state'], 'advance-required')
        self.assertEqual([path.read_bytes() for path in paths], before)
        self.assertEqual(self.owner_install('--complete-install').returncode, 2)
        old = self.retained
        self.owner_advance()
        self.assertEqual(self.owner_install('--complete-install', token=old).returncode, 2)
        self.assertEqual(self.owner_accepted('--complete-install')['witness-state'], 'advance-required')
        self.assert_installed()
        finished = self.map_current()
        self.owner_accepted('--complete-install')  # Lost catalogue acknowledgement.
        self.assertEqual(self.map_current(), finished)
        self.owner_advance()
        self.assertEqual(self.owner_accepted()['witness-state'], 'current')
        self.owner_accepted('--complete-install')
        self.owner_advance()  # Exact current token is also idempotent.

    def test_installed_owner_complete_cbc(self):
        self.install_prepared()
        self.owner_advance()
        self.owner_accepted('--complete-install')
        self.assert_installed()

    def test_installed_owner_abort_keeps_candidates(self):
        self.install_prepared()
        self.assertEqual(self.owner_install('--abort-install').returncode, 2)
        self.owner_advance()
        self.assertEqual(self.owner_accepted('--abort-install')['state'], 'install-aborted')
        self.assertEqual(self.resources.read_bytes(), self.source_resources_bytes)
        self.assertTrue(self.candidate_file.exists())
        self.owner_accepted('--abort-install')
        self.assertEqual(self.owner_install('--complete-install').returncode, 1)
        self.owner_advance()

    def test_installed_owner_full_preflight_before_block(self):
        self.org_key.write_text('wrong-fixture-key')
        before = self.map_current()
        self.assertEqual(self.install_prepare().returncode, 1)
        self.assertEqual(self.map_current(), before)
        self.assertEqual(self.map_bind(name='inventory').returncode, 0)

    def test_installed_owner_preflight_rejects_reapproved_candidate(self):
        with closing(sqlite3.connect(self.destination_resources)) as db:
            db.execute("update documents set documentId='tampered' where id=4")
            db.commit()
        self.approval['destinationResourcesDigest'] = hashlib.sha256(self.destination_resources.read_bytes()).hexdigest()
        self.write_copy_approval()
        self.assertNotEqual(self.install_prepare().returncode, 0)
        self.assertEqual(self.map_current(), self.initial_catalog)

    def test_installed_owner_retained_evidence_required_after_consumption(self):
        self.install_prepared()
        self.owner_advance()
        self.owner_accepted('--complete-install')
        for path in (self.plan, self.publication_plan):
            original = path.read_bytes()
            path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
            for action in ('--install-status', '--complete-install', '--advance-install-witness'):
                self.assertEqual(self.owner_install(action).returncode, 1)
            path.write_bytes(original)
        self.owner_advance()

    def test_installed_owner_request_substitution_and_digest_guards(self):
        self.install_prepared()
        for changes in ({'digest': '00'*32}, {'intent_digest': '00'*32}, {'token': '00'*40},
                        {'registry': self.approval['registry']}, {'catalog': self.initial_catalog}):
            self.assertNotEqual(self.owner_install(**changes).returncode, 0)
        self.approval['destinationRegistration'][1] = 'another-document'
        self.write_copy_approval()
        self.assertEqual(self.owner_install().returncode, 1)

    def test_installed_owner_lost_witness_ack(self):
        self.install_prepared()
        previous = self.retained
        advanced = self.owner_advance()
        self.assertEqual(self.owner_accepted('--advance-install-witness', token=previous)['witness-token'],
                         advanced['witness-token'])
        self.owner_accepted('--complete-install')
        previous = self.retained
        advanced = self.owner_advance()
        self.assertEqual(self.owner_accepted('--advance-install-witness', token=previous)['witness-token'],
                         advanced['witness-token'])

    def test_installed_owner_interrupted_install_forward_only(self):
        for point in ('after-copy-create', 'after-copy-resources-install', 'after-commit'):
            with self.subTest(point=point):
                # Each checkpoint can resume the same job; a finished retry is safe.
                if point == 'after-copy-create':
                    self.install_prepared()
                    self.owner_advance()
                result = self.install_recover(env={('CDSE_CONTEXT_OFFLINE_CRASH' if point == 'after-copy-create'
                                                                     else 'CDSE_CONTEXT_MANAGER_CRASH'): point})
                self.assertEqual(result.returncode, 86, result.stderr)
                if point != 'after-commit':
                    self.assertEqual(self.owner_install('--abort-install').returncode, 1)
                self.owner_accepted()
        self.owner_accepted('--complete-install')
        self.assert_installed()
        self.owner_advance()

    def test_installed_owner_partial_prepare_ack(self):
        # Fault injection stays in the fixture; the production owner resumes it.
        result = CopyInstallTests.install_prepare(self, env={'CDSE_CONTEXT_MANAGER_CRASH': 'after-commit'})
        self.assertEqual(result.returncode, 86, result.stderr)
        self.assertEqual(self.install_prepare().returncode, 2)
        self.assertEqual(self.owner_accepted()['state'], 'install-prepared')
        self.owner_advance()
        self.owner_accepted('--complete-install')
        self.assert_installed()

    def test_installed_owner_unknown_artifact_retains_block(self):
        self.install_prepared()
        self.owner_advance()
        self.installed_column.write_bytes(b'unrecognized')
        self.installed_column.chmod(0o600)
        self.assertEqual(self.owner_install('--complete-install').returncode, 1)
        self.assertEqual(self.owner_install('--abort-install').returncode, 1)
        self.assertEqual(self.map_bind(name='inventory').returncode, 1)

    def test_installed_owner_current_pins_are_explicit_and_action_isolated(self):
        self.install_prepared()
        self.assertEqual(self.owner_install(include_current=False).returncode, 1)
        self.assertEqual(self.owner_install(registry='invalid').returncode, 1)
        self.assertEqual(self.owner_install(catalog='invalid').returncode, 1)
        for extra in (('--org-key-file', str(self.org_key)), ('--current-catalog', self.map_current()),
                      ('--status',), ('--approved-registry', self.current())):
            self.assertEqual(self.owner_install(extra=extra).returncode, 1)
        for schema in (1, 2, 3, 4, 5):
            self.approval['schema'] = schema
            self.write_copy_approval()
            self.assertEqual(self.owner_install().returncode, 1)

    def test_installed_owner_receipt_expires_after_later_catalog(self):
        self.install_prepared()
        self.owner_advance()
        self.owner_accepted('--complete-install')
        self.owner_advance()
        self.assertEqual(self.map_store(self.cells, name='other-view', resource=self.cells[0][0]).returncode, 0)
        self.assertEqual(self.owner_install().returncode, 1)
        self.assertEqual(self.owner_install('--advance-install-witness').returncode, 1)


for _name in vars(CopyInstallTests):
    if _name.startswith('test_'):
        setattr(CopyInstalledOwnerTests, _name, None)


if __name__ == '__main__':
    unittest.main()
