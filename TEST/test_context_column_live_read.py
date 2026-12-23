#!/usr/bin/env python3
"""Exercise the witnessed reader through the real DEBUG HTTPS server."""
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import time
import unittest
from urllib.parse import urlencode

import test_context_column_read_cli as read_cli
from test_context_crypto import available
from test_context_column import PAYLOAD
from test_context_owner import checkpoint_args, witness_custody_record, witness_key_id
from web_admin_client import serve_web_admin


SERVER = Path(os.environ.get('CDSE_CONTEXT_LIVE_SERVER', './CaumeDSE-debug-tests')).resolve()
CERTS = Path(__file__).resolve().parent / 'testCertAuth'
ROUTE = '/organizations/EngineOrg/storage/EngineStorage/documentTypes/file.csv.cdse-v2/documents/released/contentRows'
PLAINTEXT = b'fixture-alpha'


@unittest.skipUnless(available(), 'requires the V2 provider')
class LiveReadTests(read_cli.ReleasedReadCommandTests):
    registration_org = 'EngineOrg'
    registration_storage = 'EngineStorage'

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        capabilities = json.loads(subprocess.check_output([SERVER, '--capabilities'], timeout=15))
        if not capabilities['debugBuild']:
            raise unittest.SkipTest('requires a DEBUG server with an isolated data directory')

    def setUp(self):
        self.use_profiled_export = self._testMethodName == 'test_active_catalog_requires_exact_released_registration'
        super().setUp()
        self.data = self.root / 'engine'
        self.data.mkdir(mode=0o700)
        for name in ('ca.pem', 'server.pem', 'server.key'):
            shutil.copyfile(CERTS / name, self.data / name)
        chain = self.private('client.pem', (CERTS / 'engineAdmin.pem').read_bytes() +
                             (CERTS / 'engineOrg.pem').read_bytes())
        self.ca = ssl.create_default_context(cafile=CERTS / 'ca.pem')
        self.client = ssl.create_default_context(cafile=CERTS / 'ca.pem')
        self.client.load_cert_chain(chain, CERTS / 'engineAdmin.key')
        self.key = None
        self.environment = {
            'CDSE_V2_READ_ENABLED': '1',
            'CDSE_V2_READ_ORG': 'EngineOrg',
            'CDSE_V2_READ_STORAGE': 'EngineStorage',
            'CDSE_V2_READ_DOCUMENT': 'released',
            'CDSE_V2_READ_DEPLOYMENT': self.anchor.deployment,
            'CDSE_V2_READ_ORGANIZATION': self.anchor.organization,
            'CDSE_V2_READ_REGISTRY_DIRECTORY': str(self.authority),
            'CDSE_V2_READ_WITNESS_DIRECTORY': str(self.witness),
            'CDSE_V2_READ_SOURCE_EXPORT': str(self.source_root),
            'CDSE_V2_READ_PUBLISHED_EXPORT': str(self.published),
            'CDSE_V2_READ_RELEASE_ENVELOPE': str(self.global_path),
            'CDSE_V2_READ_RELEASE_DIGEST': self.global_pin,
            'CDSE_V2_READ_WITNESS_TOKEN': self.final_token,
            'CDSE_V2_READ_REGISTRY_KEY_FILE': str(self.registry_key),
            'CDSE_V2_READ_WITNESS_KEY_FILE': str(self.witness_key),
            'CDSE_V2_READ_PASSWORD_FILE': str(self.password_file),
        }

    @contextmanager
    def server(self, protocol='https', **overrides):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        env = dict(os.environ, **self.environment)
        env.pop('CDSE_V2_READ_WITNESS_TOKEN_FILE', None)
        env.pop('CDSE_V2_READ_WITNESS_KEY_ID_FILE', None)
        env.pop('CDSE_V2_READ_WITNESS_CUSTODY_FILE', None)
        env['CDSE_DEBUG_TEST_SKIP_AUTHZ'] = '0'
        env['CDSE_V2_READ_CATALOG'] = '0'
        env[f'CDSE_DEBUG_TEST_{protocol.upper()}_PORT'] = str(port)
        for name, value in overrides.items():
            if value is None:
                env.pop(name, None)
            else:
                env[name] = value
        log = self.root / 'live-service.log'
        with log.open('wb') as stream:
            process = subprocess.Popen(
                [SERVER, '--web-service', protocol, '--data-dir', self.data],
                env=env, stdout=stream, stderr=subprocess.STDOUT,
            )
            try:
                marker = f'{protocol.upper()} server started on port {port}.'.encode()
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline and process.poll() is None:
                    startup = log.read_bytes()
                    if marker in startup:
                        if self.key is None:
                            match = re.search(rb'Default Admin orgKey\s*:\s*(\S+)', startup)
                            self.assertIsNotNone(match, 'fixture administrator key missing')
                            self.key = match.group(1).decode()
                        break
                    time.sleep(0.05)
                else:
                    self.fail(f'{protocol} fixture server did not start (exit {process.poll()})')
                yield port
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                log_bytes = log.read_bytes()
                for marker in (PLAINTEXT, PLAINTEXT.hex().encode(), b'AddressSanitizer',
                               b'LeakSanitizer', b'UndefinedBehaviorSanitizer', b'runtime error:'):
                    self.assertFalse(marker in log_bytes, f'unexpected marker in server log: {marker!r}')
                self.assertEqual(process.returncode, 0, 'fixture server did not exit cleanly')

    def request(self, port, row='1', *, route=ROUTE, method='GET', extra=(), tls=True, cert=True):
        query = urlencode([('userId', 'EngineAdmin'), ('orgId', 'EngineOrg'), ('orgKey', self.key), *extra])
        if tls:
            connection = http.client.HTTPSConnection('localhost', port, timeout=60,
                                                     context=self.client if cert else self.ca)
        else:
            connection = http.client.HTTPConnection('localhost', port, timeout=60)
        try:
            connection.request(method, f'{route}/{row}?{query}')
            response = connection.getresponse()
            return response.status, dict(response.headers), response.read()
        finally:
            connection.close()

    def assert_refused(self, response, statuses):
        status, headers, body = response
        self.assertIn(status, statuses, body)
        self.assertEqual(headers.get('Cache-Control'), 'no-store')
        self.assertNotIn(b'valueHex', body)
        self.assertNotIn(PLAINTEXT.hex().encode(), body)

    def test_floor_two_copy_preview_and_witnessed_allocation_payload_cbc(self):
        self.finalize_renamed_delete = True
        super().test_floor_two_copy_preview_and_witnessed_allocation()

    def check_floor_two_renamed_https(self, active, reviewed, response, manager, witness,
                                    old_token, new_token, new_name, options, password_file):
        old_data, old_key = self.data, self.key
        self.data, self.key = active.parent, 'fixture-source-key'
        for name in ('ca.pem', 'server.pem', 'server.key'):
            shutil.copyfile(old_data / name, self.data / name)
        route = ROUTE.replace('/released/', f'/{new_name}/')
        old_route = ROUTE.replace('/released/', '/fixture-copy/')
        digest = dict(line.split('=', 1) for line in response.decode().splitlines())['live-read-digest']
        settings = {
            'CDSE_DEFAULT_ENC_ALG': self.metadata_profile,
            'CDSE_V2_READ_CATALOG': 'floor2',
            'CDSE_V2_READ_DOCUMENT': new_name,
            'CDSE_V2_READ_FLOOR2_IMAGE': str(options['destination_image']),
            'CDSE_V2_READ_FLOOR2_REGISTRATION': str(reviewed),
            'CDSE_V2_READ_FLOOR2_MAP': options['destination_map'],
            'CDSE_V2_READ_REGISTRY_DIRECTORY': str(manager),
            'CDSE_V2_READ_WITNESS_DIRECTORY': str(witness),
            'CDSE_V2_READ_WITNESS_TOKEN': new_token,
            'CDSE_V2_READ_RELEASE_DIGEST': digest,
            'CDSE_V2_READ_PASSWORD_FILE': str(password_file),
        }
        try:
            with self.server(**settings) as port:
                status, headers, body = self.request(port, route=route)
                self.assertEqual((status, headers.get('Cache-Control'), json.loads(body)),
                                 (200, 'no-store', {'valueHex': PLAINTEXT.hex()}))
                self.assert_refused(self.request(port, route=old_route), (404,))
                self.assert_refused(self.request(port, route=route, cert=False), (401, 403))
                with closing(sqlite3.connect(active)) as db, db:
                    db.execute('UPDATE documents SET id=id+100')
                self.assert_refused(self.request(port, route=route), (503,))
            with self.server(**(settings | {'CDSE_V2_READ_WITNESS_TOKEN': old_token})) as port:
                self.assert_refused(self.request(port, route=route), (503,))
        finally:
            with closing(sqlite3.connect(active)) as db:
                self.assertEqual(db.execute('PRAGMA journal_mode=DELETE').fetchone()[0], 'delete')
            self.data, self.key = old_data, old_key

    def check_floor_two_registration_preview(self, destination, previous_token, token, catalog_options, step, target_password_file):
        active, snapshot, digest, retire_current, alternate, alternate_name = super().check_floor_two_registration_preview(
            destination, previous_token, token, catalog_options, step, target_password_file)
        for name in ('ca.pem', 'server.pem', 'server.key'):
            shutil.copyfile(self.data / name, active.parent / name)
        self.data = active.parent
        self.key = 'fixture-source-key'
        route = ROUTE.replace('/released/', '/fixture-copy/')
        alternate_route = ROUTE.replace('/released/', f'/{alternate_name}/')
        settings = {
            'CDSE_DEFAULT_ENC_ALG': self.metadata_profile,
            'CDSE_V2_READ_CATALOG': 'floor2',
            'CDSE_V2_READ_DOCUMENT': 'fixture-copy',
            'CDSE_V2_READ_FLOOR2_IMAGE': str(destination),
            'CDSE_V2_READ_FLOOR2_REGISTRATION': str(snapshot),
            'CDSE_V2_READ_FLOOR2_MAP': catalog_options['destination_map'],
            'CDSE_V2_READ_RELEASE_DIGEST': digest,
            'CDSE_V2_READ_WITNESS_TOKEN': token,
            'CDSE_V2_READ_PASSWORD_FILE': str(target_password_file),
            'CDSE_V2_READ_SOURCE_EXPORT': '',
            'CDSE_V2_READ_PUBLISHED_EXPORT': '',
            'CDSE_V2_READ_RELEASE_ENVELOPE': '',
        }
        for override in ({'CDSE_V2_READ_WITNESS_TOKEN': previous_token},
                         {'CDSE_V2_READ_RELEASE_DIGEST': '00' * 32},
                         {'CDSE_V2_READ_PASSWORD_FILE': str(self.password_file)}):
            with self.server(**(settings | override)) as port:
                self.assert_refused(self.request(port, route=route), (503,))
        with self.server(protocol='http', **settings) as port:
            self.assert_refused(self.request(port, route=route, tls=False), (401, 403))
        retained = self.private('floor-two-witness.token', token.encode() + b'\n')
        key_id = self.private('floor-two-key.id', witness_key_id(b'w' * 32).hex().encode() + b'\n')
        settings.update(CDSE_V2_READ_WITNESS_TOKEN=None, CDSE_V2_READ_WITNESS_TOKEN_FILE=str(retained))
        settings['CDSE_V2_READ_WITNESS_KEY_ID_FILE'] = str(key_id)
        with self.server(**settings) as port:
            def accepted(row, expected):
                status, headers, body = self.request(port, row, route=route)
                self.assertEqual(status, 200, body)
                self.assertEqual(headers.get('Cache-Control'), 'no-store')
                self.assertEqual(json.loads(body), {'valueHex': expected.hex()})

            accepted('1', PLAINTEXT)
            accepted('2', b'fixture-beta')
            self.assert_refused(self.request(port, route=route, cert=False), (401, 403))
            self.assert_refused(self.request(port), (404,))
            self.assert_refused(self.request(port, '999', route=route), (503,))
            with closing(sqlite3.connect(active)) as db:
                self.assertEqual(db.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
                row = db.execute('SELECT * FROM documents').fetchone()
                insert = 'INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')'
                with db:
                    db.execute('PRAGMA user_version=42')
                accepted('1', PLAINTEXT)
                with db:
                    db.execute(insert, (row[0] + 1, *row[1:]))
                self.assert_refused(self.request(port, route=route), (503,))
                with db:
                    db.execute('DELETE FROM documents')
                self.assert_refused(self.request(port, route=route), (404,))
                with db:
                    db.execute(insert, row)
            original = snapshot.read_bytes()
            snapshot.write_bytes(original + b'\0')
            self.assert_refused(self.request(port, route=route), (503,))
            snapshot.write_bytes(original)
            accepted('1', PLAINTEXT)
            with closing(sqlite3.connect(alternate)) as db:
                alternate_row = db.execute('SELECT * FROM documents WHERE id=2').fetchone()
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('DELETE FROM documents WHERE id=?', (row[0],))
                db.execute(insert, (row[0], *alternate_row[1:]))
            self.assert_refused(self.request(port, route=route), (503,))
            self.assert_refused(self.request(port, route=alternate_route), (404,))
        alternate_settings = settings | {'CDSE_V2_READ_DOCUMENT': alternate_name,
                                         'CDSE_V2_READ_FLOOR2_REGISTRATION': str(alternate)}
        with self.server(**alternate_settings) as port:
            self.assert_refused(self.request(port, route=alternate_route), (503,))
        with closing(sqlite3.connect(active)) as db:
            self.assertEqual(db.execute('PRAGMA journal_mode=DELETE').fetchone()[0], 'delete')
            with db:
                db.execute('DELETE FROM documents WHERE id=?', (row[0],))
                db.execute(insert, row)
        retire_current()
        with self.server(**settings) as port:
            self.assert_refused(self.request(port, route=route), (404,))
            held = destination.with_name('held.sqlite')
            destination.rename(held)
            try:
                self.private(str(destination.relative_to(self.root)), held.read_bytes())
                self.assert_refused(self.request(port, route=route), (503,))
            finally:
                os.replace(held, destination)

    def test_live_release_checks_scope_authorization_and_physical_identity(self):
        before = self.authority_files()
        with self.server() as port:
            for row, expected in [('1', PLAINTEXT), ('2', b'fixture-beta')]:
                status, headers, body = self.request(port, row)
                self.assertEqual(status, 200, body)
                self.assertEqual(headers.get('Content-Type'), 'application/json')
                self.assertEqual(headers.get('Cache-Control'), 'no-store')
                self.assertEqual(json.loads(body), {'valueHex': expected.hex()})
            self.assert_refused(self.request(port, cert=False), (401, 403))
            self.assert_refused(self.request(port, route=ROUTE.replace('/released/', '/other/')), (404,))
            self.assert_refused(self.request(port, route=ROUTE.replace('/contentRows', '/contentColumns')), (404,))
            self.assert_refused(self.request(port, method='DELETE'), (405,))
            for row in ('0', '1.0', '9223372036854775808'):
                self.assert_refused(self.request(port, row), (400,))
            self.assert_refused(self.request(port, extra=(('passwordFile', 'unrecognized'),)), (400,))
            self.assert_refused(self.request(port, '999'), (503,))
            roles = '/organizations/EngineOrg/users/EngineAdmin/roleTables'
            status, _, body = self.request(port, 'contentRows', route=roles, method='PUT',
                                           extra=(('*_get', '0'),))
            self.assertEqual(status, 200, body)
            self.assert_refused(self.request(port), (403,))
            status, _, body = self.request(port, 'contentRows', route=roles, method='PUT',
                                           extra=(('*_get', '1'),))
            self.assertEqual(status, 200, body)
            self.assertEqual(self.authority_files(), before)
            image = self.published / 'candidate.sqlite'
            os.replace(self.private('replacement', image.read_bytes()), image)
            self.assert_refused(self.request(port), (503,))

    def test_live_reader_requires_explicit_enablement_and_independent_pins(self):
        for overrides, status in (
            ({'CDSE_V2_READ_ENABLED': '0'}, 404),
            ({'CDSE_V2_READ_RELEASE_DIGEST': '00' * 32}, 503),
            ({'CDSE_V2_READ_WITNESS_TOKEN': self.acknowledged}, 503),
            ({'CDSE_DEBUG_TEST_SKIP_AUTHZ': '1'}, 403),
        ):
            with self.subTest(overrides=overrides), self.server(**overrides) as port:
                self.assert_refused(self.request(port), (status,))
        with self.server(protocol='http') as port:
            self.assert_refused(self.request(port, tls=False), (401, 403))

    def test_live_reader_rechecks_private_witness_token_file(self):
        before = self.authority_files()
        token = self.final_token.encode()
        retained = self.private('https-witness.token', token + b'\n')
        settings = dict(CDSE_V2_READ_WITNESS_TOKEN=None, CDSE_V2_READ_WITNESS_TOKEN_FILE=str(retained))

        def accepted(port):
            status, headers, body = self.request(port)
            self.assertEqual(status, 200, body)
            self.assertEqual(headers.get('Cache-Control'), 'no-store')
            self.assertEqual(json.loads(body), {'valueHex': PLAINTEXT.hex()})

        with self.server(**settings) as port:
            accepted(port)
            retained.unlink()
            self.assert_refused(self.request(port), (503,))
            retained.symlink_to(self.private('alias-target.token', token))
            self.assert_refused(self.request(port), (503,))
            retained.unlink()
            self.private(retained.name, self.acknowledged.encode())
            self.assert_refused(self.request(port), (503,))
            for value in (token + b'\r\n', token + b'\0', b'0' * 80):
                retained.write_bytes(value)
                self.assert_refused(self.request(port), (503,))
            retained.write_bytes(token)
            retained.chmod(0o644)
            self.assert_refused(self.request(port), (503,))
            retained.chmod(0o600)
            accepted(port)
            self.assert_refused(self.request(port, cert=False), (401, 403))

        embedded = self.private(str(self.witness.relative_to(self.root) / 'embedded.token'), token)
        for override in ({'CDSE_V2_READ_WITNESS_TOKEN': self.final_token},
                         {'CDSE_V2_READ_WITNESS_TOKEN': ''},
                         {'CDSE_V2_READ_WITNESS_TOKEN_FILE': str(embedded)},
                         {'CDSE_V2_READ_WITNESS_TOKEN_FILE': None}):
            with self.subTest(override=override), self.server(**(settings | override)) as port:
                self.assert_refused(self.request(port), (503,))
        self.assertEqual(self.authority_files(), before)

    def test_live_reader_requires_the_retained_key_id_after_witness_cutover(self):
        retained = self.private('cutover-witness.token', self.final_token.encode() + b'\n')
        current_id = witness_key_id(b'w' * 32).hex().encode()
        next_id = witness_key_id(b'n' * 32).hex().encode()
        pin = self.private('cutover-key.id', current_id + b'\n')
        new_key = self.private('cutover-witness.key', (b'n' * 32).hex().encode())
        rotated = self.root / 'cutover-witness'
        before = self.authority_files()

        def checkpoint(*, witness=self.witness, key=self.witness_key, **options):
            return self.invoke(checkpoint_args(self.authority, witness, self.anchor.deployment,
                                               self.anchor.organization, self.registry_key, key, retained,
                                               witness_key_id_file=pin, **options))

        preview = checkpoint(new_witness_key=new_key)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        approval = preview.stdout.decode().splitlines()[-1].removeprefix('rotation-digest=')
        staged = checkpoint(new_witness_key=new_key, stage=(rotated, approval))
        self.assertEqual(staged.returncode, 0, staged.stderr)

        def accepted(port):
            status, headers, body = self.request(port)
            self.assertEqual(status, 200, body)
            self.assertEqual(headers.get('Cache-Control'), 'no-store')
            self.assertEqual(json.loads(body), {'valueHex': PLAINTEXT.hex()})

        settings = dict(CDSE_V2_READ_WITNESS_TOKEN=None, CDSE_V2_READ_WITNESS_TOKEN_FILE=str(retained),
                        CDSE_V2_READ_WITNESS_KEY_ID_FILE=str(pin))
        with self.server(**settings) as port:
            accepted(port)
            retained_result = checkpoint(new_witness_key=new_key, stage=(rotated, approval), retain_key_id=True)
            self.assertEqual(retained_result.returncode, 0, retained_result.stderr)
            self.assertEqual(pin.read_bytes(), next_id + b'\n')
            self.assert_refused(self.request(port), (503,))

        rejected = checkpoint()
        self.assertEqual((rejected.returncode, rejected.stdout), (2, b''), rejected.stderr)
        verified = checkpoint(witness=rotated, key=new_key)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn(b'witness-token=' + self.final_token.encode() + b'\n', verified.stdout)
        settings.update(CDSE_V2_READ_WITNESS_DIRECTORY=str(rotated), CDSE_V2_READ_WITNESS_KEY_FILE=str(new_key))
        with self.server(**settings) as port:
            accepted(port)
            pin.unlink()
            self.assert_refused(self.request(port), (503,))
            self.private(pin.name, next_id + b'\0')
            self.assert_refused(self.request(port), (503,))
            os.replace(self.private('verified-key.id', next_id), pin)
            accepted(port)
            self.assert_refused(self.request(port, cert=False), (401, 403))
        self.assertEqual(self.authority_files(), before)

    def test_live_reader_rechecks_scoped_custody_across_key_cutover(self):
        deployment, organization = self.anchor.deployment, self.anchor.organization
        current_id, next_id = (witness_key_id(key).hex() for key in (b'w' * 32, b'n' * 32))
        body = witness_custody_record(deployment, organization, self.final_token, current_id)
        custody = self.private('https-witness.custody', body)
        new_key = self.private('https-rotation.key', (b'n' * 32).hex().encode())
        rotated = self.root / 'https-rotated-witness'
        before = self.authority_files()

        def rotate(expected=0, **options):
            result = self.invoke(checkpoint_args(self.authority, self.witness, deployment, organization,
                                                 self.registry_key, self.witness_key, None,
                                                 new_witness_key=new_key, custody=custody, **options))
            self.assertEqual(result.returncode, expected, result.stderr)
            if expected:
                self.assertEqual(result.stdout, b'')
            return result.stdout

        def accepted(port):
            status, headers, payload = self.request(port)
            self.assertEqual(status, 200, payload)
            self.assertEqual(headers.get('Cache-Control'), 'no-store')
            self.assertEqual(json.loads(payload), {'valueHex': PLAINTEXT.hex()})

        approval = rotate().decode().splitlines()[-1].removeprefix('rotation-digest=')
        rotate(stage=(rotated, approval))
        settings = dict(CDSE_V2_READ_WITNESS_TOKEN=None, CDSE_V2_READ_WITNESS_CUSTODY_FILE=str(custody))
        staged_args = checkpoint_args(self.authority, rotated, deployment, organization, self.registry_key,
                                      new_key, None, custody=custody)
        premature = self.invoke(staged_args)
        self.assertEqual((premature.returncode, premature.stdout), (2, b''), premature.stderr)
        with self.server(**settings, CDSE_V2_READ_WITNESS_DIRECTORY=str(rotated),
                         CDSE_V2_READ_WITNESS_KEY_FILE=str(new_key)) as port:
            self.assert_refused(self.request(port), (503,))
        with self.server(**settings) as port:
            accepted(port)
            custody.unlink()
            self.assert_refused(self.request(port), (503,))
            for record in (witness_custody_record(deployment, 'ff' * 16, self.final_token, current_id),
                           witness_custody_record(deployment, organization, self.acknowledged, current_id),
                           body):
                os.replace(self.private('replacement.custody', record), custody)
                if record != body:
                    self.assert_refused(self.request(port), (503,))
            accepted(port)
            rotate(2, stage=(rotated, '0' * 64), retain_key_id=True)
            self.assertEqual(custody.read_bytes(), body)
            receipt = rotate(stage=(rotated, approval), retain_key_id=True)
            successor = witness_custody_record(deployment, organization, self.final_token, next_id)
            self.assertEqual(custody.read_bytes(), successor)
            installed = custody.stat().st_ino
            self.assertEqual(rotate(stage=(rotated, approval), retain_key_id=True), receipt)
            self.assertEqual(custody.stat().st_ino, installed)
            self.assert_refused(self.request(port), (503,))

        verified = self.invoke(staged_args)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        restored_registry = self.root / 'restored-rotated-registry'
        restored_witness = self.root / 'restored-rotated-witness'
        shutil.copytree(self.authority, restored_registry)
        shutil.copytree(rotated, restored_witness)
        restored = self.invoke(checkpoint_args(restored_registry, restored_witness, deployment, organization,
                                               self.registry_key, new_key, None, custody=custody))
        self.assertEqual((restored.returncode, restored.stdout), (0, verified.stdout), restored.stderr)
        with self.server(**settings, CDSE_V2_READ_REGISTRY_DIRECTORY=str(restored_registry),
                         CDSE_V2_READ_WITNESS_DIRECTORY=str(restored_witness),
                         CDSE_V2_READ_WITNESS_KEY_FILE=str(new_key)) as port:
            accepted(port)
            self.assert_refused(self.request(port, cert=False), (401, 403))
        for conflicts in ({'CDSE_V2_READ_WITNESS_TOKEN': ''},
                          {'CDSE_V2_READ_WITNESS_TOKEN_FILE': ''},
                          {'CDSE_V2_READ_WITNESS_KEY_ID_FILE': ''}):
            with self.server(**(settings | conflicts), CDSE_V2_READ_WITNESS_DIRECTORY=str(rotated),
                             CDSE_V2_READ_WITNESS_KEY_FILE=str(new_key)) as port:
                self.assert_refused(self.request(port), (503,))
        self.assertEqual(self.authority_files(), before)

    def initialize_catalog(self):
        setup = subprocess.run([PAYLOAD, self.data, 'init-test-engine'], env=self.reg_env,
                               capture_output=True, timeout=30)
        self.assertEqual(setup.returncode, 0, 'engine fixture initialization failed')
        self.key = 'fixture-source-key'
        self.registration_key = self.private('catalog.key', self.key.encode())
        active = self.data / 'ResourcesDB'
        active.chmod(0o600)
        return active

    def registration_args(self, *, retire=False, **overrides):
        fields = self.fields()
        options = dict(password_file=None, table=None, row=None, field=None,
                       active_resources=self.data / 'ResourcesDB', registration_key_file=self.registration_key,
                       metadata_profile=self.metadata_profile, org_resource_id=fields['organization_resource'],
                       storage_id=fields['storage_id'], document_id=fields['destination_document'])
        options.update(overrides)
        command = read_cli.UNREGISTER if retire else read_cli.REGISTER
        return [*command, *self.command_options(**options)]

    def change_registration(self, expected=0, *, retire=False, **overrides):
        result = self.invoke(self.registration_args(retire=retire, **overrides))
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertNotIn(self.key.encode(), result.stderr)
        self.assertNotIn(str(self.root).encode(), result.stderr)
        status = b'registration=absent\n' if retire else b'registration=present\n'
        self.assertEqual(result.stdout, b'' if expected else status)
        if not expected:
            self.assertEqual(result.stderr, b'')

    def approved_registration(self):
        published = self.published / 'ResourcesDB'
        with closing(sqlite3.connect(f'{published.as_uri()}?mode=ro', uri=True)) as db:
            return db.execute('SELECT * FROM documents WHERE id=?', (self.fields()['destination_row'],)).fetchone()

    def web_registration_entry(self):
        fields = self.fields()
        digest = self.private('register.digest', self.global_pin.encode() + b'\n')
        token = self.private('register.token', self.final_token.encode() + b'\n')
        return dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                    registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                    deployment=self.anchor.deployment, organization=self.anchor.organization,
                    sourceExport=self.source_root.name, publishedExport=self.published.name,
                    releaseEnvelope=self.global_path.name, releaseDigestFile=digest.name,
                    witnessTokenFile=token.name,
                    registration=dict(catalogDirectory=self.data.name, registrationKey=self.registration_key.name,
                                      metadataProfile=self.metadata_profile, orgResourceId=fields['organization_resource'],
                                      storageId=fields['storage_id'], documentId=fields['destination_document']))

    def test_web_admin_registers_reviewed_target_and_refuses_conflict(self):
        active = self.initialize_catalog()
        entry = self.web_registration_entry()
        approved = self.approved_registration()
        authority = self.authority_files()
        select_alias = {'release': 'released-export'}
        review_route = '/api/columnfile/registration-target'
        register_route = '/api/columnfile/register'
        with serve_web_admin(self, self.root, read_cli.ADMIN, {'columnReleases': {'released-export': entry}}) as (
                request, authorization, post):
            _, catalog = request('GET', '/api/catalog', **authorization)
            self.assertEqual(json.loads(catalog)['columnRegistrations'], ['released-export'])
            self.assertEqual(json.loads(catalog)['columnReleases'], [])
            before = active.read_bytes()
            target = post(review_route, select_alias)
            self.assertEqual({k: v for k, v in target.items() if k != 'approvalId'}, {
                'catalog': self.data.name, 'metadataProfile': self.metadata_profile,
                'orgResourceId': self.fields()['organization_resource'], 'storageId': self.fields()['storage_id'],
                'documentId': self.fields()['destination_document'],
            })
            payload = select_alias | dict(approvalId=target['approvalId'], confirmedOffline=True,
                                        confirmedRegistration=True)
            post(register_route, payload, 401, Authorization='Bearer invalid')
            post(register_route, payload, 403, Origin='http://other-host.example')
            post(register_route, payload | {'confirmedRegistration': False}, 400)
            post(register_route, payload | {'documentId': 'other'}, 400)
            replacement = active.with_name('original-resources')
            active.rename(replacement)
            shutil.copy2(replacement, active)
            post(register_route, payload, 409)
            active.unlink()
            replacement.rename(active)
            self.assertEqual(active.read_bytes(), before)
            for _ in range(2):
                self.assertEqual(post(register_route, payload), {'exitCode': 0, 'registration': 'present'})
            with closing(sqlite3.connect(active)) as db:
                rows = db.execute('SELECT * FROM documents').fetchall()
                self.assertEqual([row[1:] for row in rows], [approved[1:]])
                with db:
                    db.execute('UPDATE documents SET documentIdLookup=NULL, storageIdLookup=NULL, orgResourceIdLookup=NULL')
            conflicting = active.read_bytes()
            self.assertEqual(post(register_route, payload, 422)['exitCode'], 1)
            self.assertEqual(active.read_bytes(), conflicting)
        self.assertEqual(self.authority_files(), authority)

    def test_web_admin_removes_only_the_reviewed_registration(self):
        active = self.initialize_catalog()
        self.change_registration()
        entry = self.web_registration_entry()
        opted_in = entry | {'registration': entry['registration'] | {'allowUnregister': True}}
        catalog = {'columnReleases': {'released-export': opted_in, 'install-only': entry}}
        source = self.published / 'ResourcesDB'
        with closing(sqlite3.connect(f'{source.as_uri()}?mode=ro', uri=True)) as db:
            legacy = db.execute('SELECT * FROM documents WHERE id=?', (self.fields()['source_row'],)).fetchone()
        with closing(sqlite3.connect(active)) as db, db:
            registration = db.execute('SELECT * FROM documents').fetchone()
            legacy = (registration[0] + 1, *legacy[1:])
            db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in legacy) + ')', legacy)
        authority = self.authority_files()
        alias = {'release': 'released-export'}
        review_route = '/api/columnfile/unregistration-target'
        route = '/api/columnfile/unregister'
        with serve_web_admin(self, self.root, read_cli.ADMIN, catalog) as (request, authorization, post):
            _, response = request('GET', '/api/catalog', **authorization)
            self.assertEqual(json.loads(response)['columnUnregistrations'], ['released-export'])
            post(review_route, {'release': 'install-only'}, 400)
            review = post(review_route, alias)
            install = post('/api/columnfile/registration-target', alias)
            self.assertNotEqual(review['approvalId'], install['approvalId'])
            self.assertEqual(review['documentId'], self.fields()['destination_document'])
            payload = alias | dict(approvalId=review['approvalId'], confirmedOffline=True,
                                   confirmedUnregistration=True)
            before = active.read_bytes()
            post(route, payload, 401, Authorization='Bearer invalid')
            post(route, payload, 403, Origin='http://other-host.example')
            post(route, payload | {'confirmedUnregistration': False}, 400)
            post(route, payload | {'approvalId': install['approvalId']}, 409)
            self.assertEqual(active.read_bytes(), before)
            for _ in range(2):
                self.assertEqual(post(route, payload), {'exitCode': 0, 'registration': 'absent'})
                with closing(sqlite3.connect(active)) as db:
                    self.assertEqual(db.execute('SELECT * FROM documents').fetchall(), [legacy])
        self.assertEqual(self.authority_files(), authority)

    def test_active_catalog_requires_exact_released_registration(self):
        sibling = self.published / 'sibling.sqlite'
        self.assertEqual(sibling.read_bytes(), (self.source_root / sibling.name).read_bytes())
        self.assert_legacy_document_readback(sibling, self.companion_profiles[sibling.name])
        active = self.initialize_catalog()
        route = ROUTE.replace('/released/', f'/{self.fields()["destination_document"]}/')
        settings = dict(CDSE_V2_READ_CATALOG='1', CDSE_DEFAULT_ENC_ALG=self.metadata_profile)
        with self.server(**settings) as port:
            self.assert_refused(self.request(port, route=route), (404,))
            self.assert_refused(self.request(port), (404,))
        authority = self.authority_files()
        self.change_registration()
        before = active.read_bytes()
        self.change_registration()
        self.assertEqual(active.read_bytes(), before)
        self.assertEqual(self.authority_files(), authority)
        with closing(sqlite3.connect(active)) as db:
            row = db.execute('SELECT * FROM documents').fetchone()
        self.assertEqual(row[1:], self.approved_registration()[1:])
        insert = 'INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')'
        with self.server(**settings) as port:
            before = active.read_bytes()
            status, headers, body = self.request(port, route=route)
            self.assertEqual(status, 200, body)
            self.assertEqual(headers.get('Cache-Control'), 'no-store')
            self.assertEqual(json.loads(body), {'valueHex': PLAINTEXT.hex()})
            self.assertEqual(active.read_bytes(), before)
            self.assert_refused(self.request(port, route=route, cert=False), (401, 403))

            with closing(sqlite3.connect(active)) as db, db:
                db.execute(insert, (row[0] + 1, *row[1:]))
            self.assert_refused(self.request(port, route=route), (503,))
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('DELETE FROM documents WHERE id=?', (row[0] + 1,))
                db.execute("UPDATE documents SET partMAC='' WHERE id=?", (row[0],))
            self.assert_refused(self.request(port, route=route), (503,))
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('UPDATE documents SET partMAC=? WHERE id=?', (row[10], row[0]))
        self.change_registration(retire=True)
        before = active.read_bytes()
        self.change_registration(retire=True)
        self.assertEqual(active.read_bytes(), before)
        self.change_registration(2, retire=True, retained_witness_token=self.acknowledged)
        self.assertEqual(active.read_bytes(), before)
        self.assertEqual(self.authority_files(), authority)
        self.read_cell()
        with self.server(**settings) as port:
            self.assert_refused(self.request(port, route=route), (404,))

        with self.server(**settings, CDSE_V2_READ_WITNESS_TOKEN=self.acknowledged) as port:
            self.assert_refused(self.request(port, route=route), (503,))

    def test_registration_refuses_conflicts_and_rolls_back_busy_commit(self):
        active = self.initialize_catalog()
        before = active.read_bytes()
        wrong_key = self.private('wrong-catalog.key', b'invalid')
        alias = self.root / 'alias'
        alias.mkdir(mode=0o700)
        (alias / 'ResourcesDB').symlink_to(active)
        for status, options in (
            (2, {'retained_witness_token': self.acknowledged}),
            (1, {'release_digest': '00' * 32}),
            (1, {'registration_key_file': wrong_key}),
            (1, {'active_resources': self.published / 'ResourcesDB'}),
            (1, {'active_resources': alias / 'ResourcesDB'}),
        ):
            with self.subTest(status=status, options=options):
                self.change_registration(status, **options)
                self.assertEqual(active.read_bytes(), before)

        approved = self.approved_registration()
        insert = 'INSERT INTO documents VALUES (' + ','.join('?' for _ in approved) + ')'
        for rows in (
            [(*approved[:-3], None, None, None)],
            [(3, *approved[1:10], '', *approved[11:])],
            [approved, (3, *approved[1:])],
        ):
            with closing(sqlite3.connect(active)) as db, db:
                db.executemany(insert, rows)
            before = active.read_bytes()
            self.change_registration(1)
            self.change_registration(1, retire=True)
            self.assertEqual(active.read_bytes(), before)
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('DELETE FROM documents')
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('CREATE TRIGGER fixture_guard AFTER INSERT ON documents BEGIN SELECT 1; END')
        before = active.read_bytes()
        self.change_registration(1)
        self.assertEqual(active.read_bytes(), before)
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('DROP TRIGGER fixture_guard')
        with closing(sqlite3.connect(active)) as db:
            db.execute('PRAGMA journal_mode=DELETE').fetchone()
            before = active.read_bytes()
            db.execute('BEGIN')
            self.assertEqual(db.execute('SELECT count(*) FROM documents').fetchone()[0], 0)
            self.change_registration(1)
            self.assertEqual(active.read_bytes(), before)
            self.assertFalse(active.with_name('ResourcesDB-journal').exists())
            db.rollback()
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as output:
                lost = subprocess.run(self.registration_args(), stdout=output, stderr=subprocess.PIPE, timeout=90)
            self.assertEqual(lost.returncode, 1)
            self.assertIn(b'could not report registration status', lost.stderr)
            with closing(sqlite3.connect(active)) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM documents').fetchone()[0], 1)
        self.change_registration()
        with closing(sqlite3.connect(active)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM documents').fetchone()[0], 1)

    def test_offline_registration_metadata_cbc(self):
        active = self.initialize_catalog()
        self.change_registration()
        with closing(sqlite3.connect(active)) as db:
            row = db.execute('SELECT * FROM documents').fetchone()
        self.assertEqual(row[1:], self.approved_registration()[1:])

    def test_unregister_preserves_unrelated_rows_and_rolls_back(self):
        active = self.initialize_catalog()
        self.change_registration()
        source = self.published / 'ResourcesDB'
        with closing(sqlite3.connect(f'{source.as_uri()}?mode=ro', uri=True)) as db:
            legacy = db.execute('SELECT * FROM documents WHERE id=?', (self.fields()['source_row'],)).fetchone()
        with closing(sqlite3.connect(active)) as db, db:
            registration = db.execute('SELECT * FROM documents').fetchone()
            legacy = (registration[0] + 1, *legacy[1:])
            db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in legacy) + ')', legacy)
            db.execute('CREATE TABLE retained (id INTEGER REFERENCES documents(id) ON DELETE CASCADE)')
            db.execute('INSERT INTO retained VALUES (?)', (registration[0],))
        authority = self.authority_files()
        before = active.read_bytes()
        self.change_registration(2, retire=True, retained_witness_token=self.acknowledged)
        self.assertEqual(active.read_bytes(), before)
        self.change_registration(1, retire=True)
        self.assertEqual(active.read_bytes(), before)
        with closing(sqlite3.connect(active)) as db, db:
            self.assertEqual(db.execute('SELECT id FROM retained').fetchall(), [(registration[0],)])
            db.execute('DROP TABLE retained')
        with closing(sqlite3.connect(active)) as db:
            db.execute('PRAGMA journal_mode=DELETE').fetchone()
            before = active.read_bytes()
            db.execute('BEGIN')
            self.assertEqual(db.execute('SELECT count(*) FROM documents').fetchone()[0], 2)
            self.change_registration(1, retire=True)
            self.assertEqual(active.read_bytes(), before)
            self.assertFalse(active.with_name('ResourcesDB-journal').exists())
            db.rollback()
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as output:
                lost = subprocess.run(self.registration_args(retire=True), stdout=output,
                                      stderr=subprocess.PIPE, timeout=90)
            self.assertEqual(lost.returncode, 1)
            self.assertIn(b'could not report registration status', lost.stderr)
        else:
            self.change_registration(retire=True)
        with closing(sqlite3.connect(active)) as db:
            self.assertEqual(db.execute('SELECT * FROM documents').fetchall(), [legacy])
        before = active.read_bytes()
        self.change_registration(retire=True)
        self.assertEqual(active.read_bytes(), before)
        self.assertEqual(self.authority_files(), authority)

    def test_revocation_recovery_refuses_offline_and_both_https_reads(self):
        active = self.initialize_catalog()
        self.change_registration()
        document = self.fields()['destination_document']
        route = ROUTE.replace('/released/', f'/{document}/')
        deployment, organization = self.anchor.deployment, self.anchor.organization
        key_id = witness_key_id(b'w' * 32).hex()
        custody_dir = self.root / 'independent-custody'
        custody_dir.mkdir(mode=0o700)
        custody = self.private('independent-custody/current',
                               witness_custody_record(deployment, organization, self.final_token, key_id))
        settings = dict(CDSE_V2_READ_DOCUMENT=document, CDSE_DEFAULT_ENC_ALG=self.metadata_profile,
                        CDSE_V2_READ_WITNESS_TOKEN=None, CDSE_V2_READ_WITNESS_CUSTODY_FILE=str(custody))

        def checkpoint(registry, witness, **options):
            return self.invoke(checkpoint_args(registry, witness, deployment, organization, self.registry_key,
                                               self.witness_key, None, custody=custody, **options))

        restored_registry = self.root / 'pre-revocation-registry'
        restored_witness = self.root / 'pre-revocation-witness'
        shutil.copytree(self.authority, restored_registry)
        shutil.copytree(self.witness, restored_witness)
        restored_settings = dict(CDSE_V2_READ_REGISTRY_DIRECTORY=str(restored_registry),
                                 CDSE_V2_READ_WITNESS_DIRECTORY=str(restored_witness))
        old_checkpoint = checkpoint(restored_registry, restored_witness)
        self.assertEqual(old_checkpoint.returncode, 0, old_checkpoint.stderr)
        self.read_cell()
        for catalog in ('0', '1'):
            with self.server(**settings, **restored_settings, CDSE_V2_READ_CATALOG=catalog) as port:
                status, _, body = self.request(port, route=route)
                self.assertEqual(status, 200, body)
                self.assertEqual(json.loads(body), {'valueHex': PLAINTEXT.hex()})

        active_bytes = active.read_bytes()
        revocation = self.root / 'revocation.bin'
        options = dict(password_file=None, table=None, row=None, field=None, revocation_envelope=revocation)
        before = self.authority_files()
        registry = self.authority / 'registry.sqlite'
        other_slots = 'SELECT * FROM context_map_slots WHERE map_name<>? ORDER BY map_name, table_name, slot, field_name'
        with closing(sqlite3.connect(registry)) as db:
            preserved = db.execute(other_slots, (self.destination,)).fetchall()
        self.assertTrue(preserved)
        prepare = self.command_options(**options, retained_witness_token=self.acknowledged)
        rejected = self.invoke([*read_cli.REVOKE, 'prepare', *prepare])
        self.assertEqual((rejected.returncode, rejected.stdout), (2, b''))
        self.assertFalse(revocation.exists())
        prepared = self.invoke([*read_cli.REVOKE, 'prepare', *self.command_options(**options)])
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        approval = revocation.read_bytes()
        digest = hashlib.sha256(approval).hexdigest()
        self.assertEqual(prepared.stdout, f'revocation-digest={digest}\n'.encode())
        self.assertEqual(approval[:-40], b'CDSE-HKX-COLUMN-REVOCATION-v1\0' +
                         bytes.fromhex(self.global_pin + self.final_token))
        self.assertEqual(self.authority_files(), before)

        options['retained_witness_token'] = None
        complete = [*read_cli.REVOKE, 'complete']
        bad = self.invoke([*complete, *self.command_options(**options, revocation_digest='00' * 32)])
        self.assertEqual((bad.returncode, bad.stdout), (1, b''))
        changed = approval[:-1] + bytes([approval[-1] ^ 1])
        options['revocation_envelope'] = self.private('other-successor.bin', changed)
        bad = self.invoke([*complete, *self.command_options(**options,
                          revocation_digest=hashlib.sha256(changed).hexdigest())])
        self.assertEqual((bad.returncode, bad.stdout), (2, b''))
        self.assertEqual(self.authority_files(), before)

        options['revocation_envelope'] = revocation
        complete.extend(self.command_options(**options, revocation_digest=digest))
        with closing(sqlite3.connect(self.witness / 'witness.sqlite')) as db:
            db.execute('BEGIN IMMEDIATE')
            interrupted = self.invoke(complete)
            self.assertEqual((interrupted.returncode, interrupted.stdout), (1, b''))
            db.rollback()
        pending = self.authority_files()
        self.assertEqual(pending, (before[0], approval[-40:].hex(), before[2], before[3]))
        self.assertEqual(self.cli().returncode, 2)

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as output:
                lost = subprocess.run(complete, stdout=output, stderr=subprocess.PIPE, timeout=90)
            self.assertEqual(lost.returncode, 1)
            self.assertIn(b'could not write revocation results', lost.stderr)
        resumed = self.invoke(complete)
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        after = self.authority_files()
        result = dict(line.split('=', 1) for line in resumed.stdout.decode().splitlines())
        self.assertEqual(result['catalog'], after[1])
        self.assertEqual(int(result['witness-token'][:16], 16), int(self.final_token[:16], 16) + 1)
        retry = self.invoke(complete)
        self.assertEqual((retry.returncode, retry.stdout, retry.stderr), (0, resumed.stdout, b''))
        self.assertEqual(self.authority_files(), after)
        self.assertEqual((after[0], after[1], after[3]), (pending[0], pending[1], pending[3]))
        self.assertEqual(active.read_bytes(), active_bytes)
        with closing(sqlite3.connect(registry)) as db:
            tombstones = db.execute('SELECT name FROM context_maps WHERE active=0').fetchall()
            self.assertEqual(tombstones, [(self.destination,)])
            self.assertEqual(db.execute('SELECT count(*) FROM context_map_slots WHERE map_name=?',
                                        (self.destination,)).fetchone(), (0,))
            self.assertEqual(db.execute(other_slots, (self.destination,)).fetchall(), preserved)

        successor = result['witness-token']
        self.assertEqual(self.cli(retained_witness_token=self.final_token).returncode, 2)
        stale = checkpoint(self.authority, self.witness)
        self.assertEqual((stale.returncode, stale.stdout), (2, b''), stale.stderr)
        for catalog in ('0', '1'):
            with self.server(**settings, CDSE_V2_READ_CATALOG=catalog) as port:
                self.assert_refused(self.request(port, route=route), (503,))

        published = checkpoint(self.authority, self.witness, transition=(self.final_token, successor))
        self.assertEqual(published.returncode, 0, published.stderr)
        self.assertEqual(custody.read_bytes(), witness_custody_record(deployment, organization, successor, key_id))
        verified = checkpoint(self.authority, self.witness)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn(f'witness-token={successor}\n'.encode(), verified.stdout)
        self.assertEqual(self.cli(retained_witness_token=successor).returncode, 2)
        for registry_copy, witness_copy in ((restored_registry, restored_witness),
                                            (restored_registry, self.witness),
                                            (self.authority, restored_witness)):
            rejected = checkpoint(registry_copy, witness_copy)
            self.assertEqual((rejected.returncode, rejected.stdout), (2, b''), rejected.stderr)
        for catalog in ('0', '1'):
            for authority in ({}, restored_settings):
                with self.server(**settings, **authority, CDSE_V2_READ_CATALOG=catalog) as port:
                    self.assert_refused(self.request(port, route=route), (503,))


for _parent in LiveReadTests.__mro__[1:]:
    for _name in vars(_parent):
        if _name.startswith('test_') and _name not in vars(LiveReadTests):
            setattr(LiveReadTests, _name, None)


if __name__ == '__main__':
    unittest.main()
