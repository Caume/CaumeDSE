#!/usr/bin/env python3
"""Exercise the installed command with retained release evidence and private inputs."""
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import unittest
from contextlib import closing

import herradura_registry_contract as registry_contract
import test_context_column_released_read as released
from test_context_column import PAYLOAD
from test_context_manager import token
from test_context_owner import checkpoint_args, witness_key_preview_output
from test_context_frame import PASSWORD
from web_admin_client import serve_web_admin


ADMIN = str(Path(os.environ.get('CDSE_CONTEXT_OWNER_ADMIN', './caumedse-admin')).resolve())
COMMAND = [ADMIN, 'context-column-read']
REGISTER = [ADMIN, 'context-column-register']
UNREGISTER = [ADMIN, 'context-column-unregister']
REVOKE = [ADMIN, 'context-column-revoke']


class CommandTests(unittest.TestCase):
    def test_copy_preview_help_and_incomplete_invocation(self):
        args = [ADMIN, 'context-copy-plan']
        usage = subprocess.run([*args, '--help'], capture_output=True, timeout=30, check=True)
        for action in ('--preview-v2', '--status-v2', '--commit-v2', '--advance-v2-witness', '--bind-v2',
                       '--stage-v2', '--approve-staged-v2', '--verify-staged-v2', '--prepare-promotion-v2',
                       '--promote-v2', '--preview-v2-catalog', '--status-v2-catalog', '--commit-v2-catalog',
                       '--advance-v2-catalog-witness', '--read-v2-copy', '--preview-v2-registration',
                       '--apply-v2-registration', '--prepare-v2-live-read', '--retire-v2-registration',
                       '--preview-v2-delete', '--preview-v2-renamed-delete', '--apply-v2-delete', '--apply-v2-renamed-delete',
                       '--quarantine-v2-delete', '--finalize-v2-delete',
                       '--quarantine-v2-renamed-delete', '--finalize-v2-renamed-delete',
                       '--preview-v2-rename', '--apply-v2-rename',
                       '--advance-v2-rename-witness',
                       '--read-v2-renamed', '--prepare-v2-renamed-live-read',
                       '--preview-v2-catalog-revocation', '--revoke-v2-catalog'):
            self.assertIn(action.encode(), usage.stdout)
            result = subprocess.run([*args, action], capture_output=True, timeout=30)
            self.assertEqual((result.returncode, result.stdout), (1, b''))

    def test_revoke_help_and_incomplete_invocation(self):
        main = subprocess.run([ADMIN, '--help'], capture_output=True, timeout=30, check=True)
        self.assertIn(b'context-column-revoke --help', main.stdout)
        usage = subprocess.run([*REVOKE, '--help'], capture_output=True, timeout=30, check=True)
        for option in (b'--release-envelope', b'--release-digest', b'--retained-witness-token',
                       b'--revocation-envelope', b'--revocation-digest'):
            self.assertIn(option, usage.stdout)
        for action in ('prepare', 'complete', 'recover'):
            result = subprocess.run([*REVOKE, action], capture_output=True, timeout=30)
            self.assertEqual((result.returncode, result.stdout), (1, b''))

    def test_register_help_and_incomplete_invocation(self):
        main = subprocess.run([ADMIN, '--help'], capture_output=True, timeout=30, check=True)
        for command, outcome in ((REGISTER, b'present'), (UNREGISTER, b'absent')):
            with self.subTest(command=command[1]):
                self.assertIn(f'{command[1]} --help'.encode(), main.stdout)
                usage = subprocess.run([*command, '--help'], capture_output=True, timeout=30, check=True)
                for option in (b'--active-resources', b'--retained-witness-token', b'--registration-key-file',
                               b'registration=' + outcome):
                    self.assertIn(option, usage.stdout)
                bad = subprocess.run([*command, '--release-digest', '00' * 32], capture_output=True, timeout=30)
                self.assertEqual((bad.returncode, bad.stdout), (1, b''))

    def test_help_lists_installed_command_and_required_approvals(self):
        main = subprocess.run([ADMIN, '--help'], capture_output=True, timeout=30, check=True)
        self.assertIn(b'context-column-read --help', main.stdout)
        result = subprocess.run([*COMMAND, '--help'], capture_output=True, timeout=30, check=True)
        for option in (b'--release-digest', b'--retained-witness-token', b'--password-file'):
            self.assertIn(option, result.stdout)
        self.assertEqual(result.stderr, b'')

    def test_incomplete_or_unknown_invocations_emit_no_cell(self):
        for args in ([], ['--table'], ['--password', 'literal-test-value'], ['--help', 'extra']):
            with self.subTest(args=args):
                result = subprocess.run([*COMMAND, *args], capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b'')
                self.assertNotIn(b'literal-test-value', result.stderr)


class ReleasedReadCommandTests(released.ReleasedReadTests):
    finalize_renamed_delete = False
    registration_org = 'EngineOrg'
    registration_storage = 'EngineStorage'

    def setUp(self):
        if self._testMethodName.startswith('test_floor_two_copy_preview_and_witnessed_allocation'):
            self.use_profiled_export = True
        if self._testMethodName.endswith('_extended_export_pending'):
            self.use_extended_export = True
        super().setUp()
        self.registry_key = self.private('registry.key', (b'k' * 32).hex().encode() + b'\n')
        self.witness_key = self.private('witness.key', (b'w' * 32).hex().encode())
        self.password_file = self.private('target.password', PASSWORD)

    def private(self, name, contents):
        path = self.root / name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(contents)
        return path

    def command_options(self, **overrides):
        options = {
            'registry-directory': self.authority,
            'witness-directory': self.witness,
            'deployment': self.anchor.deployment,
            'organization': self.anchor.organization,
            'registry-key-file': self.registry_key,
            'witness-key-file': self.witness_key,
            'source-export': self.source_root,
            'published-export': self.published,
            'release-envelope': self.global_path,
            'release-digest': self.global_pin,
            'retained-witness-token': getattr(self, 'final_token', self.acknowledged),
            'password-file': self.password_file,
            'table': 'data',
            'row': 1,
            'field': 'value',
        }
        options.update({name.replace('_', '-'): value for name, value in overrides.items()})
        return [arg for name, value in options.items() if value is not None for arg in (f'--{name}', str(value))]

    def cli(self, *, extra=(), **options):
        result = self.invoke([*COMMAND, *self.command_options(**options), *extra])
        for sensitive in (PASSWORD, PASSWORD.hex().encode(), self.registry_key.read_bytes().strip(),
                          self.witness_key.read_bytes().strip(), str(self.root).encode(), b'fixture-alpha'):
            self.assertNotIn(sensitive, result.stderr)
        if result.returncode:
            self.assertEqual(result.stdout, b'')
        return result

    def read_cell(self, expected=b'fixture-alpha', **options):
        result = self.cli(**options)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, expected)
        self.assertEqual(result.stderr, b'')

    def assert_legacy_document_readback(self, path, profile):
        args = [path.parent, 'raw-sibling-readback'] if path.name == 'sibling.raw' else [path, 'registered-readback']
        result = subprocess.run([PAYLOAD, *args],
                                env=dict(self.reg_env, CDSE_DEFAULT_ENC_ALG=profile),
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, f'{profile} readback failed for {path.name}')

    def test_installed_raw_read_preserves_authority_and_artifacts(self):
        before = self.authority_files(), self.global_path.read_bytes(), (self.authority/'registry.sqlite').read_bytes()
        self.read_cell()
        self.read_cell(b'fixture-beta', row=2)
        self.read_cell(b'fixture-column', table='meta', row=2, field='attributeData')
        self.assertEqual((self.authority_files(), self.global_path.read_bytes(),
                          (self.authority/'registry.sqlite').read_bytes()), before)

    def test_web_admin_download_matches_cli_and_refuses_stale_release(self):
        digest = self.private('release.digest', self.global_pin.encode() + b'\n')
        token_file = self.private('release.token', self.final_token.encode() + b'\n')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     releaseEnvelope=self.global_path.name, releaseDigestFile=digest.name,
                     witnessTokenFile=token_file.name, passwordFile=self.password_file.name)
        route = '/api/columnfile/read'
        payload = dict(release='verified-export', table='data', row='1', field='value', confirmedOffline=True)
        before = self.authority_files(), digest.read_bytes(), token_file.read_bytes(), self.password_file.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'columnReleases': {'verified-export': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), dict(columnReleases=['verified-export'], databases=[],
                                                   keys=[], profiles=['aes-256-gcm', 'aes-256-cbc']))
            post(route, payload, 401, Authorization='Bearer invalid')
            post(route, payload, 403, Origin='http://other-host.example')
            post(route, payload | {'release': '../published-export'}, 400)
            post(route, payload | {'confirmedOffline': False}, 400)
            post(route, payload | {'row': '9223372036854775808'}, 400)
            post(route, payload | {'passwordFile': 'browser-supplied'}, 400)
            for table, row, field in [('data', '1', 'value'), ('meta', '2', 'attributeData')]:
                cli = self.cli(table=table, row=row, field=field)
                self.assertEqual(cli.returncode, 0, cli.stderr)
                result = post(route, payload | dict(table=table, row=row, field=field), download=True)
                self.assertEqual(result, cli.stdout)
            token_file.write_text(self.acknowledged + '\n')
            self.assertEqual(post(route, payload, 422)['exitCode'], 2)
            token_file.write_text(self.final_token + '\n')
            digest.write_text('0' * 64 + '\n')
            refused = self.cli(release_digest='0' * 64)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(post(route, payload, 422)['exitCode'], refused.returncode)
            digest.write_text(self.global_pin + '\n')
            self.assertEqual((self.authority_files(), digest.read_bytes(), token_file.read_bytes(),
                              self.password_file.read_bytes()), before)

    def test_web_admin_prepares_revocation_without_mutating_release(self):
        digest = self.private('release.digest', self.global_pin.encode() + b'\n')
        token_file = self.private('release.token', self.final_token.encode() + b'\n')
        output = self.root / 'revocation'
        output.mkdir(mode=0o700)
        envelope = output / 'revocation.envelope'
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     releaseEnvelope=self.global_path.name, releaseDigestFile=digest.name,
                     witnessTokenFile=token_file.name, revocationDirectory=output.name)
        target_route = '/api/columnfile/revocation-target'
        prepare_route = '/api/columnfile/revocation-prepare'
        selection = dict(release='verified-export')
        preserved = (self.global_path, self.authority / 'registry.sqlite', digest, token_file)
        before = self.authority_files(), tuple(path.read_bytes() for path in preserved)
        with serve_web_admin(self, self.root, ADMIN, {'columnReleases': {'verified-export': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), dict(columnReleases=[], columnRevocations=['verified-export'], databases=[],
                                                   keys=[], profiles=['aes-256-gcm', 'aes-256-cbc']))
            post(target_route, selection, 401, Authorization='Bearer invalid')
            post(target_route, selection, 403, Origin='http://other-host.example')
            post('/api/columnfile/revocation-completion-target', selection, 400)
            review = post(target_route, selection)
            self.assertEqual(review, dict(releaseEnvelope=self.global_path.name, envelope='revocation/revocation.envelope',
                                          approvalId=review['approvalId']))
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True,
                            confirmedPreparation=True)
            post(prepare_route, approval, 401, Authorization='Bearer invalid')
            post(prepare_route, approval, 403, Origin='http://other-host.example')
            post(prepare_route, approval | {'confirmedOffline': False}, 400)
            post(prepare_route, approval | {'confirmedPreparation': False}, 400)
            post(prepare_route, approval | {'revocationEnvelope': 'another.envelope'}, 400)
            token_file.write_text(self.acknowledged + '\n')
            post(prepare_route, approval, 409)
            stale = post(target_route, selection)['approvalId']
            self.assertEqual(post(prepare_route, approval | {'approvalId': stale}, 422)['exitCode'], 2)
            token_file.write_text(self.final_token + '\n')
            self.assertFalse(envelope.exists())
            original = output.rename(self.root / 'original-revocation')
            output.mkdir(mode=0o700)
            post(prepare_route, approval, 409)
            output.rmdir()
            original.rename(output)

            expected = self.root / 'cli-revocation.envelope'
            cli = self.invoke([*REVOKE, 'prepare', *self.command_options(
                password_file=None, table=None, row=None, field=None, revocation_envelope=expected)])
            self.assertEqual(cli.returncode, 0, cli.stderr)
            result = post(prepare_route, approval)
            saved = envelope.read_bytes()
            pin = hashlib.sha256(saved).hexdigest()
            self.assertEqual(result, dict(exitCode=0, envelope=review['envelope'], revocationDigest=pin))
            self.assertEqual(saved, expected.read_bytes())
            self.assertEqual(cli.stdout, f'revocation-digest={pin}\n'.encode())
            self.assertEqual(envelope.stat().st_mode & 0o777, 0o600)
            post(prepare_route, approval, 409)
            self.assertEqual(envelope.read_bytes(), saved)
            self.read_cell()
            self.assertEqual((self.authority_files(), tuple(path.read_bytes() for path in preserved)), before)

    def test_web_admin_completes_revocation_and_recovers_exact_result(self):
        release_pin = self.private('release.digest', self.global_pin.encode() + b'\n')
        token_file = self.private('release.token', self.final_token.encode() + b'\n')
        output = self.root / 'revocation'
        output.mkdir(mode=0o700)
        envelope = output / 'revocation.envelope'
        options = dict(password_file=None, table=None, row=None, field=None, revocation_envelope=envelope)
        prepared = self.invoke([*REVOKE, 'prepare', *self.command_options(**options)])
        self.assertEqual(prepared.returncode, 0, prepared.stderr)
        retained = prepared.stdout.decode().strip().removeprefix('revocation-digest=')
        digest_file = self.private('retained-revocation.digest', retained.encode() + b'\n')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     releaseEnvelope=self.global_path.name, releaseDigestFile=release_pin.name,
                     witnessTokenFile=token_file.name, revocationDirectory=output.name,
                     revocationDigestFile=digest_file.name)
        selection = dict(release='verified-export')
        target = '/api/columnfile/revocation-completion-target'
        complete = '/api/columnfile/revocation-complete'
        before = self.authority_files()
        preserved = {path: path.read_bytes() for path in (envelope, self.global_path, release_pin, digest_file)}

        with serve_web_admin(self, self.root, ADMIN, {'columnReleases': {'verified-export': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['columnRevocationCompletions'], ['verified-export'])
            preparation = post('/api/columnfile/revocation-target', selection)
            token_file.unlink()  # Completion uses the W2 approval bound to the envelope by the CLI.
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 403, Origin='http://other-host.example')
            review = post(target, selection)
            self.assertEqual(review, dict(releaseEnvelope=self.global_path.name, envelope='revocation/revocation.envelope',
                                          approvalId=review['approvalId']))
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True,
                            confirmedCompletion=True)
            post(complete, approval, 401, Authorization='Bearer invalid')
            post(complete, approval, 403, Origin='http://other-host.example')
            post(complete, approval | {'confirmedOffline': False}, 400)
            post(complete, approval | {'confirmedCompletion': False}, 400)
            post(complete, approval | {'revocationDigest': retained}, 400)
            post(complete, approval | {'approvalId': preparation['approvalId']}, 409)
            digest_file.write_text('00' * 32 + '\n')
            post(complete, approval, 400)
            digest_file.write_bytes(preserved[digest_file])
            saved = preserved[envelope]
            envelope.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
            post(complete, approval, 400)
            envelope.write_bytes(preserved[envelope])
            self.assertEqual(self.authority_files(), before)
            self.read_cell()

            with closing(sqlite3.connect(self.witness / 'witness.sqlite')) as db:
                db.execute('BEGIN IMMEDIATE')
                self.assertEqual(post(complete, approval, 422)['exitCode'], 1)
                db.rollback()
            pending = self.authority_files()
            self.assertNotEqual(pending[1], before[1])
            self.assertEqual(pending[2], before[2])
            self.assertEqual(self.cli().returncode, 2)

            result = post(complete, approval)
            after = self.authority_files()
            self.assertEqual(result['catalog'], after[1])
            self.assertEqual(int(result['witnessToken'][:16], 16), int(self.final_token[:16], 16) + 1)
            self.assertEqual(post(complete, approval), result)
            cli = self.invoke([*REVOKE, 'complete', *self.command_options(
                **options, retained_witness_token=None, revocation_digest=retained)])
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertEqual(cli.stdout, f"catalog={result['catalog']}\nwitness-token={result['witnessToken']}\n".encode())
            self.assertEqual(self.cli(retained_witness_token=result['witnessToken']).returncode, 2)
            self.assertEqual(self.authority_files(), after)
            self.assertEqual({path: path.read_bytes() for path in preserved}, preserved)

    def test_web_admin_prepares_admitted_release_pending(self):
        admission_pin = self.private('retained-admission.digest', self.admission_pin.encode() + b'\n')
        witness_pin = self.private('retained-admission.token', self.acknowledged.encode() + b'\n')
        envelope = self.root / 'web-release.envelope'
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     admissionJournal=self.admission_path.name, admissionDigestFile=admission_pin.name,
                     witnessTokenFile=witness_pin.name, releaseEnvelope=envelope.name)
        target = '/api/columnfile/release-preparation-target'
        prepare = '/api/columnfile/release-prepare'
        selection = {'export': 'admitted-export'}
        registry = self.authority / 'registry.sqlite'
        before = self.authority_files(), registry.read_bytes(), self.admission_path.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'columnReleasePreparations': {'admitted-export': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body), dict(columnReleasePreparations=['admitted-export'],
                                                   databases=[], keys=[], profiles=['aes-256-gcm', 'aes-256-cbc']))
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 403, Origin='http://other-host.example')
            review = post(target, selection)
            self.assertEqual(review, dict(admissionJournal=self.admission_path.name, envelope=envelope.name,
                                          publishedExport=self.published.name, approvalId=review['approvalId']))
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True)
            post(prepare, approval, 401, Authorization='Bearer invalid')
            post(prepare, approval, 403, Origin='http://other-host.example')
            post(prepare, approval | {'confirmedOffline': False}, 400)
            post(prepare, approval | {'releaseEnvelope': 'browser-supplied'}, 400)
            self.assertFalse(envelope.exists())

            wrong_pin = self.acknowledged[:-1] + ('1' if self.acknowledged.endswith('0') else '0')
            witness_pin.write_text(wrong_pin + '\n')
            post(prepare, approval, 409)
            stale_review = post(target, selection)
            self.assertEqual(post(prepare, approval | {'approvalId': stale_review['approvalId']}, 422)['exitCode'], 2)
            self.assertFalse(envelope.exists())
            witness_pin.write_text(self.acknowledged + '\n')

            result = post(prepare, approval)
            self.assertEqual(result, dict(exitCode=0, envelope=envelope.name, releaseDigest=self.global_pin))
            self.assertEqual(envelope.read_bytes(), self.global_bytes)
            self.assertEqual(envelope.stat().st_mode & 0o777, 0o600)
            post(prepare, approval, 409)
            self.assertEqual(envelope.read_bytes(), self.global_bytes)
            self.assertEqual(self.cli().returncode, 2)
            self.assertEqual((self.authority_files(), registry.read_bytes(), self.admission_path.read_bytes()), before)

        release = [ADMIN, 'context-column-release', 'complete']
        complete = self.invoke([*release, *self.command_options(
            release_envelope=envelope, retained_witness_token=None, password_file=None, table=None, row=None, field=None)])
        self.assertEqual(complete.returncode, 0, complete.stderr)
        pins = dict(line.split('=', 1) for line in complete.stdout.decode().splitlines())
        self.assertEqual(pins['catalog'], self.final_catalog)
        self.read_cell(release_envelope=envelope, retained_witness_token=pins['witness-token'])

    def test_web_admin_completes_release_and_recovers_pending(self):
        pin = self.private('retained-release.digest', self.global_pin.encode() + b'\n')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     releaseEnvelope=self.global_path.name, releaseDigestFile=pin.name)
        selection = dict(release='prepared')
        target = '/api/columnfile/release-completion-target'
        complete = '/api/columnfile/release-complete'
        before = self.authority_files()
        catalog = {'columnReleaseCompletions': {'prepared': entry}}
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['columnReleaseCompletions'], ['prepared'])
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 403, Origin='http://other-host.example')
            post(target, dict(release='unknown'), 400)
            review = post(target, selection)
            self.assertEqual(review, dict(publishedExport=self.published.name, envelope=self.global_path.name,
                                          releaseDigest=self.global_pin, approvalId=review['approvalId']))
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True,
                            confirmedCompletion=True)
            post(complete, approval, 401, Authorization='Bearer invalid')
            post(complete, approval, 403, Origin='http://other-host.example')
            post(complete, approval | {'confirmedOffline': False}, 400)
            post(complete, approval | {'confirmedCompletion': False}, 400)
            post(complete, approval | {'releaseDigest': self.global_pin}, 400)
            post(complete, approval | {'approvalId': 'wrong'}, 409)
            pin.unlink()
            post(complete, approval, 400)
            self.private(pin.name, b'0' * 64)
            post(target, selection, 400)
            pin.write_text(self.global_pin + '\n')
            self.global_path.write_bytes(self.global_bytes + b'x')
            post(complete, approval, 400)
            self.global_path.write_bytes(self.global_bytes)
            self.assertEqual(self.authority_files(), before)
            self.assertEqual(self.cli().returncode, 2)

            with closing(sqlite3.connect(self.witness / 'witness.sqlite')) as db:
                db.execute('BEGIN IMMEDIATE')
                self.assertEqual(post(complete, approval, 422)['exitCode'], 1)
                db.rollback()
            pending = self.authority_files()
            self.assertNotEqual(pending[1], before[1])
            self.assertEqual(pending[2], before[2])
            self.assertEqual(self.cli().returncode, 2)

            result = post(complete, approval)
            after = self.authority_files()
            self.assertEqual(result['catalog'], self.final_catalog)
            self.assertEqual(int(result['witnessToken'][:16], 16), int(self.acknowledged[:16], 16) + 1)
            self.assertEqual(post(complete, approval), result)
            cli = self.invoke([ADMIN, 'context-column-release', 'complete', *self.command_options(
                retained_witness_token=None, password_file=None, table=None, row=None, field=None)])
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertEqual(cli.stdout, f"catalog={result['catalog']}\nwitness-token={result['witnessToken']}\n".encode())
            self.read_cell(retained_witness_token=result['witnessToken'])
            self.assertEqual(self.authority_files(), after)
            self.assertEqual(self.global_path.read_bytes(), self.global_bytes)
            self.assertEqual(pin.read_text(), self.global_pin + '\n')

    def test_installed_read_metadata_cbc(self):
        self.read_cell()

    def web_copy_preview(self, approval, manifest, witness_token):
        manifest.write_text(json.dumps(approval))
        pin = self.private('preview.digest', hashlib.sha256(manifest.read_bytes()).hexdigest().encode())
        witness = self.private('preview.token', witness_token.encode())
        plan = Path(approval['plan'])
        entry = dict(deployment=approval['deployment'], organization=approval['organization'],
                     registryDirectory=self.authority.name, registryKey=self.registry_key.name,
                     witnessDirectory=self.witness.name, witnessKey=self.witness_key.name,
                     exportDirectory=self.published.name, custodyDirectory=plan.parent.name, planFile=plan.name,
                     approvalFile=manifest.name, approvalDigestFile=pin.name, witnessTokenFile=witness.name,
                     passwordFile=self.password_file.name)
        target = '/api/copy-plan/preview-v2-target'
        route = '/api/copy-plan/preview-v2'
        selection = dict(copyPlan='preview')
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Previews': {'preview': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Previews'], ['preview'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['sourceDigest'], approval['sourceDigest'])
            self.assertEqual(review['sourceMap'], approval['map'])
            self.assertEqual(review['catalog'], approval['catalog'])
            self.assertEqual(review['registry'], approval['registry'])
            self.assertNotIn(PASSWORD.decode(), json.dumps(review))
            confirm = dict(selection, confirmedOffline=True, confirmedPreview=True, approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedPreview': False}, 400)
            post(route, confirm | {'passwordFile': 'other'}, 400)
            witness.write_text(self.final_token)
            post(route, confirm, 409)
            witness.write_text(witness_token)
            self.password_file.chmod(0o644)
            post(route, confirm, 400)
            self.password_file.chmod(0o600)
            plan.symlink_to('missing')
            post(route, confirm, 409)
            plan.unlink()
            self.assertFalse(plan.exists())
            result = post(route, confirm)
            post(route, confirm, 409)
            return result

    def retained_v2_entry(self, approval, expected):
        plan = Path(approval['plan'])
        pin = self.root / 'retained.preview'
        pin.write_text(expected['preview-digest'])
        pin.chmod(0o600)
        return dict(deployment=approval['deployment'], organization=approval['organization'],
                     registryDirectory=self.authority.name, registryKey=self.registry_key.name,
                     witnessDirectory=self.witness.name, witnessKey=self.witness_key.name,
                     exportDirectory=self.published.name, custodyDirectory=plan.parent.name, planFile=plan.name,
                     approvalFile='copy-approval.json', approvalDigestFile='preview.digest',
                     witnessTokenFile='preview.token', planDigestFile=pin.name)

    def check_web_v2_advance(self, approval, expected):
        entry = self.retained_v2_entry(approval, expected)
        pin = self.private('approved.registry', approval['registry'].encode())
        entry['approvedRegistryFile'] = pin.name
        target = '/api/copy-plan/advance-v2-witness-target'
        route = '/api/copy-plan/advance-v2-witness'
        selection = dict(copyPlan='preview')
        retained = self.root / entry['witnessTokenFile']
        original = retained.read_bytes()
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Advances': {'preview': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Advances'], ['preview'])
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 409)
            pin.write_text(expected['registry'])
            review = post(target, selection)
            self.assertEqual(review['registry'], expected['registry'])
            self.assertEqual(review['catalog'], expected['catalog'])
            self.assertEqual(review['planDigest'], expected['preview-digest'])
            self.assertEqual(review['witnessState'], 'advance-required')
            confirm = dict(selection, confirmedOffline=True, confirmedV2Advance=True, approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedV2Advance': False}, 400)
            post(route, confirm | {'approvedRegistry': expected['registry']}, 400)
            pin.write_text(approval['registry'])
            post(route, confirm, 409)
            pin.write_text(expected['registry'])
            result = post(route, confirm)
            post(route, confirm, 409)
            retry = post(target, selection)
            self.assertEqual(retry['witnessState'], 'already-advanced')
            self.assertEqual(post(route, confirm | {'approvalId': retry['approvalId']}), result)
            self.assertEqual(retained.read_bytes(), original)
            return result

    def check_web_v2_commit(self, approval, expected):
        entry = self.retained_v2_entry(approval, expected)
        target = '/api/copy-plan/commit-v2-target'
        route = '/api/copy-plan/commit-v2'
        selection = dict(copyPlan='preview')
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Commits': {'preview': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Commits'], ['preview'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['registry'], expected['registry'])
            self.assertEqual(review['catalog'], expected['catalog'])
            self.assertEqual(review['planDigest'], expected['preview-digest'])
            self.assertEqual(review['sourceDigest'], approval['sourceDigest'])
            self.assertEqual(review['state'], 'ready')
            confirm = dict(selection, confirmedOffline=True, confirmedV2Commit=True, approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedV2Commit': False}, 400)
            post(route, confirm | {'registry': expected['registry']}, 400)
            post(route, confirm | {'approvalId': 'stale'}, 409)
            source = Path(approval['source'])
            original = source.read_bytes()
            source.write_bytes(original + b'changed')
            post(route, confirm, 422)
            source.write_bytes(original)
            self.assertEqual(self.current(), approval['registry'])
            result = post(route, confirm)
            self.assertEqual(result, dict(state='committed', witnessState='advance-required',
                                          planDigest=expected['preview-digest'], registry=expected['registry'],
                                          catalog=expected['catalog']))
            post(route, confirm, 409)
            post(target, selection, 409)

    def check_web_v2_binding(self, approval, expected, current_token):
        entry = self.retained_v2_entry(approval, expected)
        pin = self.private('current.token', current_token.encode())
        entry['currentWitnessTokenFile'] = pin.name
        route = '/api/copy-plan/bind-v2'
        selection = dict(copyPlan='preview', confirmedOffline=True)
        paths = [Path(approval['plan']), self.authority / 'registry.sqlite', self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Bindings': {'preview': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Bindings'], ['preview'])
            post(route, selection, 401, Authorization='Bearer invalid')
            post(route, selection, 403, Origin='http://other-host.example')
            post(route, selection | {'confirmedOffline': False}, 400)
            post(route, selection | {'currentWitnessToken': current_token}, 400)
            post(route, selection | {'copyPlan': '../preview'}, 400)
            pin.write_text((self.root / entry['witnessTokenFile']).read_text())
            post(route, selection, 422)
            pin.write_text(current_token)
            pin.chmod(0o644)
            post(route, selection, 400)
            pin.chmod(0o600)
            result = post(route, selection)
            self.assertEqual(result, dict(state=expected['state'], witnessState=expected['witness-state'],
                                          planDigest=expected['preview-digest'], registry=expected['registry'],
                                          catalog=expected['catalog']))
            self.assertEqual(post(route, selection), result)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def check_web_v2_status(self, approval, expected):
        entry = self.retained_v2_entry(approval, expected)
        plan = Path(approval['plan'])
        pin = self.root / entry['planDigestFile']
        route = '/api/copy-plan/status-v2'
        selection = dict(copyPlan='preview', confirmedOffline=True)
        paths = [plan, self.authority / 'registry.sqlite', self.witness / 'witness.sqlite']
        before = [path.read_bytes() for path in paths]
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Statuses': {'preview': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Statuses'], ['preview'])
            if expected['state'] == 'ready':
                post(route, selection, 401, Authorization='Bearer invalid')
                post(route, selection, 403, Origin='http://other-host.example')
                post(route, selection | {'confirmedOffline': False}, 400)
                post(route, selection | {'planDigest': expected['preview-digest']}, 400)
                post(route, selection | {'copyPlan': '../preview'}, 400)
                pin.write_text('0' * 64)
                post(route, selection, 400)
                pin.write_text(expected['preview-digest'])
                pin.chmod(0o644)
                post(route, selection, 400)
                pin.chmod(0o600)
            self.assertEqual(post(route, selection), dict(
                state=expected['state'], witnessState=expected['witness-state'],
                planDigest=expected['preview-digest'], registry=expected['registry'], catalog=expected['catalog']))
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_floor_two_copy_preview_and_witnessed_allocation(self):
        self.assertEqual(set(self.companion_profiles.values()), {'aes-256-gcm', 'aes-256-cbc'})
        self.assertEqual(self.companion_profiles['source.sqlite'], self.profile)
        names = (*self.companion_profiles, 'ResourcesDB', 'RolesDB', 'LogsDB')
        retained = [root / name for root in (self.source_root, self.published) for name in names]
        retained.append(self.published / 'candidate.sqlite')

        def retained_state():
            return {path.relative_to(self.root): (path.stat().st_ino, hashlib.sha256(path.read_bytes()).hexdigest())
                    for path in retained}

        before_upgrade = retained_state()
        for name, profile in self.companion_profiles.items():
            self.assertEqual((self.source_root / name).read_bytes(), (self.published / name).read_bytes())
            self.assert_legacy_document_readback(self.published / name, profile)
        self.read_cell()

        previous = self.copy_snapshot()
        _, _, anchor = registry_contract.issue(previous, b'k' * 32)
        self.assertEqual(self.current(), token(anchor))
        floor_two = dict(previous, generation=previous['generation'] + 1, minimumFormat=2)
        self.assertEqual(self.publish(floor_two, anchor).returncode, 0)
        expired = self.cli()
        self.assertEqual((expired.returncode, expired.stdout), (2, b''), expired.stderr)
        registry, catalog = self.current(), self.map_current()
        source = self.published / 'candidate.sqlite'
        image_digest = hashlib.sha256(source.read_bytes()).hexdigest()
        control = self.root / 'preview-control'
        control.mkdir(mode=0o700)
        plan = control / 'copy.preview'
        manifest = self.private('copy-approval.json', b'{}')
        lookups = [f'next/cell/{i}' for i in range(len(self.ordered))]
        approval = dict(schema=7, manager=str(self.authority), deployment=self.anchor.deployment,
                        organization=self.anchor.organization, map=self.destination, registry=registry,
                        catalog=catalog, witness=str(self.witness), export=str(self.published), plan=str(plan),
                        lookups=lookups, source=str(source), sourceDigest=image_digest)

        def preview(witness_token, *, changes=None, password=self.password_file, action='--preview-v2',
                    digest=None, approved_registry=None, current_token=None, target_password=None,
                    output_image=None, staged_image=None, image_digest=None, image_receipt=None,
                    receipt_digest=None, destination_image=None, promotion_intent=None, intent_digest=None,
                    destination_map=None, catalog_preview=None, catalog_preview_digest=None, approved_catalog=None,
                    catalog_witness=None, table=None, row=None, field=None, registration=(), output=None,
                    revocation_token=None, approved_revoked_catalog=None, env=None):
            manifest.write_text(json.dumps(dict(approval, **(changes or {}))))
            args = [ADMIN, 'context-copy-plan', '--approval', manifest, '--confirmed-offline', manifest,
                    '--registry-key-file', self.registry_key, '--witness-directory', (changes or {}).get('witness', self.witness),
                    '--witness-key-file', self.witness_key, '--retained-witness-token', witness_token, action]
            if action in ('--preview-v2', '--stage-v2', '--approve-staged-v2', '--verify-staged-v2'):
                args.extend(['--password-file', password])
            for option, value in (('target-password-file', target_password), ('output-image', output_image),
                                  ('plan-digest', digest), ('approved-registry', approved_registry),
                                  ('current-witness-token', current_token), ('staged-image', staged_image),
                                  ('image-digest', image_digest), ('image-receipt', image_receipt),
                                  ('receipt-digest', receipt_digest), ('destination-image', destination_image),
                                  ('promotion-intent', promotion_intent), ('intent-digest', intent_digest),
                                  ('destination-map', destination_map), ('catalog-preview', catalog_preview),
                                  ('catalog-preview-digest', catalog_preview_digest), ('approved-catalog', approved_catalog),
                                  ('catalog-witness-token', catalog_witness), ('table', table), ('row', row), ('field', field),
                                  ('revocation-token', revocation_token), ('approved-revoked-catalog', approved_revoked_catalog)):
                if value is not None:
                    args.extend([f'--{option}', str(value)])
            args.extend(registration)
            result = self.invoke(args) if output is None and env is None else subprocess.run(args,
                stdout=output if output is not None else subprocess.PIPE,
                stderr=subprocess.PIPE, timeout=90, env=dict(os.environ, **(env or {})))
            self.assertNotIn(PASSWORD, result.stderr)
            self.assertNotIn(b'fixture-alpha', result.stderr)
            if action not in ('--read-v2-copy', '--read-v2-renamed'):
                self.assertNotIn(b'fixture-alpha', result.stdout or b'')
            return result

        waiting = preview(self.final_token)
        self.assertEqual((waiting.returncode, waiting.stdout), (2, b''))
        self.assertFalse(plan.exists())
        advanced = self.command('witness-advance', registry, catalog, self.final_token, directory=self.witness)
        self.assertEqual(advanced.returncode, 0, advanced.stderr)
        witness_token = advanced.stdout.decode().strip()
        witness_file = self.witness / 'witness.sqlite'
        registry_file = self.authority / 'registry.sqlite'
        wrong_password = self.private('wrong.password', b'fixture-wrong-key')
        altered = self.published / 'other.sqlite'
        altered.write_bytes(source.read_bytes())
        altered.chmod(0o600)
        with closing(sqlite3.connect(altered)) as db, db:
            db.execute('UPDATE cdse_column_v2_cells SET frame=zeroblob(length(frame)) WHERE ordinal='
                       '(SELECT max(ordinal) FROM cdse_column_v2_cells)')
        before = self.authority_files(), registry_file.read_bytes(), witness_file.read_bytes()
        negatives = (
            (self.final_token, {}, self.password_file, 2),
            (witness_token, {'registry': token(anchor)}, self.password_file, 1),
            (witness_token, {'sourceDigest': '00' * 32}, self.password_file, 1),
            (witness_token, {}, wrong_password, 1),
            (witness_token, {'source': str(altered), 'sourceDigest': hashlib.sha256(altered.read_bytes()).hexdigest()},
             self.password_file, 1),
            (witness_token, {'lookups': [lookups[0]] * len(lookups)}, self.password_file, 1),
        )
        for supplied, changes, password, code in negatives:
            denied = preview(supplied, changes=changes, password=password)
            self.assertEqual((denied.returncode, denied.stdout), (code, b''), denied.stderr)
            self.assertFalse(plan.exists())

        web_result = self.web_copy_preview(approval, manifest, witness_token)
        outcome = preview(witness_token, action='--status-v2', digest=web_result['planDigest'])
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        encoded = plan.read_bytes()
        digest = hashlib.sha256(encoded).hexdigest()
        self.assertEqual(web_result['planDigest'], digest)
        self.assertEqual(web_result['state'], 'previewed-v2')
        self.assertEqual(web_result['witnessState'], 'current')
        self.assertEqual(web_result['catalog'], catalog)
        self.assertEqual(outcome.stderr, b'')
        self.assertEqual(plan.stat().st_mode & 0o777, 0o600)
        self.assertEqual(encoded[-32:], hmac.digest(b'k' * 32, encoded[:-32], 'sha256'))
        wire = io.BytesIO(encoded[:-32])
        prefix = b'CDSE-HKX-COPY-PREVIEW-v2\0' + bytes.fromhex(registry + catalog + witness_token + image_digest)
        self.assertEqual(wire.read(len(prefix)), prefix)
        planned, tag = wire.read(73), wire.read(32)
        self.assertEqual(web_result["registry"], planned.hex())

        def read_text():
            return wire.read(wire.read(1)[0]).decode('ascii')

        self.assertEqual(read_text(), self.destination)
        self.assertEqual(int.from_bytes(wire.read(4), 'big'), len(self.ordered))
        for lookup, (_, table, row, field) in zip(lookups, self.ordered):
            self.assertEqual([read_text(), read_text(), int.from_bytes(wire.read(8), 'big'), read_text()],
                             [lookup, table, row, field])
        body = wire.read(int.from_bytes(wire.read(4), 'big'))
        self.assertEqual(wire.read(), b'')
        snapshot = json.loads(body)
        self.assertEqual(snapshot['minimumFormat'], 2)
        self.assertEqual(snapshot['generation'], floor_two['generation'] + 1)
        self.assertEqual(len(snapshot['entries']), len(floor_two['entries']) + len(lookups))
        issued_body, issued_tag, issued_anchor = registry_contract.issue(snapshot, b'k' * 32)
        self.assertEqual((body, tag, planned.hex()), (issued_body, issued_tag, token(issued_anchor)))
        entries = {entry['lookup']: entry for entry in snapshot['entries']}
        for entry in floor_two['entries']:
            self.assertEqual(entries[entry['lookup']], entry)
        allocated = [entries[lookup]['context'] for lookup in lookups]
        self.assertEqual(len({item['resource'] for item in allocated}), 1)
        self.assertNotIn(allocated[0]['resource'], {entry['context']['resource'] for entry in floor_two['entries']})

        duplicate = preview(witness_token)
        self.assertEqual((duplicate.returncode, duplicate.stdout), (1, b''))
        for action in ('--status', '--commit'):
            denied = preview(witness_token, action=action, digest=digest)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
            direct = self.command(f'copy-plan-{action[2:]}', plan, digest, registry, catalog)
            self.assertEqual((direct.returncode, direct.stdout), (1, b''))
        self.assertEqual(plan.read_bytes(), encoded)
        self.assertEqual((self.authority_files(), registry_file.read_bytes(), witness_file.read_bytes()), before)
        self.check_floor_two_allocation(preview, approval, witness_token, digest, planned.hex(), snapshot)

        for name, profile in self.companion_profiles.items():
            self.assert_legacy_document_readback(self.published / name, profile)
        self.assertEqual(retained_state(), before_upgrade)

    def test_floor_two_copy_preview_and_witnessed_allocation_renamed_finalization(self):
        self.finalize_renamed_delete = True
        self.test_floor_two_copy_preview_and_witnessed_allocation()

    def test_floor_two_copy_preview_and_witnessed_allocation_extended_export_pending(self):
        self.assertEqual(set(self.companion_profiles),
                         {'source.sqlite', 'sibling.sqlite', 'sibling-part.sqlite', 'sibling.raw'})
        self.recover_pending_release()
        self.test_floor_two_copy_preview_and_witnessed_allocation()

    def check_floor_two_allocation(self, run_plan, approval, witness_token, digest, planned, snapshot):
        registry_file = self.authority / 'registry.sqlite'
        witness_file = self.witness / 'witness.sqlite'
        source = Path(approval['source'])
        image = source.read_bytes()
        plan = Path(approval['plan'])
        before = self.authority_files(), registry_file.read_bytes()

        def command(action, **options):
            pins = dict(digest=digest, witness_token=witness_token, action=action)
            return run_plan(**(pins | options))

        def accepted(action, **options):
            result = command(action, **options)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b'')
            return dict(line.split('=', 1) for line in result.stdout.decode().splitlines())

        ready = dict(state='ready', registry=planned, catalog=approval['catalog'],
                     **{'preview-digest': digest, 'witness-state': 'current'})
        self.assertEqual(accepted('--status-v2'), ready)
        self.check_web_v2_status(approval, ready)
        denied = command('--bind-v2', current_token=witness_token)
        self.assertEqual((denied.returncode, denied.stdout), (2, b''))
        denied = command('--advance-v2-witness', approved_registry=planned)
        self.assertEqual((denied.returncode, denied.stdout), (2, b''))
        bad_plan = self.private('preview-control/changed.preview', plan.read_bytes() + b'\0')
        for options in (
            {'digest': '00' * 32},
            {'witness_token': self.final_token},
            {'changes': {'map': 'view'}},
            {'changes': {'lookups': list(reversed(approval['lookups']))}},
            {'changes': {'sourceDigest': '00' * 32}},
            {'changes': {'plan': str(bad_plan)}, 'digest': hashlib.sha256(bad_plan.read_bytes()).hexdigest()},
        ):
            denied = command('--commit-v2', **options)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        try:
            source.write_bytes(image[:-1] + bytes([image[-1] ^ 1]))
            denied = command('--commit-v2')
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
        finally:
            source.write_bytes(image)
        self.assertEqual((self.authority_files(), registry_file.read_bytes()), before)

        if self._testMethodName == 'test_floor_two_copy_preview_and_witnessed_allocation':
            self.check_web_v2_commit(approval, ready)
        elif Path('/dev/full').exists():
            with open('/dev/full', 'wb') as output:
                lost = command('--commit-v2', output=output)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            accepted('--commit-v2')
        self.assertEqual(self.copy_snapshot(), snapshot)
        self.assertEqual(self.current(), planned)
        self.assertEqual(self.map_current(), approval['catalog'])
        self.assertEqual(witness_file.read_bytes(), before[0][2])
        self.assertEqual(self.authority_files()[3], before[0][3])
        committed = ready | {'state': 'committed', 'witness-state': 'advance-required'}
        self.assertEqual(accepted('--status-v2'), committed)
        self.check_web_v2_status(approval, committed)
        self.assertNotEqual(registry_file.read_bytes(), before[1])
        committed_registry = registry_file.read_bytes()

        backup = source.with_suffix('.retained')
        source.rename(backup)
        try:
            self.assertEqual(accepted('--commit-v2'), committed)
            denied = command('--advance-v2-witness', approved_registry=approval['registry'])
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
            with closing(sqlite3.connect(witness_file)) as db:
                db.execute('BEGIN IMMEDIATE')
                denied = command('--advance-v2-witness', approved_registry=planned)
                self.assertEqual((denied.returncode, denied.stdout), (1, b''))
                db.rollback()
            self.assertEqual(witness_file.read_bytes(), before[0][2])
            self.assertEqual(accepted('--status-v2'), committed)
            denied = command('--bind-v2', current_token=witness_token)
            self.assertEqual((denied.returncode, denied.stdout), (2, b''))
            web_result = self.check_web_v2_advance(approval, committed)
            advanced = accepted('--advance-v2-witness', approved_registry=planned)
            new_token = advanced.pop('witness-token')
            self.assertEqual(web_result, dict(state='witness-advanced', witnessState='current',
                                              planDigest=digest, registry=planned, catalog=approval['catalog'],
                                              witnessToken=new_token))
            self.assertEqual(int(new_token[:16], 16), int(witness_token[:16], 16) + 1)
            self.assertEqual(advanced, ready | {'state': 'witness-advanced'})
            self.assertEqual(accepted('--advance-v2-witness', approved_registry=planned),
                             advanced | {'witness-token': new_token})
            self.assertEqual(accepted('--commit-v2'), committed | {'witness-state': 'already-advanced'})
            self.check_web_v2_status(approval, committed | {'witness-state': 'already-advanced'})
            binding = accepted('--bind-v2', current_token=new_token)
            self.assertEqual(binding, ready | {'state': 'bound-v2'})
            self.check_web_v2_binding(approval, binding, new_token)
            wrong = new_token[:-1] + ('0' if new_token[-1] != '0' else '1')
            for supplied in (witness_token, wrong):
                denied = command('--bind-v2', current_token=supplied)
                self.assertEqual((denied.returncode, denied.stdout), (2, b''))
            denied = command('--bind-v2', current_token=new_token, witness_token=self.final_token)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
            denied = command('--bind-v2')
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
            denied = command('--status-v2', current_token=new_token)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''))
        finally:
            backup.rename(source)
        self.assertEqual(registry_file.read_bytes(), committed_registry)
        self.assertEqual(self.authority_files()[3], before[0][3])
        self.assertNotEqual(witness_file.read_bytes(), before[0][2])
        checked = self.command('witness-check', planned, approval['catalog'], directory=self.witness)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.check_floor_two_target_codec(approval, witness_token, new_token, digest, planned, before[0][2], command)

    def check_floor_two_target_codec(self, approval, original_token, current_token, digest, planned, old_witness, command):
        plan = Path(approval['plan'])
        registry = self.authority / 'registry.sqlite'
        witness = self.witness / 'witness.sqlite'
        files = (registry, witness, plan, Path(approval['source']))
        before = tuple(path.read_bytes() for path in files)

        def target_args(action, value=b'', *, salt=None, table='data', row=1, field='value', password=PASSWORD):
            args = [self.admission_fixture, self.authority, f'target-v2-{action}', self.anchor.deployment,
                    self.anchor.organization, approval['registry'], approval['catalog'], self.witness,
                    original_token, plan, digest, approval['map'], approval['sourceDigest'], current_token,
                    str(len(approval['lookups'])), *approval['lookups']]
            if action in ('open', 'seal'):
                args.extend([table, str(row), field, password.hex()])
                if salt is not None:
                    args.append(salt.hex())
                args.append(value.hex())
            return args

        contract = self.invoke(target_args('contract'))
        self.assertEqual((contract.returncode, contract.stdout, contract.stderr), (0, b'contract\n', b''))
        plaintext = b'floor-two target fixture\0'
        sealed = self.invoke(target_args('seal', plaintext))
        self.assertEqual(sealed.returncode, 0, sealed.stderr)
        salt, frame = map(bytes.fromhex, sealed.stdout.decode().split())
        args = target_args('open', frame, salt=salt)
        opened = self.invoke(args)
        self.assertEqual((opened.returncode, opened.stdout), (0, plaintext.hex().encode() + b'\n'))
        wrong_row = self.invoke(target_args('open', frame, salt=salt, row=2))
        self.assertEqual((wrong_row.returncode, wrong_row.stdout), (1, b''))

        source_args = self.codec_args(token=current_token)
        source_args[5] = planned
        original = self.invoke(source_args)
        self.assertEqual((original.returncode, original.stdout), (0, b'fixture-alpha'.hex().encode() + b'\n'))
        source_salt, source_frame = map(bytes.fromhex, source_args[-2:])
        denied = self.invoke(target_args('open', source_frame, salt=source_salt))
        self.assertEqual((denied.returncode, denied.stdout), (1, b''))
        denied = self.invoke([*source_args[:-2], salt.hex(), frame.hex()])
        self.assertEqual((denied.returncode, denied.stdout), (1, b''))

        ready_read, ready_write = os.pipe()
        resume_read, resume_write = os.pipe()
        process = None
        try:
            env = dict(os.environ, CDSE_CONTEXT_CRYPTO_PAUSE='after-crypto',
                       CDSE_CONTEXT_CRYPTO_READY_FD=str(ready_write), CDSE_CONTEXT_CRYPTO_RESUME_FD=str(resume_read))
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                       pass_fds=(ready_write, resume_read))
            self.assertTrue(select.select([ready_read], [], [], 90)[0])
            self.assertEqual(os.read(ready_read, 1), b'1')
            witness.write_bytes(old_witness)
            os.write(resume_write, b'1')
            stdout, stderr = process.communicate(timeout=90)
            self.assertEqual((process.returncode, stdout), (2, b''), stderr)
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.communicate()
            witness.write_bytes(before[1])
            for fd in (ready_read, ready_write, resume_read, resume_write):
                os.close(fd)
        self.assertEqual(tuple(path.read_bytes() for path in files), before)
        self.check_floor_two_image_copy(approval, current_token, original_token, command, target_args)

    def web_stage_v2(self, approval, output, key):
        digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        entry = self.retained_v2_entry(approval, {'preview-digest': digest})
        entry.update(currentWitnessTokenFile='current.token', passwordFile=self.password_file.name,
                     targetPasswordFile=key.name, outputImage=output.name)
        target = '/api/copy-plan/stage-v2-target'
        route = '/api/copy-plan/stage-v2'
        selection = dict(copyPlan='stage')
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Stages': {'stage': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Stages'], ['stage'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['outputImage'], 'preview-control/staged.sqlite')
            self.assertEqual(review['state'], 'bound-v2')
            self.assertEqual(review['planDigest'], digest)
            self.assertEqual(review['registry'], self.current())
            self.assertEqual(review['sourceDigest'], approval['sourceDigest'])
            self.assertNotIn('destination-test-password', json.dumps(review))
            confirm = dict(selection, confirmedOffline=True, confirmedV2Stage=True, approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedV2Stage': False}, 400)
            post(route, confirm | {'outputImage': 'other'}, 400)
            original = key.read_bytes()
            key.write_bytes(b'changed')
            post(route, confirm, 409)
            key.write_bytes(original)
            confirm['approvalId'] = post(target, selection)['approvalId']
            output.symlink_to('missing')
            post(route, confirm, 409)
            output.unlink()
            result = post(route, confirm)
            post(route, confirm, 409)
            return result

    def check_floor_two_image_copy(self, approval, current_token, original_token, run_plan, target_args):
        source = Path(approval['source'])
        output = Path(approval['plan']).with_name('staged.sqlite')
        target_password = b'copy\0destination-test-password'
        key = self.private('staged.password', target_password)
        authority = self.authority_files(), (self.authority / 'registry.sqlite').read_bytes()
        preview_bytes = Path(approval['plan']).read_bytes()

        def stage(**overrides):
            options = dict(current_token=current_token, output_image=output, target_password=key)
            return run_plan('--stage-v2', **(options | overrides))

        for options, code in (
            ({'target_password': None}, 1),
            ({'current_token': original_token}, 2),
            ({'password': self.root / 'wrong.password'}, 1),
            ({'output_image': source.with_name('forbidden.sqlite')}, 1),
            ({'changes': {'sourceDigest': '00' * 32}}, 1),
        ):
            rejected = stage(**options)
            self.assertEqual((rejected.returncode, rejected.stdout), (code, b''), rejected.stderr)
            self.assertFalse(output.exists())
        self.assertFalse(source.with_name('forbidden.sqlite').exists())

        sidecar = self.private('preview-control/staged.sqlite-wal', b'occupied')
        rejected = stage()
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''))
        self.assertFalse(output.exists())
        sidecar.unlink()
        ready = self.web_stage_v2(approval, output, key)
        data = output.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(ready, dict(state='staged-v2', imageDigest=digest))
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(output.as_uri() + '?mode=ro', uri=True)) as dst, \
             closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
            self.assertEqual(dst.execute('PRAGMA integrity_check').fetchone(), ('ok',))
            self.assertEqual(dst.execute('SELECT * FROM cdse_column_v2').fetchall(),
                             src.execute('SELECT * FROM cdse_column_v2').fetchall())
            query = 'SELECT ordinal,salt,frame FROM cdse_column_v2_cells ORDER BY ordinal'
            copied, original = dst.execute(query).fetchall(), src.execute(query).fetchall()
        self.assertEqual([cell[0] for cell in copied], list(range(1, len(self.ordered) + 1)))
        self.assertEqual(len(copied), len(original))
        for (_, salt, frame), (_, old_salt, old_frame) in zip(copied, original):
            self.assertNotEqual(salt, old_salt)
            self.assertNotEqual(frame, old_frame)
        for table, row, field, expected in (('data', 1, 'value', b'fixture-alpha'),
                                            ('data', 2, 'value', b'fixture-beta'),
                                            ('meta', 2, 'attributeData', b'fixture-column')):
            index = next(i for i, slot in enumerate(self.ordered) if slot[1:] == [table, row, field])
            _, salt, frame = copied[index]
            cell = self.invoke(target_args('open', frame, salt=salt, table=table, row=row,
                                           field=field, password=target_password))
            self.assertEqual((cell.returncode, cell.stdout), (0, expected.hex().encode() + b'\n'))

        duplicate = stage()
        self.assertEqual((duplicate.returncode, duplicate.stdout), (1, b''))
        self.assertEqual(output.read_bytes(), data)
        if Path('/dev/full').exists():
            retained = output.with_name('retained.sqlite')
            with open('/dev/full', 'wb') as sink:
                lost = stage(output_image=retained, output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            retained_bytes = retained.read_bytes()
            retry = stage(output_image=retained)
            self.assertEqual((retry.returncode, retry.stdout), (1, b''))
            self.assertEqual(retained.read_bytes(), retained_bytes)
        self.assertEqual(list(output.parent.glob('.cdse-image-*')), [])
        self.assertEqual((self.authority_files(), (self.authority / 'registry.sqlite').read_bytes()), authority)
        self.assertEqual(Path(approval['plan']).read_bytes(), preview_bytes)
        self.check_floor_two_image_receipt(approval, current_token, original_token, key, target_password, output, digest,
                                          run_plan, target_args)

    def web_image_entry(self, approval, key, image, receipt):
        digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        entry = self.retained_v2_entry(approval, {'preview-digest': digest})
        pin = self.root / 'image.digest'
        entry.update(currentWitnessTokenFile='current.token', passwordFile=self.password_file.name,
                     targetPasswordFile=key.name, stagedImage=image.name, imageDigestFile=pin.name,
                     imageReceipt=receipt.name)
        return entry

    def web_approve_v2(self, approval, key, image, image_digest, receipt):
        pin = self.private('image.digest', image_digest.encode())
        entry = self.web_image_entry(approval, key, image, receipt)
        digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        target = '/api/copy-plan/approve-staged-v2-target'
        route = '/api/copy-plan/approve-staged-v2'
        selection = dict(copyPlan='approval')
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Approvals': {'approval': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Approvals'], ['approval'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['imageDigest'], image_digest)
            self.assertEqual(review['imageReceipt'], 'preview-control/copy.receipt')
            self.assertEqual(review['planDigest'], digest)
            self.assertEqual(review['registry'], self.current())
            self.assertNotIn('destination-test-password', json.dumps(review))
            confirm = dict(selection, confirmedOffline=True, confirmedV2Approval=True, approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedV2Approval': False}, 400)
            post(route, confirm | {'imageReceipt': 'other'}, 400)
            pin.write_text('0' * 64)
            post(route, confirm, 400)
            pin.write_text(image_digest)
            image.chmod(0o644)
            post(route, confirm, 400)
            image.chmod(0o600)
            receipt.symlink_to('missing')
            post(route, confirm, 400)
            receipt.unlink()
            receipt.write_bytes(b'unrelated receipt')
            receipt.chmod(0o600)
            post(route, confirm, 409)
            retry = post(target, selection)
            post(route, confirm | {'approvalId': retry['approvalId']}, 422)
            self.assertEqual(receipt.read_bytes(), b'unrelated receipt')
            receipt.unlink()
            result = post(route, confirm)
            post(route, confirm, 409)
            self.assertEqual(result, dict(state='approved-v2-image',
                                          receiptDigest=hashlib.sha256(receipt.read_bytes()).hexdigest()))
            before = receipt.stat().st_ino, receipt.read_bytes()
            retry = post(target, selection)
            self.assertEqual(retry['existingReceiptDigest'], result['receiptDigest'])
            self.assertEqual(post(route, confirm | {'approvalId': retry['approvalId']}), result)
            self.assertEqual((receipt.stat().st_ino, receipt.read_bytes()), before)

    def web_verify_v2(self, approval, key, image, image_digest, receipt, receipt_digest):
        entry = self.web_image_entry(approval, key, image, receipt)
        pin = self.private('receipt.digest', receipt_digest.encode())
        entry['receiptDigestFile'] = pin.name
        route = '/api/copy-plan/verify-staged-v2'
        selection = dict(copyPlan='verify', confirmedOffline=True)
        paths = [image, receipt, Path(approval['plan']), self.authority / 'registry.sqlite',
                 self.witness / 'witness.sqlite']
        before = [(path.stat().st_ino, path.read_bytes()) for path in paths]
        with serve_web_admin(self, self.root, ADMIN, {'copyV2Verifications': {'verify': entry}}) as (
                request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2Verifications'], ['verify'])
            post(route, selection, 401, Authorization='Bearer invalid')
            post(route, selection, 403, Origin='http://other-host.example')
            post(route, selection | {'confirmedOffline': False}, 400)
            post(route, selection | {'receiptDigest': receipt_digest}, 400)
            post(route, selection | {'copyPlan': '../verify'}, 400)
            pin.write_text('0' * 64)
            post(route, selection, 400)
            pin.write_text(receipt_digest)
            pin.chmod(0o644)
            post(route, selection, 400)
            pin.chmod(0o600)
            receipt.write_bytes(before[1][1] + b'changed')
            post(route, selection, 400)
            pin.write_text(hashlib.sha256(receipt.read_bytes()).hexdigest())
            post(route, selection, 422)
            receipt.write_bytes(before[1][1])
            pin.write_text(receipt_digest)
            result = post(route, selection)
            self.assertEqual(result, dict(state='verified-v2-image', receiptDigest=receipt_digest,
                                          imageDigest=image_digest))
            self.assertEqual(post(route, selection), result)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in paths], before)

    def check_floor_two_image_receipt(self, approval, current_token, original_token, key, target_password, image, image_digest,
                                     run_plan, target_args):
        receipt = image.with_name('copy.receipt')
        authority = self.authority_files(), (self.authority / 'registry.sqlite').read_bytes()
        image_bytes = image.read_bytes()

        def check(action='--approve-staged-v2', **overrides):
            options = dict(current_token=current_token, target_password=key, staged_image=image,
                           image_digest=image_digest, image_receipt=receipt)
            return run_plan(action, **(options | overrides))

        different = image.with_name('different.sqlite')
        different.write_bytes(image_bytes)
        different.chmod(0o600)
        invalid = self.invoke(target_args('seal', b'different-value', password=target_password))
        self.assertEqual(invalid.returncode, 0, invalid.stderr)
        salt, frame = map(bytes.fromhex, invalid.stdout.decode().split())
        ordinal = next(i + 1 for i, slot in enumerate(self.ordered) if slot[1:] == ['data', 1, 'value'])
        with closing(sqlite3.connect(different)) as db, db:
            db.execute('UPDATE cdse_column_v2_cells SET salt=?,frame=? WHERE ordinal=?', (salt, frame, ordinal))
        different_digest = hashlib.sha256(different.read_bytes()).hexdigest()
        for options in (
            {'image_digest': '00' * 32},
            {'target_password': self.password_file},
            {'staged_image': different, 'image_digest': different_digest},
        ):
            rejected = check(**options)
            self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
            self.assertFalse(receipt.exists())
        missing = check('--verify-staged-v2', receipt_digest='00' * 32)
        self.assertEqual((missing.returncode, missing.stdout), (1, b''))

        if self._testMethodName == 'test_floor_two_copy_preview_and_witnessed_allocation':
            self.web_approve_v2(approval, key, image, image_digest, receipt)
        elif Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = check(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            self.assertEqual(check().returncode, 0)
        encoded = receipt.read_bytes()
        preview_digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        body = b'CDSE-HKX-FLOOR2-IMAGE-RECEIPT-v1\0' + bytes.fromhex(
            preview_digest + approval['sourceDigest'] + image_digest + self.current() + approval['catalog'] + current_token)
        self.assertEqual(encoded, body + hmac.digest(b'k' * 32, body, 'sha256'))
        receipt_digest = hashlib.sha256(encoded).hexdigest()
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        receipt_inode = receipt.stat().st_ino
        if self._testMethodName == 'test_floor_two_copy_preview_and_witnessed_allocation':
            self.web_verify_v2(approval, key, image, image_digest, receipt, receipt_digest)
        for result, state in ((check(), 'approved-v2-image'),
                              (check('--verify-staged-v2', receipt_digest=receipt_digest), 'verified-v2-image')):
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f'state={state}\nreceipt-digest={receipt_digest}\n'.encode(), b''))
        forged = self.private('preview-control/forged.receipt', encoded[:-1] + bytes([encoded[-1] ^ 1]))
        forged_digest = hashlib.sha256(forged.read_bytes()).hexdigest()
        for rejected in (
            check('--verify-staged-v2', receipt_digest='00' * 32),
            check('--verify-staged-v2', receipt_digest=forged_digest, image_receipt=forged),
            check('--verify-staged-v2', receipt_digest=receipt_digest, staged_image=different,
                  image_digest=different_digest),
            check(image_receipt=forged),
        ):
            self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertEqual((receipt.read_bytes(), receipt.stat().st_ino), (encoded, receipt_inode))
        self.assertEqual(image.read_bytes(), image_bytes)
        self.assertEqual((self.authority_files(), (self.authority / 'registry.sqlite').read_bytes()), authority)
        self.check_floor_two_image_promotion(approval, current_token, original_token, image, image_digest,
                                            receipt, receipt_digest, key, run_plan)

    def web_prepare_promotion(self, approval, image, receipt, destination, intent):
        digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        entry = self.retained_v2_entry(approval, {'preview-digest': digest})
        entry.update(currentWitnessTokenFile='current.token', stagedImage=image.name, imageDigestFile='image.digest',
                     imageReceipt=receipt.name, receiptDigestFile='receipt.digest',
                     destinationDirectory=destination.parent.name, destinationImage=destination.name,
                     promotionIntent=intent.name)
        target = '/api/copy-plan/prepare-promotion-v2-target'
        route = '/api/copy-plan/prepare-promotion-v2'
        selection = dict(copyPlan='promotion')
        catalog = {'copyV2PromotionPreparations': {'promotion': entry}}
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['copyV2PromotionPreparations'], ['promotion'])
            post(target, selection, 401, Authorization='Bearer invalid')
            review = post(target, selection)
            self.assertEqual(review['destinationImage'], 'promotion-custody/copy.sqlite')
            self.assertEqual(review['promotionIntent'], 'preview-control/promotion.intent')
            self.assertEqual(review['receiptDigest'], hashlib.sha256(receipt.read_bytes()).hexdigest())
            self.assertEqual(review['imageDigest'], hashlib.sha256(image.read_bytes()).hexdigest())
            self.assertEqual(review['registry'], self.current())
            confirm = dict(selection, confirmedOffline=True, confirmedV2PromotionPreparation=True,
                           approvalId=review['approvalId'])
            post(route, confirm, 403, Origin='http://other-host.example')
            post(route, confirm | {'confirmedOffline': False}, 400)
            post(route, confirm | {'confirmedV2PromotionPreparation': False}, 400)
            post(route, confirm | {'destinationImage': 'other'}, 400)
            post(route, confirm | {'approvalId': 'stale'}, 409)
            destination.symlink_to('missing')
            post(route, confirm, 400)
            destination.unlink()
            sidecar = self.private('promotion-custody/copy.sqlite-wal', b'occupied')
            post(route, confirm, 400)
            sidecar.unlink()
            pin = self.root / 'receipt.digest'
            original = pin.read_bytes()
            pin.write_text('0' * 64)
            post(route, confirm, 400)
            pin.write_bytes(original)
            self.assertFalse(intent.exists())
            result = post(route, confirm)
            self.assertEqual(result, dict(state='promotion-prepared-v2',
                                          intentDigest=hashlib.sha256(intent.read_bytes()).hexdigest()))
            self.assertFalse(destination.exists())
            post(route, confirm, 409)
            before = intent.stat().st_ino, intent.read_bytes()
            retry = post(target, selection)
            self.assertEqual(retry['existingIntentDigest'], result['intentDigest'])
            self.assertEqual(post(route, confirm | {'approvalId': retry['approvalId']}), result)
            self.assertEqual((intent.stat().st_ino, intent.read_bytes()), before)

    def check_floor_two_image_promotion(self, approval, current_token, original_token, image, image_digest,
                                       receipt, receipt_digest, target_password_file, run_plan):
        custody = self.root / 'promotion-custody'
        custody.mkdir(mode=0o700)
        destination = custody / 'copy.sqlite'
        intent = image.with_name('promotion.intent')
        source = Path(approval['source'])
        preserved = (source, Path(approval['plan']), receipt, self.authority / 'registry.sqlite')
        before = self.authority_files(), tuple(path.read_bytes() for path in preserved)
        data, staged_stat = image.read_bytes(), image.stat()

        def command(action='--prepare-promotion-v2', **overrides):
            options = dict(current_token=current_token, staged_image=image, image_digest=image_digest,
                           image_receipt=receipt, receipt_digest=receipt_digest, destination_image=destination,
                           promotion_intent=intent)
            return run_plan(action, **(options | overrides))

        def denied(action='--prepare-promotion-v2', code=1, **overrides):
            result = command(action, **overrides)
            self.assertEqual((result.returncode, result.stdout), (code, b''), result.stderr)

        denied('--promote-v2', intent_digest='00' * 32)
        denied(code=2, current_token=original_token)
        denied(receipt_digest='00' * 32)
        denied(destination_image=source.parent / 'forbidden.sqlite')
        denied(destination_image=image)
        denied(promotion_intent=destination.with_name('copy.sqlite-wal'))
        occupied = self.private('promotion-custody/copy.sqlite', data)
        denied()
        self.assertEqual(occupied.read_bytes(), data)
        occupied.unlink()
        sidecar = self.private('promotion-custody/copy.sqlite-wal', b'occupied')
        denied()
        self.assertEqual(sidecar.read_bytes(), b'occupied')
        sidecar.unlink()
        self.assertFalse(intent.exists())
        self.assertFalse(destination.exists())

        if self._testMethodName == 'test_floor_two_copy_preview_and_witnessed_allocation':
            self.web_prepare_promotion(approval, image, receipt, destination, intent)
        elif Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = command(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            self.assertEqual(command().returncode, 0)
        intent_bytes, intent_inode = intent.read_bytes(), intent.stat().st_ino
        staged_parent, destination_parent = image.parent.stat(), custody.stat()
        seconds, nanoseconds = divmod(staged_stat.st_mtime_ns, 10**9)
        identity = (staged_parent.st_dev, staged_parent.st_ino, destination_parent.st_dev, destination_parent.st_ino,
                    staged_stat.st_dev, staged_stat.st_ino, staged_stat.st_uid, staged_stat.st_gid,
                    staged_stat.st_mode, staged_stat.st_nlink, staged_stat.st_size, seconds, nanoseconds)
        request = (b'CDSE-HKX-FLOOR2-PROMOTION-REQUEST-v1\0' + bytes.fromhex(receipt_digest + image_digest) +
                   os.fsencode(image) + b'\0' + os.fsencode(destination) + b'\0' +
                   b''.join(value.to_bytes(8, 'big') for value in identity))
        body = b'CDSE-HKX-FLOOR2-PROMOTION-v1\0' + hashlib.sha256(request).digest()
        self.assertEqual(intent_bytes, body + hmac.digest(b'k' * 32, body, 'sha256'))
        self.assertEqual(intent.stat().st_mode & 0o777, 0o600)
        intent_digest = hashlib.sha256(intent_bytes).hexdigest()
        catalog_preview = image.with_name('catalog.preview')
        catalog_options = dict(intent_digest=intent_digest, destination_map='new-copy', catalog_preview=catalog_preview,
                               image_receipt=receipt, promotion_intent=intent)
        denied('--preview-v2-catalog', **catalog_options)
        self.assertFalse(catalog_preview.exists())
        prepared = command()
        self.assertEqual((prepared.returncode, prepared.stdout, prepared.stderr),
                         (0, f'state=promotion-prepared-v2\nintent-digest={intent_digest}\n'.encode(), b''))
        self.assertFalse(destination.exists())

        forged = self.private('preview-control/forged.intent', intent_bytes[:-1] + bytes([intent_bytes[-1] ^ 1]))
        denied('--promote-v2', promotion_intent=forged, intent_digest=hashlib.sha256(forged.read_bytes()).hexdigest())
        denied('--promote-v2', intent_digest='00' * 32)
        denied('--promote-v2', intent_digest=intent_digest, destination_image=custody / 'other.sqlite')
        denied('--promote-v2', intent_digest=intent_digest, current_token=original_token, code=2)
        backup = custody.with_name('custody-backup')
        custody.rename(backup)
        custody.mkdir(mode=0o700)
        denied('--promote-v2', intent_digest=intent_digest)
        custody.rmdir()
        backup.rename(custody)
        occupied = self.private('promotion-custody/copy.sqlite', data)
        denied('--promote-v2', intent_digest=intent_digest)
        self.assertEqual(occupied.read_bytes(), data)
        held = image.with_name('held.sqlite')
        image.rename(held)
        denied('--promote-v2', intent_digest=intent_digest)
        held.rename(image)
        occupied.unlink()
        self.assertEqual(image.stat().st_ino, staged_stat.st_ino)

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = command('--promote-v2', intent_digest=intent_digest, output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertFalse(image.exists())
            self.assertEqual(destination.stat().st_ino, staged_stat.st_ino)
        promoted = command('--promote-v2', intent_digest=intent_digest)
        self.assertEqual((promoted.returncode, promoted.stdout, promoted.stderr),
                         (0, f'state=promoted-v2\nintent-digest={intent_digest}\n'.encode(), b''))
        self.assertFalse(image.exists())
        self.assertEqual((destination.read_bytes(), destination.stat().st_ino), (data, staged_stat.st_ino))
        catalog_approval = self.check_floor_two_catalog_preview(approval, current_token, original_token,
                                                               catalog_options, command)
        denied()
        replacement = self.private('promotion-custody/replacement.sqlite', data)
        os.utime(replacement, ns=(staged_stat.st_atime_ns, staged_stat.st_mtime_ns))
        original = destination.with_name('held.sqlite')
        destination.rename(original)
        os.replace(replacement, destination)
        denied('--promote-v2', intent_digest=intent_digest)
        denied('--preview-v2-catalog', **catalog_options)
        denied('--commit-v2-catalog', **catalog_approval)
        self.assertFalse(image.exists())
        self.assertEqual(destination.read_bytes(), data)
        self.assertEqual((intent.read_bytes(), intent.stat().st_ino), (intent_bytes, intent_inode))
        self.assertEqual((self.authority_files(), tuple(path.read_bytes() for path in preserved)), before)
        os.replace(original, destination)
        self.check_floor_two_catalog_commit(approval, current_token, original_token, catalog_approval,
                                           destination, target_password_file, command)
        self.assertEqual((destination.read_bytes(), destination.stat().st_ino), (data, staged_stat.st_ino))

    def check_floor_two_catalog_preview(self, approval, current_token, original_token, options, run_promotion):
        path, name = options['catalog_preview'], options['destination_map']
        registry = self.current()
        original = approval['catalog']
        registry_file = self.authority / 'registry.sqlite'
        before = registry_file.read_bytes()

        def preview(**overrides):
            return run_promotion('--preview-v2-catalog', **(options | overrides))

        for overrides, code in (
            ({'destination_map': approval['map']}, 1),
            ({'destination_map': 'bad name'}, 1),
            ({'intent_digest': '00' * 32}, 1),
            ({'intent_digest': None}, 1),
            ({'current_token': original_token}, 2),
            ({'catalog_preview': Path(approval['source']).parent / 'forbidden.preview'}, 1),
        ):
            rejected = preview(**overrides)
            self.assertEqual((rejected.returncode, rejected.stdout), (code, b''), rejected.stderr)
            self.assertFalse(path.exists())

        occupied = self.private('preview-control/catalog.preview', b'occupied')
        rejected = preview()
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertEqual(occupied.read_bytes(), b'occupied')
        occupied.unlink()
        sidecar = self.private('preview-control/catalog.preview-wal', b'occupied sidecar')
        rejected = preview()
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertFalse(path.exists())
        sidecar.unlink()

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = preview(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        else:
            self.assertEqual(preview().returncode, 0)
        encoded, inode = path.read_bytes(), path.stat().st_ino
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        digest = hashlib.sha256(encoded).hexdigest()

        clone = self.root / 'catalog-preview-replay'
        clone.mkdir(mode=0o700)
        self.private('catalog-preview-replay/registry.sqlite', before)
        lookups = approval['lookups']
        slots = [(lookup, *original_slot[1:]) for lookup, original_slot in zip(lookups, self.ordered)]
        args = self.map_store_args(slots, name=name, resource=lookups[0], registry=registry, catalog=original)
        applied = self.command('map-store', *args, directory=clone)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        next_catalog = applied.stdout.decode().strip()
        self.assertEqual(int(next_catalog[:16], 16), int(original[:16], 16) + 1)
        plan_digest = hashlib.sha256(Path(approval['plan']).read_bytes()).hexdigest()
        body = b'CDSE-HKX-FLOOR2-CATALOG-PREVIEW-v1\0' + bytes.fromhex(
            plan_digest + options['intent_digest'] + registry + original + current_token + next_catalog)
        body += bytes([len(name)]) + name.encode()
        self.assertEqual(encoded, body + hmac.digest(b'k' * 32, body, 'sha256'))
        retry = preview()
        self.assertEqual((retry.returncode, retry.stdout, retry.stderr), (
            0, f'state=catalog-preview-v2\ncatalog-preview-digest={digest}\nnext-catalog={next_catalog}\n'.encode(), b''))
        different = preview(destination_map='another-copy')
        self.assertEqual((different.returncode, different.stdout), (1, b''), different.stderr)
        self.assertEqual((path.read_bytes(), path.stat().st_ino), (encoded, inode))
        self.assertEqual(registry_file.read_bytes(), before)
        self.assertEqual(self.map_current(), original)
        self.assertEqual(self.map_read(name=name).returncode, 1)
        return options | dict(catalog_preview_digest=digest, approved_catalog=next_catalog)

    def check_floor_two_catalog_commit(self, approval, current_token, original_token, options,
                                      destination, target_password_file, run_promotion):
        original_catalog, next_catalog = approval['catalog'], options['approved_catalog']
        name, path = options['destination_map'], options['catalog_preview']
        registry_file = self.authority / 'registry.sqlite'
        before = self.authority_files(), registry_file.read_bytes()
        source_map = self.map_read(name=approval['map']).stdout
        ready = f'state=catalog-ready-v2\nnext-catalog={next_catalog}\nwitness-state=current\n'.encode()
        committed = (f'state=catalog-committed-v2\nnext-catalog={next_catalog}\n'
                     'witness-state=advance-required\n').encode()

        def step(action='--status-v2-catalog', **overrides):
            return run_promotion(action, **(options | overrides))

        def accepted(result, stdout):
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, stdout, b''))

        def denied(**overrides):
            result = step('--commit-v2-catalog', **overrides)
            self.assertEqual((result.returncode, result.stdout), (1, b''), result.stderr)

        def read(token, **overrides):
            selection = dict(catalog_witness=token, target_password=target_password_file,
                             table='data', row=1, field='value')
            return step('--read-v2-copy', **(selection | overrides))

        accepted(step(), ready)
        advance = '--advance-v2-catalog-witness'
        early = step(advance)
        self.assertEqual((early.returncode, early.stdout), (2, b''), early.stderr)
        early = read(current_token)
        self.assertEqual((early.returncode, early.stdout), (2, b''), early.stderr)
        early = step('--preview-v2-catalog-revocation', catalog_witness=current_token)
        self.assertEqual((early.returncode, early.stdout), (2, b''), early.stderr)
        encoded = path.read_bytes()
        forged = self.private('preview-control/forged.catalog', encoded[:-1] + bytes([encoded[-1] ^ 1]))
        denied(catalog_preview=forged, catalog_preview_digest=hashlib.sha256(forged.read_bytes()).hexdigest())
        denied(catalog_preview_digest='00' * 32)
        denied(approved_catalog=original_catalog)
        denied(approved_catalog=None)
        denied(destination_map='wrong-copy')
        denied(current_token=original_token)
        self.assertEqual((self.authority_files(), registry_file.read_bytes()), before)
        self.assertEqual(self.map_read(name=name).returncode, 1)

        fork = self.root / 'different-catalog'
        fork.mkdir(mode=0o700)
        fork_file = self.private('different-catalog/registry.sqlite', before[1])
        lookups = approval['lookups']
        slots = [(lookup, *slot[1:]) for lookup, slot in zip(lookups, self.ordered)]
        args = self.map_store_args(slots, name='other-copy', resource=lookups[0],
                                   registry=before[0][0], catalog=original_catalog)
        diverged = self.command('map-store', *args, directory=fork)
        self.assertEqual(diverged.returncode, 0, diverged.stderr)
        self.assertEqual(diverged.stdout[:16], next_catalog[:16].encode())
        self.assertNotEqual(diverged.stdout.decode().strip(), next_catalog)
        fork_bytes = fork_file.read_bytes()
        for action in ('--commit-v2-catalog', advance):
            rejected = step(action, changes={'manager': str(fork)})
            self.assertEqual((rejected.returncode, rejected.stdout), (2, b''), rejected.stderr)
        self.assertEqual(fork_file.read_bytes(), fork_bytes)

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = step('--commit-v2-catalog', output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertEqual(self.map_current(), next_catalog)
        else:
            accepted(step('--commit-v2-catalog'), committed)

        durable = registry_file.read_bytes()
        accepted(step(), committed)
        accepted(step('--commit-v2-catalog'), committed)
        unacknowledged = read(current_token)
        self.assertEqual((unacknowledged.returncode, unacknowledged.stdout), (2, b''), unacknowledged.stderr)
        denied(catalog_preview=forged, catalog_preview_digest=hashlib.sha256(forged.read_bytes()).hexdigest())
        after = self.authority_files()
        self.assertEqual((after[0], after[1], after[2:]), (before[0][0], next_catalog, before[0][2:]))
        self.assertEqual(registry_file.read_bytes(), durable)
        self.assertEqual(self.map_read(name=approval['map']).stdout, source_map)
        mapped = json.loads(self.map_read(name=name).stdout)
        self.assertEqual(mapped, dict(resource=approval['lookups'][0], role=4, active=1,
                                      slots=[[lookup, *slot[1:]] for lookup, slot in
                                             zip(approval['lookups'], self.ordered)]))
        guard = self.command('witness-check', self.current(), next_catalog, directory=self.witness)
        self.assertEqual(guard.returncode, 2, guard.stderr)
        codec = self.codec_args(token=current_token, password=target_password_file.read_bytes())
        codec[5], codec[6], codec[9] = self.current(), next_catalog, name
        ordinal = next(i + 1 for i, slot in enumerate(self.ordered) if slot[1:] == ['data', 1, 'value'])
        with closing(sqlite3.connect(destination.as_uri() + '?mode=ro', uri=True)) as db:
            salt, frame = db.execute('SELECT salt,frame FROM cdse_column_v2_cells WHERE ordinal=?',
                                     (ordinal,)).fetchone()
        codec[-2:] = [salt.hex(), frame.hex()]
        blocked = self.invoke(codec)
        self.assertEqual((blocked.returncode, blocked.stdout), (2, b''), blocked.stderr)

        rejected = step(advance, catalog_preview=forged,
                        catalog_preview_digest=hashlib.sha256(forged.read_bytes()).hexdigest())
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        rejected = step(advance, current_token=original_token)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        witness_file = self.witness / 'witness.sqlite'
        self.assertEqual(witness_file.read_bytes(), before[0][2])

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = step(advance, output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertNotEqual(witness_file.read_bytes(), before[0][2])
        outcome = step(advance)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        new_token = dict(line.split('=', 1) for line in outcome.stdout.decode().splitlines())['witness-token']
        self.assertEqual(int(new_token[:16], 16), int(current_token[:16], 16) + 1)
        advanced = (f'state=catalog-witness-advanced-v2\nnext-catalog={next_catalog}\n'
                    f'witness-state=current\nwitness-token={new_token}\n').encode()
        acknowledged = (f'state=catalog-committed-v2\nnext-catalog={next_catalog}\n'
                        f'witness-state=already-advanced\nwitness-token={new_token}\n').encode()
        witness_bytes = witness_file.read_bytes()
        accepted(outcome, advanced)
        accepted(step(advance), advanced)
        accepted(step(), acknowledged)
        accepted(step('--commit-v2-catalog'), acknowledged)
        self.assertEqual(witness_file.read_bytes(), witness_bytes)
        self.assertEqual(registry_file.read_bytes(), durable)
        self.assertEqual(self.authority_files()[3], before[0][3])
        stale = self.invoke(codec)
        self.assertEqual((stale.returncode, stale.stdout), (2, b''), stale.stderr)
        codec[8] = new_token
        opened = self.invoke(codec)
        self.assertEqual((opened.returncode, opened.stdout), (0, b'fixture-alpha'.hex().encode() + b'\n'),
                         opened.stderr)

        accepted(read(new_token), b'fixture-alpha')
        accepted(read(new_token, row=2), b'fixture-beta')
        accepted(read(new_token, table='meta', row=2, field='attributeData'), b'fixture-column')
        for token, changes, code in (
            (current_token, {}, 2),
            (new_token[:16] + '00' * 32, {}, 2),
            (None, {}, 1),
            (new_token, {'row': 0}, 1),
            (new_token, {'field': 'absent'}, 1),
            (new_token, {'target_password': self.password_file}, 1),
            (new_token, {'catalog_preview': forged,
                         'catalog_preview_digest': hashlib.sha256(forged.read_bytes()).hexdigest()}, 1),
        ):
            rejected = read(token, **changes)
            self.assertEqual((rejected.returncode, rejected.stdout), (code, b''), rejected.stderr)
        saved = destination.with_suffix('.saved')
        destination.rename(saved)
        self.private(str(destination.relative_to(self.root)), saved.read_bytes())
        rejected = read(new_token)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        os.replace(saved, destination)
        accepted(read(new_token), b'fixture-alpha')
        self.check_floor_two_registration_preview(destination, current_token, new_token, options, step, target_password_file)
        accepted(read(new_token), b'fixture-alpha')
        self.assertEqual(witness_file.read_bytes(), witness_bytes)
        self.assertEqual(registry_file.read_bytes(), durable)
        self.check_floor_two_map_revocation(approval, destination, current_token, new_token, options, step, read)

    def check_floor_two_rename_catalog(self, destination, active, options, retained, password):
        authority = self.root / 'rename-authority'
        witness = self.root / 'rename-witness'
        for target, source in ((authority, self.authority), (witness, self.witness)):
            target.mkdir(mode=0o700)
            for path in source.iterdir():
                self.private(str((target / path.name).relative_to(self.root)), path.read_bytes())
        registry = self.current()
        catalog, name = options['approved_catalog'], options['destination_map']
        authority_file = authority / 'registry.sqlite'
        witness_file = witness / 'witness.sqlite'
        approval_inputs = {'intent': '17' * 32, 'old_row': '28' * 32, 'new_row': '39' * 32}
        unchanged = (witness_file, destination, active)
        before = authority_file.read_bytes(), tuple((p.stat().st_ino, p.read_bytes()) for p in unchanged)

        def rename(next_catalog='-', *, previous=catalog, token=retained, map_name=name, crash=None, **overrides):
            evidence = approval_inputs | overrides
            return self.command('rename-catalog', registry, previous, witness, token, map_name,
                                *evidence.values(), next_catalog, directory=authority,
                                env={'CDSE_CONTEXT_MANAGER_CRASH': crash} if crash else None)

        preview = rename()
        self.assertEqual(preview.returncode, 0, preview.stderr)
        successor = preview.stdout.decode().strip()
        self.assertEqual(int(successor[:16], 16), int(catalog[:16], 16) + 1)
        self.assertEqual(rename().stdout, preview.stdout)
        for field in approval_inputs:
            changed = {field: '40' * 32}
            self.assertNotEqual(rename(**changed).stdout, preview.stdout)
            refused = rename(successor, **changed)
            self.assertEqual((refused.returncode, refused.stdout), (2, b''))
        for refused, status in ((rename(new_row=approval_inputs['old_row']), 1),
                                (rename(map_name='missing'), 1),
                                (rename(token=retained[:16] + '00' * 32), 2),
                                (rename(successor, crash='after-write'), 86)):
            self.assertEqual((refused.returncode, refused.stdout), (status, b''), refused.stderr)
        self.assertEqual(authority_file.read_bytes(), before[0])
        committed = rename(successor, crash='after-commit')
        self.assertEqual((committed.returncode, committed.stdout), (86, b''), committed.stderr)
        self.assertEqual(self.command('map-anchor', directory=authority).stdout, preview.stdout)
        for map_name in (name, self.destination):
            old_map = self.command('map-read', map_name, registry, catalog)
            new_map = self.command('map-read', map_name, registry, successor, directory=authority)
            self.assertEqual((new_map.returncode, new_map.stdout), (0, old_map.stdout))
        self.assertEqual(self.command('witness-check', registry, successor, directory=witness).returncode, 2)
        codec = self.codec_args(token=retained, password=password)
        codec[1], codec[5:10] = str(authority), [registry, successor, str(witness), retained, name]
        ordinal = next(i + 1 for i, slot in enumerate(self.ordered) if slot[1:] == ['data', 1, 'value'])
        with closing(sqlite3.connect(destination.as_uri() + '?mode=ro', uri=True)) as db:
            salt, frame = db.execute('SELECT salt,frame FROM cdse_column_v2_cells WHERE ordinal=?', (ordinal,)).fetchone()
        codec[-2:] = [salt.hex(), frame.hex()]
        blocked = self.invoke(codec)
        self.assertEqual((blocked.returncode, blocked.stdout), (2, b''), blocked.stderr)
        self.assertEqual(tuple((p.stat().st_ino, p.read_bytes()) for p in unchanged), before[1])

        durable = authority_file.read_bytes()
        for field in approval_inputs:
            result = rename(successor, **{field: '40' * 32})
            self.assertEqual((result.returncode, result.stdout), (2, b''))
        retried = rename(successor)
        self.assertEqual((retried.returncode, retried.stdout), (0, preview.stdout))
        self.assertEqual(authority_file.read_bytes(), durable)
        with closing(sqlite3.connect(authority_file)) as db, db:
            revision, digest = db.execute('SELECT revision,approval FROM context_document_renames').fetchone()
            parts = (b'CDSE-HKX-FLOOR2-RENAME-APPROVAL-v1\0', bytes.fromhex(registry),
                     bytes.fromhex(catalog), bytes.fromhex(retained), bytes([len(name)]), name.encode(),
                     *(bytes.fromhex(value) for value in approval_inputs.values()))
            self.assertEqual((revision, digest), (bytes.fromhex(successor[:16]), hashlib.sha256(b''.join(parts)).digest()))

        acknowledged = self.command('witness-advance', registry, successor, retained, directory=witness)
        self.assertEqual(acknowledged.returncode, 0, acknowledged.stderr)
        new_token = acknowledged.stdout.decode().strip()
        codec[8] = new_token
        opened = self.invoke(codec)
        self.assertEqual((opened.returncode, opened.stdout), (0, b'fixture-alpha'.hex().encode() + b'\n'), opened.stderr)
        retried = rename(successor)
        self.assertEqual((retried.returncode, retried.stdout), (0, preview.stdout))
        self.assertEqual(authority_file.read_bytes(), durable)

        # A later catalog successor retains the earlier approval. Any retained
        # record alteration invalidates even a read of unrelated map metadata.
        later = rename(previous=successor, token=new_token, old_row=approval_inputs['new_row'], new_row='51' * 32)
        self.assertEqual(later.returncode, 0, later.stderr)
        later_anchor = later.stdout.decode().strip()
        result = rename(later_anchor, previous=successor, token=new_token,
                        old_row=approval_inputs['new_row'], new_row='51' * 32)
        self.assertEqual((result.returncode, result.stdout), (0, later.stdout))
        with closing(sqlite3.connect(authority_file)) as db, db:
            self.assertEqual(db.execute('SELECT count(*) FROM context_document_renames').fetchone(), (2,))
            db.execute('UPDATE context_document_renames SET approval=zeroblob(32) WHERE revision=?', (revision,))
        refused = self.command('map-anchor', directory=authority)
        self.assertEqual((refused.returncode, refused.stdout), (1, b''))

    def check_floor_two_map_revocation(self, approval, destination, previous_token, token, options, step, read):
        catalog, name = options['approved_catalog'], options['destination_map']
        registry, witness = self.authority / 'registry.sqlite', self.witness / 'witness.sqlite'
        registry_token = self.current()
        authority = (registry.read_bytes(), witness.read_bytes())
        source_map = self.map_read(name=approval['map']).stdout
        retained = (destination, Path(approval['source']), Path(approval['plan']), options['catalog_preview'],
                    options['image_receipt'], options['promotion_intent'])
        preserved = tuple((path.read_bytes(), path.stat().st_ino) for path in retained)
        preview = '--preview-v2-catalog-revocation'
        stale = step(preview, catalog_witness=previous_token)
        self.assertEqual((stale.returncode, stale.stdout), (2, b''), stale.stderr)

        clone = self.root / 'revocation-replay'
        clone.mkdir(mode=0o700)
        self.private('revocation-replay/registry.sqlite', authority[0])
        planned = self.command('map-remove', name, registry_token, catalog, directory=clone)
        self.assertEqual(planned.returncode, 0, planned.stderr)
        successor = planned.stdout.decode().strip()
        self.assertEqual(int(successor[:16], 16), int(catalog[:16], 16) + 1)

        def approval_token(next_catalog):
            body = b'CDSE-HKX-FLOOR2-CATALOG-REVOCATION-v1\0' + bytes.fromhex(
                options['catalog_preview_digest'] + token + next_catalog)
            return hmac.digest(b'k' * 32, body, 'sha256').hex()

        pin = approval_token(successor)
        expected = (f'state=revocation-preview-v2\nnext-catalog={successor}\nrevocation-token={pin}\n').encode()
        for _ in range(2):
            ready = step(preview, catalog_witness=token)
            self.assertEqual((ready.returncode, ready.stdout, ready.stderr), (0, expected, b''))

        def complete(**overrides):
            args = dict(catalog_witness=token, revocation_token=pin, approved_revoked_catalog=successor)
            return step('--revoke-v2-catalog', **(args | overrides))

        conflicting = successor[:16] + '00' * 32
        for override, code in (
            ({'revocation_token': None}, 1),
            ({'revocation_token': '00' * 32}, 1),
            ({'catalog_witness': previous_token}, 1),
            ({'approved_revoked_catalog': conflicting, 'revocation_token': approval_token(conflicting)}, 2),
        ):
            refused = complete(**override)
            self.assertEqual((refused.returncode, refused.stdout), (code, b''), refused.stderr)
        self.assertEqual((registry.read_bytes(), witness.read_bytes()), authority)

        with closing(sqlite3.connect(witness)) as db:
            db.execute('BEGIN IMMEDIATE')
            pending = complete()
            self.assertEqual((pending.returncode, pending.stdout), (1, b''), pending.stderr)
            db.rollback()
        self.assertEqual(witness.read_bytes(), authority[1])
        self.assertEqual(self.map_current(), successor)
        tombstone = json.loads(self.map_read(name=name).stdout)
        self.assertEqual(tombstone, dict(resource=approval['lookups'][0], role=4, active=0, slots=[]))
        committed = registry.read_bytes()
        blocked = read(token)
        self.assertEqual((blocked.returncode, blocked.stdout), (2, b''), blocked.stderr)

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = complete(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertNotEqual(witness.read_bytes(), authority[1])
        done = complete()
        self.assertEqual((done.returncode, done.stderr), (0, b''))
        acknowledged = dict(line.split('=', 1) for line in done.stdout.decode().splitlines())['witness-token']
        self.assertEqual(int(acknowledged[:16], 16), int(token[:16], 16) + 1)
        expected = (f'state=catalog-revoked-v2\ncatalog={successor}\nwitness-token={acknowledged}\n').encode()
        self.assertEqual(done.stdout, expected)
        finished = witness.read_bytes()
        retry = complete()
        self.assertEqual((retry.returncode, retry.stdout, retry.stderr), (0, expected, b''))
        denied = read(acknowledged)
        self.assertEqual((denied.returncode, denied.stdout), (2, b''), denied.stderr)
        self.assertEqual((registry.read_bytes(), witness.read_bytes()), (committed, finished))
        self.assertEqual(self.current(), registry_token)
        self.assertEqual(self.map_read(name=approval['map']).stdout, source_map)
        self.assertEqual(tuple((path.read_bytes(), path.stat().st_ino) for path in retained), preserved)

        # Existing revocation retries verify the original image even after
        # acknowledgment. Delete will need separate durable completion proof.
        held = destination.with_name('held-after-revocation.sqlite')
        destination.rename(held)
        try:
            missing = complete()
            self.assertEqual((missing.returncode, missing.stdout), (1, b''), missing.stderr)
            replacement = self.private(str(destination.relative_to(self.root)), held.read_bytes())
            self.assertNotEqual(replacement.stat().st_ino, held.stat().st_ino)
            substituted = complete()
            self.assertEqual((substituted.returncode, substituted.stdout), (1, b''), substituted.stderr)
            self.assertEqual((registry.read_bytes(), witness.read_bytes()), (committed, finished))
        finally:
            os.replace(held, destination)
        recovered = complete()
        self.assertEqual((recovered.returncode, recovered.stdout, recovered.stderr), (0, expected, b''))
        self.assertEqual((registry.read_bytes(), witness.read_bytes()), (committed, finished))
        self.assertEqual(tuple((path.read_bytes(), path.stat().st_ino) for path in retained), preserved)
        self.check_restored_floor_two_checkpoint(authority, registry_token, successor, token, acknowledged)

    def check_restored_floor_two_checkpoint(self, previous_pair, registry, catalog, previous_token, acknowledged):
        retained = self.private('post-revocation.token', previous_token.encode() + b'\n')
        restored_registry = self.root / 'pre-revocation-registry'
        restored_witness = self.root / 'pre-revocation-witness'
        for directory in (restored_registry, restored_witness):
            directory.mkdir(mode=0o700)
        old_registry = self.private('pre-revocation-registry/registry.sqlite', previous_pair[0])
        old_witness = self.private('pre-revocation-witness/witness.sqlite', previous_pair[1])
        self.private('pre-revocation-witness/witness.initialized', b'')

        def checkpoint(registry_directory, witness_directory, *, witness_key=None, **options):
            return self.invoke(checkpoint_args(registry_directory, witness_directory, self.anchor.deployment,
                                               self.anchor.organization, self.registry_key, witness_key or self.witness_key, retained,
                                               **options))

        stale = checkpoint(self.authority, self.witness)
        self.assertEqual((stale.returncode, stale.stdout), (2, b''), stale.stderr)
        stored = checkpoint(self.authority, self.witness, transition=(previous_token, acknowledged))
        expected = (f'state=checkpoint-retained\nregistry={registry}\ncatalog={catalog}\n'
                    f'witness-token={acknowledged}\n').encode()
        self.assertEqual((stored.returncode, stored.stdout, stored.stderr), (0, expected, b''))
        self.assertEqual(retained.read_bytes(), acknowledged.encode() + b'\n')
        current = checkpoint(self.authority, self.witness)
        expected = (f'state=checkpoint-verified\nregistry={registry}\ncatalog={catalog}\n'
                    f'witness-token={acknowledged}\n').encode()
        self.assertEqual((current.returncode, current.stdout, current.stderr), (0, expected, b''))
        new_key = self.private('post-revocation-witness.key', (b'n' * 32).hex().encode() + b'\n')
        preview = checkpoint(self.authority, self.witness, new_witness_key=new_key)
        expected = witness_key_preview_output(registry, catalog, acknowledged, b'w' * 32, b'n' * 32)
        self.assertEqual((preview.returncode, preview.stdout, preview.stderr), (0, expected, b''))
        destination = self.root / 'post-revocation-rotated-witness'
        digest = expected.splitlines()[-1].decode().removeprefix('rotation-digest=')
        staged = checkpoint(self.authority, self.witness, new_witness_key=new_key, stage=(destination, digest))
        expected = expected.replace(b'state=witness-key-rotation-preview', b'state=witness-key-rotation-staged', 1)
        self.assertEqual((staged.returncode, staged.stdout, staged.stderr), (0, expected, b''))
        rotated = checkpoint(self.authority, destination, witness_key=new_key)
        self.assertEqual((rotated.returncode, rotated.stdout, rotated.stderr), (0, current.stdout, b''))
        refused = checkpoint(restored_registry, restored_witness, new_witness_key=new_key)
        self.assertEqual((refused.returncode, refused.stdout), (2, b''), refused.stderr)
        denied = checkpoint(restored_registry, restored_witness)
        self.assertEqual((denied.returncode, denied.stdout), (2, b''), denied.stderr)
        self.assertEqual((old_registry.read_bytes(), old_witness.read_bytes()), previous_pair)

    def check_floor_two_registration_preview(self, destination, previous_token, token, catalog_options, step, target_password_file):
        control = self.root / 'registration-control'
        control.mkdir(mode=0o700)
        engine = control / 'engine'
        engine.mkdir(mode=0o700)
        key = self.private('registration-control/org.key', b'fixture-source-key')
        snapshot = self.private('registration-control/CandidateResourcesDB', self.resources.read_bytes())
        self.private('registration-control/candidate.sqlite', destination.read_bytes())
        env = dict(self.reg_env, CDSE_FIXTURE_V2_FIELD='columnFile', CDSE_FIXTURE_V2_VALUE=destination.name)
        for directory, action in ((engine, 'init-test-engine'), (control, 'v2-registration')):
            result = subprocess.run([PAYLOAD, directory, action], env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, 'registration preview fixture creation failed')
        active = engine / 'ResourcesDB'
        with closing(sqlite3.connect(active)) as db:
            db.execute('pragma journal_mode=DELETE')
        active.chmod(0o600)
        snapshot_bytes = snapshot.read_bytes()
        active_bytes = active.read_bytes()
        args = {'registration-resources': snapshot, 'registration-resources-digest': hashlib.sha256(snapshot_bytes).hexdigest(),
                'active-resources': active, 'registration-key-file': key, 'org-resource-id': self.registration_org,
                'storage-id': self.registration_storage, 'document-id': 'fixture-copy', 'metadata-profile': self.metadata_profile}

        def run_registration(action, witness=token, output=None, changes=None, env=None, cell=None, **overrides):
            options = args | overrides
            flags = tuple(arg for name, value in options.items() if value is not None for arg in (f'--{name}', str(value)))
            result = step(action, catalog_witness=witness, registration=flags, output=output, changes=changes, env=env,
                          **(cell or {}))
            self.assertNotIn(b'fixture-source-key', (result.stdout or b'') + result.stderr)
            self.assertNotIn(str(self.root).encode(), result.stderr)
            return result

        def preview(witness=token, **overrides):
            return run_registration('--preview-v2-registration', witness, **overrides)

        def apply(digest, witness=token, output=None):
            return run_registration('--apply-v2-registration', witness, output,
                                    **{'registration-preview-digest': digest})

        def prepare(digest):
            return run_registration('--prepare-v2-live-read', **{'registration-preview-digest': digest})

        def retire(digest, witness=token, output=None):
            return run_registration('--retire-v2-registration', witness, output,
                                    **{'registration-preview-digest': digest})

        def applied(effect, digest):
            return (f'state=registration-applied-v2\nregistration-effect={effect}\n'
                    f'registration-preview-digest={digest}\n').encode()

        def expect(effect):
            parts = (b'CDSE-HKX-FLOOR2-REGISTRATION-PREVIEW-v1\0', bytes.fromhex(catalog_options['catalog_preview_digest']),
                     bytes.fromhex(token), hashlib.sha256(snapshot_bytes).digest(), hashlib.sha256(active.read_bytes()).digest(),
                     bytes([int(effect == 'present')]))
            fields = ('registration-resources', 'active-resources', 'org-resource-id', 'storage-id', 'document-id', 'metadata-profile')
            digest = hashlib.sha256(b''.join(parts) + b''.join(str(args[f]).encode() + b'\0' for f in fields)).hexdigest()
            result = preview()
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f'state=registration-preview-v2\nregistration-effect={effect}\n'
                                 f'registration-preview-digest={digest}\n'.encode(), b''))
            return digest

        def retire_current():
            reviewed = expect('present')
            result = retire(reviewed)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, f'state=registration-retired-v2\nregistration-effect=absent\n'
                                 f'registration-preview-digest={reviewed}\n'.encode(), b''))

        approved = expect('insert')
        self.assertEqual(expect('insert'), approved)
        rejected = prepare(approved)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        stale = preview(previous_token)
        self.assertEqual((stale.returncode, stale.stdout), (2, b''), stale.stderr)
        wrong_key = self.private('registration-control/wrong.key', b'invalid-key')
        for override in ({'registration-key-file': wrong_key}, {'document-id': 'wrong'},
                         {'registration-resources-digest': '00' * 32}, {'registration-resources-digest': None},
                         {'org-resource-id': 'wrong'}, {'storage-id': 'wrong'}):
            denied = preview(**override)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        self.assertEqual((active.read_bytes(), snapshot.read_bytes()), (active_bytes, snapshot_bytes))
        for digest, witness, status in ((None, token, 1), ('00' * 32, token, 1), (approved, previous_token, 2)):
            denied = apply(digest, witness)
            self.assertEqual((denied.returncode, denied.stdout), (status, b''), denied.stderr)
        with closing(sqlite3.connect(active)) as db:
            db.execute('PRAGMA user_version=42')
        drifted = active.read_bytes()
        denied = apply(approved)
        self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        self.assertEqual(active.read_bytes(), drifted)
        active.write_bytes(active_bytes)
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('DELETE FROM storage')
        missing_storage = active.read_bytes()
        denied = preview()
        self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        self.assertEqual(active.read_bytes(), missing_storage)
        active.write_bytes(active_bytes)

        with closing(sqlite3.connect(snapshot)) as db:
            row = db.execute('SELECT * FROM documents WHERE id=2').fetchone()
            self.assertIsNotNone(row)
            old_row = db.execute('SELECT * FROM documents WHERE id=1').fetchone()

        alternate_dir = control / 'alternate'
        alternate_dir.mkdir(mode=0o700)
        alternate = self.private('registration-control/alternate/CandidateResourcesDB', self.resources.read_bytes())
        self.private('registration-control/alternate/candidate.sqlite', destination.read_bytes())
        alternate_name = 'fixture-renamed'
        alternate_env = dict(env, CDSE_FIXTURE_V2_DOCUMENT=alternate_name)
        result = subprocess.run([PAYLOAD, alternate_dir, 'v2-registration'], env=alternate_env,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'alternate registration fixture creation failed')
        alternate_args = {'registration-resources': alternate, 'document-id': alternate_name,
                          'registration-resources-digest': hashlib.sha256(alternate.read_bytes()).hexdigest()}
        alternate_preview = preview(**alternate_args)
        self.assertEqual(alternate_preview.returncode, 0, alternate_preview.stderr)
        self.assertIn(b'registration-effect=insert\n', alternate_preview.stdout)
        alternate_digest = alternate_preview.stdout.decode().splitlines()[-1].split('=', 1)[1]

        # Compute a valid row and lookup set for the wrong copy bytes.
        (control / 'candidate.sqlite').write_bytes(b'wrong payload')
        result = subprocess.run([PAYLOAD, control, 'v2-registration'], env=env, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'registration MAC fixture creation failed')
        bad = preview(**{'registration-resources-digest': hashlib.sha256(snapshot.read_bytes()).hexdigest()})
        self.assertEqual((bad.returncode, bad.stdout), (1, b''), bad.stderr)
        snapshot.write_bytes(snapshot_bytes)

        with closing(sqlite3.connect(active)) as db:
            db.execute('BEGIN')
            original_rows = db.execute('SELECT * FROM documents ORDER BY id').fetchall()
            original_other = [line for line in db.iterdump() if not line.startswith('INSERT INTO "documents"')]
            denied = apply(approved)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
            self.assertEqual(active.read_bytes(), active_bytes)
            self.assertFalse(active.with_name('ResourcesDB-journal').exists())

        inserted = apply(approved)
        self.assertEqual((inserted.returncode, inserted.stdout, inserted.stderr), (0, applied('insert', approved), b''))
        if Path('/dev/full').exists():
            active.write_bytes(active_bytes)
            with open('/dev/full', 'wb') as sink:
                lost = apply(approved, output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        with closing(sqlite3.connect(active)) as db:
            current_rows = db.execute('SELECT * FROM documents ORDER BY id').fetchall()
            self.assertEqual(current_rows[:-1], original_rows)
            self.assertEqual(current_rows[-1][1:], row[1:])
            self.assertEqual([line for line in db.iterdump() if not line.startswith('INSERT INTO "documents"')],
                             original_other)
        denied = apply(approved)
        self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        exact = active.read_bytes()
        present = expect('present')
        confirmed = apply(present)
        self.assertEqual((confirmed.returncode, confirmed.stdout, confirmed.stderr), (0, applied('present', present), b''))
        self.assertEqual(active.read_bytes(), exact)
        denied = preview(**alternate_args)
        self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        for approval in (alternate_digest, present):
            denied = run_registration('--apply-v2-registration',
                                      **(alternate_args | {'registration-preview-digest': approval}))
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
        self.assertEqual(active.read_bytes(), exact)
        held, parent = destination.stat(), destination.parent.stat()
        identity = (int(token[:16], 16), parent.st_dev, parent.st_ino, held.st_dev, held.st_ino,
                    held.st_uid, held.st_gid, held.st_mode, held.st_nlink, held.st_size,
                    *divmod(held.st_mtime_ns, 10**9), *divmod(held.st_ctime_ns, 10**9))
        fields = (catalog_options['destination_map'], destination, snapshot, active, self.registration_org,
                  self.registration_storage, args['document-id'], self.metadata_profile)
        body = (b'CDSE-HKX-FLOOR2-LIVE-READ-v1\0' + b''.join(n.to_bytes(8, 'big') for n in identity) +
                bytes.fromhex(token[16:]) + hashlib.sha256(destination.read_bytes()).digest() +
                hashlib.sha256(snapshot_bytes).digest() + b''.join(os.fsencode(f) + b'\0' for f in fields))
        live_digest = hashlib.sha256(body).hexdigest()
        ready = prepare(present)
        self.assertEqual((ready.returncode, ready.stdout, ready.stderr),
                         (0, f'state=live-read-prepared-v2\nlive-read-digest={live_digest}\n'.encode(), b''))
        self.assertEqual(active.read_bytes(), exact)
        self.check_floor_two_delete_preview(run_registration, catalog_options, token, previous_token,
                                            destination, snapshot, active, current_rows[-1])
        self.check_floor_two_rename_preflight(run_registration, catalog_options | {'registration_snapshot': snapshot},
                                             live_digest, destination, active,
                                             current_rows[-1], old_row, alternate, alternate_name, previous_token, token,
                                             target_password_file)
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('UPDATE documents SET resourceInfo=? WHERE id=?', (old_row[4], current_rows[-1][0]))
        conflicting = active.read_bytes()
        rejected = preview()
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        rejected = apply(present)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        rejected = retire(present)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertEqual((active.read_bytes(), snapshot.read_bytes()), (conflicting, snapshot_bytes))
        active.write_bytes(exact)

        # Add an unrelated protected document and verify that retirement preserves it.
        other = (current_rows[-1][0] + 1, *old_row[1:])
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in other) + ')', other)
        with_sibling = active.read_bytes()
        approved_retirement = expect('present')
        for digest, witness, status in ((None, token, 1), (present, token, 1),
                                        (approved_retirement, previous_token, 2)):
            denied = retire(digest, witness)
            self.assertEqual((denied.returncode, denied.stdout), (status, b''), denied.stderr)
            self.assertEqual(active.read_bytes(), with_sibling)
        with closing(sqlite3.connect(active)) as db:
            db.execute('BEGIN')
            self.assertEqual(db.execute('SELECT count(*) FROM documents').fetchone(), (len(current_rows) + 1,))
            denied = retire(approved_retirement)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
            self.assertEqual(active.read_bytes(), with_sibling)
            self.assertFalse(active.with_name('ResourcesDB-journal').exists())

        retire_current()
        if Path('/dev/full').exists():
            active.write_bytes(with_sibling)
            with open('/dev/full', 'wb') as sink:
                lost = retire(approved_retirement, output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        with closing(sqlite3.connect(active)) as db:
            self.assertEqual(db.execute('SELECT * FROM documents ORDER BY id').fetchall(), [*original_rows, other])
            self.assertEqual([line for line in db.iterdump() if not line.startswith('INSERT INTO "documents"')],
                             original_other)
        absent = active.read_bytes()
        for digest in (approved_retirement, expect('insert')):
            denied = retire(digest)
            self.assertEqual((denied.returncode, denied.stdout), (1, b''), denied.stderr)
            self.assertEqual(active.read_bytes(), absent)
        self.assertEqual(snapshot.read_bytes(), snapshot_bytes)
        active.write_bytes(exact)
        self.check_floor_two_rename_catalog(destination, active, catalog_options, token, target_password_file.read_bytes())
        return active, snapshot, live_digest, retire_current, alternate, alternate_name

    def check_floor_two_delete_preview(self, register, options, token, stale_token, image, snapshot, active, row):
        intent = snapshot.with_name('delete.intent')
        quarantine = image.with_name('delete-quarantine.sqlite')
        registry_file = self.authority / 'registry.sqlite'
        witness_file = self.witness / 'witness.sqlite'
        before = {path: (path.stat().st_ino, path.read_bytes())
                  for path in (image, snapshot, active, registry_file, witness_file)}

        def preview(**overrides):
            flags = {'delete-intent-file': intent, 'delete-quarantine': quarantine}
            return register('--preview-v2-delete', **(flags | overrides))

        def refused(result, status=1):
            self.assertEqual((result.returncode, result.stdout), (status, b''), result.stderr)

        refused(preview(witness=stale_token), 2)
        for flags in ({'delete-intent-file': None}, {'delete-quarantine': None},
                      {'delete-intent-file': image.parent / 'delete.intent'},
                      {'delete-intent-file': active.parent / 'delete.intent'},
                      {'delete-quarantine': active.parent / quarantine.name}, {'delete-quarantine': image},
                      {'delete-quarantine': image.with_name(image.name + '-wal')},
                      {'registration-preview-digest': '00' * 32}):
            refused(preview(**flags))
        quarantine.symlink_to(image)
        refused(preview())
        quarantine.unlink()
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('DELETE FROM documents WHERE id=?', (row[0],))
        refused(preview())
        active.write_bytes(before[active][1])
        self.assertFalse(intent.exists())

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as output:
                lost = preview(output=output)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertTrue(intent.exists())
        result = preview()
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        content, inode = intent.read_bytes(), intent.stat().st_ino
        self.assertEqual(intent.stat().st_mode & 0o777, 0o600)
        fields = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(fields['state'], 'delete-intent-prepared-v2')
        self.assertEqual(fields['delete-intent-digest'], hashlib.sha256(content).hexdigest())
        catalog, registry, name = options['approved_catalog'], self.current(), options['destination_map']
        fork = self.root / 'delete-preview-authority'
        fork.mkdir(mode=0o700)
        self.private('delete-preview-authority/registry.sqlite', before[registry_file][1])
        tombstone = self.command('map-remove', name, registry, catalog, directory=fork)
        self.assertEqual(tombstone.returncode, 0, tombstone.stderr)
        self.assertEqual(fields['next-catalog'], tombstone.stdout.decode().strip())
        digest_inputs = bytes.fromhex(options['catalog_preview_digest'] + token + fields['next-catalog'])
        revocation = hmac.digest(b'k' * 32, b'CDSE-HKX-FLOOR2-CATALOG-REVOCATION-v1\0' + digest_inputs, 'sha256')
        cells = [value.encode() for value in row[1:]]
        row_id = row[0].to_bytes(8, 'big')
        row_digest = hashlib.sha256(b'CDSE-HKX-FLOOR2-RENAME-ROW-v1\0' + row_id +
                                    b''.join(len(value).to_bytes(4, 'big') + value for value in cells)).digest()
        identity = tuple(value for path in (active, image) for entry in (path.parent, path)
                         for value in (entry.stat().st_dev, entry.stat().st_ino))
        image_stat = image.stat()
        identity += (image_stat.st_size, image_stat.st_uid, image_stat.st_gid, image_stat.st_mode, image_stat.st_nlink)
        resource = json.loads(self.map_read(name=name).stdout)['resource']
        text = (active, snapshot, image, quarantine, self.registration_org, self.registration_storage,
                'fixture-copy', self.metadata_profile, name, resource)
        body = (b'CDSE-FLOOR2-DELETE-INTENT-v1\0' + bytes.fromhex(registry + catalog + token + fields['next-catalog']) +
                revocation + bytes.fromhex(options['catalog_preview_digest']) +
                b''.join(hashlib.sha256(before[path][1]).digest() for path in (snapshot, active, image)) +
                row_id + row_digest + b''.join(value.to_bytes(8, 'big') for value in identity) +
                b''.join(os.fsencode(value) + b'\0' for value in text))
        self.assertEqual(content, body + hmac.digest(b'k' * 32, body, 'sha256'))
        self.assertEqual(preview().stdout, result.stdout)
        refused(preview(**{'delete-quarantine': image.with_name('another-quarantine')}))
        self.assertEqual((intent.stat().st_ino, intent.read_bytes()), (inode, content))
        self.assertFalse(quarantine.exists())
        self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in before}, before)
        self.check_floor_two_delete_apply(register, options, token, stale_token, image, active, row,
                                          intent, quarantine, fields)

    def check_floor_two_delete_apply(self, register, options, token, stale_token, image, active, row,
                                    intent, quarantine, fields):
        fork, witness = self.root / 'delete-apply-manager', self.root / 'delete-apply-witness'
        for target, source in ((fork, self.authority), (witness, self.witness)):
            target.mkdir(mode=0o700)
            for file in source.iterdir():
                self.private(str((target / file.name).relative_to(self.root)), file.read_bytes())
        registry_file, witness_file = fork / 'registry.sqlite', witness / 'witness.sqlite'
        old_db, old_registry, old_witness = (path.read_bytes() for path in (active, registry_file, witness_file))
        sibling = self.private(str(image.with_name('delete-sibling').relative_to(self.root)), b'sibling payload')
        unchanged = {path: (path.stat().st_ino, path.read_bytes()) for path in (image, sibling, intent)}
        successor = fields['next-catalog']
        flags = {'delete-intent-file': intent, 'delete-quarantine': quarantine,
                 'delete-intent-digest': fields['delete-intent-digest'], 'approved-delete-catalog': successor}

        def apply(*, interrupt=None, witness_token=token, output=None, **overrides):
            env = {'CDSE_DEBUG_DELETE_INTERRUPT': interrupt} if interrupt else None
            return register('--apply-v2-delete', witness=witness_token, changes={'manager': str(fork),
                            'witness': str(witness)}, env=env, output=output, **(flags | overrides))

        def expect(result, code, stdout=b''):
            self.assertEqual((result.returncode, result.stdout), (code, stdout), result.stderr)

        def layout():
            with closing(sqlite3.connect(active)) as db:
                return db.execute('SELECT * FROM documents ORDER BY id').fetchall()

        original_rows = layout()
        try:
            for overrides in ({'delete-intent-digest': None}, {'delete-intent-digest': '00' * 32},
                              {'approved-delete-catalog': None}, {'approved-delete-catalog': '00' * 40},
                              {'delete-quarantine': image.with_name('other-quarantine')}):
                expect(apply(**overrides), 1)
            expect(apply(witness_token=stale_token), 1)
            quarantine.symlink_to(image)
            expect(apply(), 1)
            quarantine.unlink()
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('UPDATE documents SET id=? WHERE id=?', (max(r[0] for r in original_rows) + 1, row[0]))
            expect(apply(), 1)
            active.write_bytes(old_db)
            self.assertEqual((active.read_bytes(), registry_file.read_bytes(), witness_file.read_bytes()),
                             (old_db, old_registry, old_witness))

            interrupted = apply(interrupt='after-row')
            debug = interrupted.returncode == 86
            if debug:
                expect(interrupted, 86)
                self.assertEqual((registry_file.read_bytes(), witness_file.read_bytes()), (old_registry, old_witness))
                self.assertEqual(layout(), [sibling_row for sibling_row in original_rows if sibling_row != row])
                expect(apply(interrupt='after-catalog'), 86)
                self.assertEqual(self.command('map-anchor', directory=fork).stdout.decode().strip(), successor)
                self.assertEqual(witness_file.read_bytes(), old_witness)
                retired = active.read_bytes()
                active.write_bytes(old_db)
                expect(apply(), 2)
                self.assertEqual((active.read_bytes(), witness_file.read_bytes()), (old_db, old_witness))
                active.write_bytes(retired)
                expect(apply(interrupt='after-witness'), 86)
            else:
                self.assertEqual(interrupted.returncode, 0, interrupted.stderr)
            if Path('/dev/full').exists():
                with open('/dev/full', 'wb') as sink:
                    lost = apply(output=sink)
                self.assertEqual(lost.returncode, 1, lost.stderr)

            durable = tuple(path.read_bytes() for path in (active, registry_file, witness_file))
            result = apply()
            self.assertEqual((result.returncode, result.stderr), (0, b''))
            output = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
            self.assertEqual(output['state'], 'delete-revoked-v2')
            self.assertEqual(output['catalog'], successor)
            self.assertEqual(int(output['witness-token'][:16], 16), int(token[:16], 16) + 1)
            self.assertEqual(self.command('witness-check', self.current(), successor, directory=witness).returncode, 0)
            expect(apply(), 0, result.stdout)
            self.assertEqual(tuple(path.read_bytes() for path in (active, registry_file, witness_file)), durable)
            self.assertEqual(layout(), [sibling_row for sibling_row in original_rows if sibling_row != row])
            active.write_bytes(old_db)
            expect(apply(), 2)
            self.assertEqual((active.read_bytes(), registry_file.read_bytes(), witness_file.read_bytes()),
                             (old_db, *durable[1:]))
            active.write_bytes(durable[0])
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')', row)
                db.execute('UPDATE documents SET resourceInfo=? WHERE id=?', ('unrelated', row[0]))
            expect(apply(), 1)
            self.assertEqual((registry_file.read_bytes(), witness_file.read_bytes()), durable[1:])
            self.assertFalse(quarantine.exists())
            self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in unchanged}, unchanged)
            if debug and not self.finalize_renamed_delete:
                # Quarantine changes image ctime, which the earlier live-read approval pins.
                self.addCleanup(self.check_floor_two_delete_quarantine, register, fork, witness, token,
                                output['witness-token'], flags, active, image, quarantine, row, durable[0])
        finally:
            active.write_bytes(old_db)
            sibling.unlink()

    def set_floor_two_delete_storage_path(self, active, path, alias=None):
        env = dict(self.reg_env, CDSE_FIXTURE_STORAGE_PATH=str(path))
        if alias:
            env['CDSE_FIXTURE_STORAGE_ALIAS'] = alias
        result = subprocess.run([PAYLOAD, active.parent, 'test-storage-path'], env=env, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def check_floor_two_delete_quarantine(self, register, fork, witness, original_token, token,
                                         flags, active, image, quarantine, row, retired, renamed=False):
        action = '--quarantine-v2-renamed-delete' if renamed else '--quarantine-v2-delete'
        state = b'state=renamed-delete-quarantined-v2\n' if renamed else b'state=delete-quarantined-v2\n'

        def move(interrupt=None, **overrides):
            flags_with_token = flags | {'delete-witness-token': token} | overrides
            return register(action, witness=original_token,
                            changes={'manager': str(fork), 'witness': str(witness)},
                            env={'CDSE_DEBUG_DELETE_INTERRUPT': interrupt} if interrupt else None, **flags_with_token)

        def expect(result, code, stdout=b''):
            self.assertEqual((result.returncode, result.stdout), (code, stdout), result.stderr)
            if code == 0:
                self.assertEqual(result.stderr, b'')

        registry_file, witness_file = fork / 'registry.sqlite', witness / 'witness.sqlite'
        authority = registry_file.read_bytes(), witness_file.read_bytes()
        image_stat, payload = image.stat(), image.read_bytes()
        sibling = self.private(str(image.with_name('quarantine-sibling').relative_to(self.root)), b'sibling payload')
        alias = self.root / 'aliased-delete-storage'
        parked = image.with_name('delete-parked.sqlite')
        active_before = active.read_bytes()
        try:
            active.write_bytes(retired)
            self.set_floor_two_delete_storage_path(active, active.parent)
            expect(move(), 1)
            self.set_floor_two_delete_storage_path(active, image.parent)
            baseline = active.read_bytes()
            expect(move(**{'delete-witness-token': None}), 1)
            expect(move(**{'delete-witness-token': original_token}), 2)
            if renamed:
                expect(move(**{'rename-intent-digest': '00' * 32}), 1)
                expect(move(**{'renamed-witness-token': original_token}), 1)
            alias.symlink_to(image.parent, target_is_directory=True)
            self.set_floor_two_delete_storage_path(active, alias, 'test-alias-storage')
            expect(move(), 1)
            alias.unlink()
            active.write_bytes(baseline)
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')', row)
            expect(move(), 2)
            active.write_bytes(baseline)
            self.private(str(quarantine.relative_to(self.root)), payload)
            expect(move(), 1)
            quarantine.unlink()
            image.rename(parked)
            expect(move(), 1)
            self.private(str(quarantine.relative_to(self.root)), payload)
            expect(move(), 1)
            quarantine.unlink()
            parked.rename(image)
            self.assertEqual(image.stat().st_ino, image_stat.st_ino)
            expect(move(interrupt='after-quarantine-move'), 86)
            self.assertFalse(image.exists())
            self.assertEqual((quarantine.stat().st_ino, quarantine.read_bytes()), (image_stat.st_ino, payload))
            expect(move(), 0, state)
            expect(move(), 0, state)
            if renamed:
                quarantine.rename(parked)
                self.private(str(quarantine.relative_to(self.root)), payload)
                expect(move(), 1)
                self.assertNotEqual(quarantine.stat().st_ino, image_stat.st_ino)
                os.replace(parked, quarantine)
                expect(move(), 0, state)
            self.assertEqual((registry_file.read_bytes(), witness_file.read_bytes()), authority)
            self.assertEqual(active.read_bytes(), baseline)
            self.assertEqual(sibling.read_bytes(), b'sibling payload')
            self.check_floor_two_delete_finalization(register, fork, witness, original_token, token,
                                                     flags, active, image, quarantine, row, renamed=renamed)
            self.assertEqual((registry_file.read_bytes(), witness_file.read_bytes()), authority)
            self.assertEqual(active.read_bytes(), baseline)
            self.assertEqual(sibling.read_bytes(), b'sibling payload')
        finally:
            active.write_bytes(active_before)
            sibling.unlink()
            if not image.exists():
                held = parked if parked.exists() else quarantine
                if held.exists():
                    held.rename(image)
            if alias.is_symlink():
                alias.unlink()

    def check_floor_two_delete_finalization(self, register, fork, witness, original_token, token,
                                            flags, active, image, quarantine, row, *, renamed):
        action = '--finalize-v2-renamed-delete' if renamed else '--finalize-v2-delete'
        state = 'renamed-delete-completed-v2' if renamed else 'delete-completed-v2'
        authorization = flags['delete-intent-file'].with_suffix('.authorization')
        completion = authorization.with_suffix('.completion')
        pins = flags | {'delete-witness-token': token, 'delete-authorization-file': authorization,
                        'delete-completion-file': completion}

        def finalize(interrupt=None, output=None, **overrides):
            return register(action, witness=original_token, output=output,
                            changes={'manager': str(fork), 'witness': str(witness)},
                            env={'CDSE_DEBUG_DELETE_INTERRUPT': interrupt} if interrupt else None,
                            **(pins | overrides))

        def expect(result, code, stdout=b''):
            self.assertEqual((result.returncode, result.stdout), (code, stdout), result.stderr)
            if code == 0:
                self.assertEqual(result.stderr, b'')

        def evidence(path, stage):
            wire = path.read_bytes()
            before = (b'CDSE-FLOOR2-DELETE-REMOVAL-v1\0' + bytes([stage]) +
                      bytes.fromhex(flags['delete-intent-digest'] + flags['approved-delete-catalog'] + token))
            self.assertTrue(wire.startswith(before))
            self.assertTrue(wire[:-32].endswith(os.fsencode(authorization) + b'\0' + os.fsencode(completion) + b'\0'))
            self.assertEqual(wire[-32:], hmac.digest(b'k' * 32, wire[:-32], 'sha256'))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            return wire

        baseline = active.read_bytes()
        inode, image_bytes = quarantine.stat().st_ino, quarantine.read_bytes()
        for overrides in ({'delete-authorization-file': None}, {'delete-completion-file': None},
                          {'delete-authorization-file': completion},
                          {'delete-completion-file': quarantine.with_suffix('.unsafe')},
                          {'delete-authorization-file': active.parent / 'unsafe'}):
            expect(finalize(**overrides), 1)
        expect(finalize(**{'delete-witness-token': original_token}), 2)
        parked = image.with_name('parked-finalization.sqlite')
        quarantine.rename(parked)
        try:
            expect(finalize(), 1)
            self.assertFalse(authorization.exists())
            self.assertFalse(completion.exists())
        finally:
            parked.rename(quarantine)

        completion.write_bytes(b'occupied')
        expect(finalize(), 1)
        completion.unlink()
        expect(finalize(interrupt='after-removal-authorization'), 86)
        proof = evidence(authorization, 1)
        auth_inode = authorization.stat().st_ino
        self.assertEqual((quarantine.stat().st_ino, quarantine.read_bytes()), (inode, image_bytes))
        self.assertFalse(completion.exists())

        authorization.write_bytes(proof[:-1] + bytes([proof[-1] ^ 1]))
        expect(finalize(), 1)
        authorization.write_bytes(proof)
        expect(finalize(**{'delete-completion-file': completion.with_name('other.completion')}), 1)
        expect(finalize(interrupt='after-removal-unlink'), 86)
        self.assertFalse(image.exists())
        self.assertFalse(quarantine.exists())
        self.assertFalse(completion.exists())
        if renamed:
            expect(finalize(**{'rename-intent-digest': '00' * 32}), 1)
            expect(finalize(**{'renamed-witness-token': original_token}), 1)
            expect(finalize(**{'delete-witness-token': original_token}), 2)
            saved = authorization.with_suffix('.held')
            authorization.rename(saved)
            try:
                expect(finalize(), 1)
            finally:
                saved.rename(authorization)
            self.assertFalse(completion.exists())
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')', row)
        expect(finalize(), 1)
        self.assertFalse(completion.exists())
        active.write_bytes(baseline)

        expect(finalize(interrupt='after-removal-completion'), 86)
        record = evidence(completion, 2)
        completed_inode = completion.stat().st_ino
        stdout = (f'state={state}\nremoval-authorization-digest={hashlib.sha256(proof).hexdigest()}\n'
                  f'completion-digest={hashlib.sha256(record).hexdigest()}\n').encode()
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                refused = finalize(output=sink)
            self.assertEqual(refused.returncode, 1, refused.stderr)
        expect(finalize(), 0, stdout)
        self.assertEqual((authorization.stat().st_ino, authorization.read_bytes()), (auth_inode, proof))
        self.assertEqual((completion.stat().st_ino, completion.read_bytes()), (completed_inode, record))
        self.private(str(quarantine.relative_to(self.root)), image_bytes)
        try:
            expect(finalize(), 1)
            self.assertEqual(quarantine.read_bytes(), image_bytes)
        finally:
            quarantine.unlink()
        self.assertFalse(image.exists())
        self.assertFalse(quarantine.exists())

    def check_floor_two_rename_preflight(self, run_registration, options, live_digest, image, active, row,
                                        sibling, alternate, alternate_name, previous_token, token, password_file):
        intent = active.parent.parent / 'rename.preflight'
        old_name = 'fixture-copy'
        authority = self.authority_files()
        image_before = image.stat().st_ino, image.read_bytes()
        active_bytes = active.read_bytes()

        def rename(name=alternate_name, **overrides):
            flags = {'new-document-id': name, 'rename-preflight': intent} | overrides
            return run_registration('--preview-v2-rename', **flags)

        for denied, status in (
            (rename(old_name), 1),
            (rename(name='bad\tname'), 1),
            (rename(witness=previous_token), 2),
            (rename(**{'rename-preflight': active.parent / 'rename.preflight'}), 1),
            (rename(**{'registration-preview-digest': '00' * 32}), 1),
        ):
            self.assertEqual((denied.returncode, denied.stdout), (status, b''), denied.stderr)
        self.assertFalse(intent.exists())

        intent.symlink_to(active)
        refused = rename()
        self.assertEqual((refused.returncode, refused.stdout), (1, b''), refused.stderr)
        intent.unlink()
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = rename(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        result = rename()
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        record = intent.read_bytes()
        saved = intent.stat().st_ino
        self.assertEqual(intent.stat().st_mode & 0o777, 0o600)
        body = (b'CDSE-HKX-FLOOR2-RENAME-ROW-v1\0' + row[0].to_bytes(8, 'big') +
                b''.join(len(value.encode()).to_bytes(4, 'big') + value.encode() for value in row[1:]))
        row_digest = hashlib.sha256(body).digest()
        active_identity = (active.parent.stat().st_dev, active.parent.stat().st_ino,
                           active.stat().st_dev, active.stat().st_ino)
        resource = json.loads(self.map_read(name=options['destination_map']).stdout)['resource']
        fields = (self.registration_org, self.registration_storage, old_name, alternate_name, self.metadata_profile,
                  options['destination_map'], resource)
        body = (b'CDSE-HKX-FLOOR2-RENAME-PREFLIGHT-v1\0' +
                bytes.fromhex(options['catalog_preview_digest'] + live_digest) + hashlib.sha256(active_bytes).digest() +
                row_digest + b''.join(num.to_bytes(8, 'big') for num in active_identity) +
                b''.join(field.encode() + b'\0' for field in fields))
        self.assertEqual(record, body + hmac.digest(b'k' * 32, body, 'sha256'))
        self.assertEqual(result.stdout.decode(), 'state=rename-preflight-v2\n'
                         f'rename-preflight-digest={hashlib.sha256(record).hexdigest()}\n'
                         f'old-row-digest={row_digest.hex()}\n')

        def refused_without_write(result):
            self.assertEqual((result.returncode, result.stdout), (1, b''), result.stderr)
            self.assertEqual((intent.stat().st_ino, intent.read_bytes()), (saved, record))

        refused_without_write(rename('different-vacant-name'))
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('PRAGMA user_version=41')
        refused_without_write(rename())
        active.write_bytes(active_bytes)
        with closing(sqlite3.connect(alternate)) as db:
            occupied = db.execute('SELECT documentIdLookup FROM documents WHERE id=2').fetchone()[0]
        insert = 'INSERT INTO documents VALUES (' + ','.join('?' for _ in row) + ')'
        rejected_path = intent.with_suffix('.rejected')
        for name, conflicting in ((alternate_name, (row[0] + 1, *row[1:])),
                                  (alternate_name, (row[0] + 1, *sibling[1:15], occupied, *row[16:])),
                                  ('fixture-document', (row[0] + 1, *sibling[1:15], None, *sibling[16:]))):
            with closing(sqlite3.connect(active)) as db, db:
                db.execute(insert, conflicting)
            refused_without_write(rename(name, **{'rename-preflight': rejected_path}))
            self.assertFalse(rejected_path.exists())
            active.write_bytes(active_bytes)
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('DELETE FROM documents WHERE id=?', (row[0],))
        refused_without_write(rename(**{'rename-preflight': rejected_path}))
        self.assertFalse(rejected_path.exists())
        active.write_bytes(active_bytes)
        self.assertEqual(rename().stdout, result.stdout)
        self.check_floor_two_rename_selector(rename, run_registration, intent, record, active, row, alternate_name,
                                            options | {'destination_image': image}, token, password_file)
        self.assertEqual((image.stat().st_ino, image.read_bytes(), active.read_bytes(), self.authority_files()),
                         (*image_before, active_bytes, authority))

    def check_floor_two_rename_selector(self, rename, registration, intent, preflight, active, row, new_name,
                                       options, token, password_file):
        path = intent.with_suffix('.selector')
        approved = hashlib.sha256(preflight).hexdigest()

        def prepare(file=path, pin=approved, **kwargs):
            return rename(**({'rename-selector-file': file, 'rename-preflight-digest': pin} | kwargs))

        for rejected in (prepare(pin='00' * 32), prepare(pin=None), prepare(file=None),
                         prepare(file=intent), prepare(file=active.parent / 'staged.selector')):
            self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertFalse(path.exists())
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = prepare(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        outcome = prepare()
        self.assertEqual((outcome.returncode, outcome.stderr), (0, b''))
        evidence = path.read_bytes()
        inode = path.stat().st_ino
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(outcome.stdout, b'state=rename-selector-prepared-v2\nrename-selector-digest=' +
                         hashlib.sha256(evidence).hexdigest().encode() + b'\n')
        self.assertEqual(prepare().stdout, outcome.stdout)
        self.assertEqual((path.stat().st_ino, path.read_bytes()), (inode, evidence))
        domain = b'CDSE-FLOOR2-RENAME-SELECTOR-REVIEW-v1\0'
        prefix = domain + bytes.fromhex(approved)
        self.assertTrue(evidence.startswith(prefix))
        self.assertEqual(evidence[-32:], hmac.digest(b'k' * 32, evidence[:-32], 'sha256'))
        lookup = evidence[len(prefix):len(prefix) + 64].decode()
        selector = evidence[len(prefix) + 64:-32].decode()
        self.assertTrue(selector.startswith('cdsr1:'))
        wire = bytes.fromhex(selector[6:])
        self.assertEqual(len(wire), 32 + 12 + len(new_name.encode()) + 16)
        self.assertNotIn(new_name.encode(), evidence)
        fresh = path.with_suffix('.second')
        self.assertEqual(prepare(file=fresh).returncode, 0)
        alternative = bytes.fromhex(fresh.read_bytes()[len(prefix) + 64 + 6:-32].decode())
        self.assertNotEqual(wire[:32], alternative[:32])
        self.assertNotEqual(wire[32:44], alternative[32:44])
        path.write_bytes(evidence[:-1] + bytes([evidence[-1] ^ 1]))
        rejected = prepare()
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''), rejected.stderr)
        self.assertNotEqual(path.read_bytes(), evidence)
        path.write_bytes(evidence)
        rename_intent, pins = self.check_floor_two_rename_intent(prepare, intent, preflight, path, fresh, active,
                                                               row, selector, lookup, options, token)
        self.check_floor_two_rename_apply(registration, rename_intent, pins, active, row, selector, lookup,
                                         new_name, options, token, password_file)

        # Exercise the production scoped registration decoder with a private
        # fixture containing the two replacement fields.
        test_dir = active.parent.parent / 'selector-read'
        test_dir.mkdir(mode=0o700)
        read_path = test_dir / 'ResourcesDB'
        for candidate, search, info, status in (
            (selector, lookup, row[4], 0),
            (selector[:-1] + ('0' if selector[-1] != '0' else '1'), lookup, row[4], 1),
            (selector + 'A', lookup, row[4], 1),
            (selector, lookup, row[4] + 'x', 1),
            (selector, row[15], row[4], 1),
        ):
            if read_path.exists():
                read_path.unlink()
            self.private(str(read_path.relative_to(self.root)), active.read_bytes())
            with closing(sqlite3.connect(read_path)) as db, db:
                db.execute('UPDATE documents SET documentId=?,documentIdLookup=?,resourceInfo=? WHERE id=?',
                           (candidate, search, info, row[0]))
            snapshot = test_dir / 'ReviewedResourcesDB'
            if snapshot.exists():
                snapshot.unlink()
            snapshot = self.private(str(snapshot.relative_to(self.root)), read_path.read_bytes())
            checked = registration('--preview-v2-registration', **{
                'registration-resources': snapshot,
                'registration-resources-digest': hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                'active-resources': read_path,
                'document-id': new_name if search == lookup else 'fixture-copy',
            })
            self.assertEqual(checked.returncode, status, checked.stderr)
            if status == 0:
                self.assertIn(b'registration-effect=present\n', checked.stdout)
            else:
                self.assertEqual(checked.stdout, b'')

    def check_floor_two_rename_intent(self, prepare, preflight_path, preflight, selector_path, other_selector,
                                     active, row, selector, lookup, options, token):
        path = preflight_path.with_suffix('.intent')
        reviewed = selector_path.read_bytes()
        selector_digest = hashlib.sha256(reviewed).hexdigest()

        def finalize(source=selector_path, pin=selector_digest, target=path, **kwargs):
            return prepare(file=source, **({'rename-selector-digest': pin, 'rename-intent-file': target} | kwargs))

        for result in (finalize(pin='00' * 32), finalize(pin=None), finalize(target=None),
                       finalize(source=other_selector), finalize(source=path.with_suffix('.missing')),
                       finalize(target=selector_path), finalize(target=preflight_path),
                       finalize(target=active.parent / 'rename.intent')):
            self.assertEqual((result.returncode, result.stdout), (1, b''), result.stderr)
        self.assertFalse(path.exists())
        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = finalize(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
        result = finalize()
        self.assertEqual((result.returncode, result.stderr), (0, b''), result.stderr)
        content, inode = path.read_bytes(), path.stat().st_ino
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        pins = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
        self.assertEqual(pins['state'], 'rename-intent-prepared-v2')
        self.assertEqual(pins['rename-intent-digest'], hashlib.sha256(content).hexdigest())

        def row_digest(values):
            cells = (value.encode() for value in values[1:])
            return hashlib.sha256(b'CDSE-HKX-FLOOR2-RENAME-ROW-v1\0' + values[0].to_bytes(8, 'big') +
                                  b''.join(len(cell).to_bytes(4, 'big') + cell for cell in cells)).digest()

        old_digest = row_digest(row)
        new_digest = row_digest((*row[:7], selector, *row[8:15], lookup, *row[16:]))
        self.assertEqual(pins['new-row-digest'], new_digest.hex())
        registry, catalog = self.current(), options['approved_catalog']
        body = (b'CDSE-FLOOR2-RENAME-INTENT-v1\0' + bytes.fromhex(registry + catalog + token) +
                row[0].to_bytes(8, 'big') + hashlib.sha256(preflight).digest() + bytes.fromhex(selector_digest) +
                old_digest + new_digest + len(preflight).to_bytes(2, 'big') + preflight + lookup.encode() + selector.encode())
        self.assertEqual(content, body + hmac.digest(b'k' * 32, body, 'sha256'))
        manager = self.command('rename-catalog', registry, catalog, self.witness, token, options['destination_map'],
                               pins['rename-intent-digest'], old_digest.hex(), new_digest.hex(), '-')
        self.assertEqual((manager.returncode, manager.stdout), (0, (pins['next-catalog'] + '\n').encode()))
        self.assertEqual(self.map_current(), catalog)
        self.assertEqual(finalize().stdout, result.stdout)
        self.assertEqual((path.stat().st_ino, path.read_bytes()), (inode, content))

        # A different, valid selector for the same requested ID has a distinct
        # exact replacement row and may only use its own new intent path.
        other_digest = hashlib.sha256(other_selector.read_bytes()).hexdigest()
        rejected = finalize(source=other_selector, pin=other_digest)
        self.assertEqual((rejected.returncode, rejected.stdout), (1, b''))
        alternate = finalize(source=other_selector, pin=other_digest, target=path.with_suffix('.other-intent'))
        self.assertEqual(alternate.returncode, 0, alternate.stderr)
        alternate_pins = dict(line.split('=', 1) for line in alternate.stdout.decode().splitlines())
        self.assertNotEqual(alternate_pins['new-row-digest'], pins['new-row-digest'])
        self.assertNotEqual(alternate_pins['next-catalog'], pins['next-catalog'])
        self.assertEqual((path.stat().st_ino, path.read_bytes()), (inode, content))
        return path, pins

    def check_floor_two_rename_apply(self, registration, intent, pins, active, row, selector, lookup, new_name, options,
                                    old_token, password_file):
        fork, witness = self.root / 'rename-apply-manager', self.root / 'rename-apply-witness'
        for target, source in ((fork, self.authority), (witness, self.witness)):
            target.mkdir(mode=0o700)
            for file in source.iterdir():
                self.private(str((target / file.name).relative_to(self.root)), file.read_bytes())
        old_db, old_inode = active.read_bytes(), active.stat().st_ino
        witness_file = witness / 'witness.sqlite'
        retained_witness = witness_file.read_bytes()
        catalog, registry, successor = options['approved_catalog'], self.current(), pins['next-catalog']
        original_intent = intent.read_bytes()
        flags = {'new-document-id': new_name, 'rename-intent-file': intent,
                 'rename-intent-digest': pins['rename-intent-digest'], 'approved-rename-catalog': successor}

        def run(action='--apply-v2-rename', interrupt=None, output=None, changes=None, env=None, **overrides):
            return registration(action, changes=changes or {'manager': str(fork), 'witness': str(witness)},
                                env={'CDSE_DEBUG_RENAME_INTERRUPT': interrupt} if interrupt else env, output=output,
                                **(flags | overrides))

        def expect(result, code, stdout=b''):
            self.assertEqual((result.returncode, result.stdout), (code, stdout), result.stderr)

        def anchor():
            return self.command('map-anchor', directory=fork).stdout.decode().strip()

        advance = '--advance-v2-rename-witness'
        readback = '--read-v2-renamed'
        cell = dict(target_password=password_file, table='data', row=1, field='value')
        reviewed = intent.with_suffix('.renamed-resources')
        prepare_live = '--prepare-v2-renamed-live-read'
        delete_intent = intent.with_suffix('.renamed-delete')
        quarantine = options['destination_image'].with_name('renamed-delete-quarantine.sqlite')
        delete_pins = {'delete-intent-file': delete_intent, 'delete-quarantine': quarantine}
        try:
            expect(run('--preview-v2-renamed-delete', **(delete_pins | {'renamed-witness-token': old_token})), 2)
            self.assertFalse(delete_intent.exists())
            self.assertEqual((anchor(), active.read_bytes()), (catalog, old_db))
            expect(run(advance), 2)
            expect(run(**{'rename-intent-digest': '00' * 32}), 1)
            expect(run(**{'approved-rename-catalog': successor[:16] + '00' * 32}), 2)
            expect(run(**{'new-document-id': 'another-name'}), 1)
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('PRAGMA user_version=42')
            expect(run(), 1)
            self.assertEqual(anchor(), catalog)
            active.write_bytes(old_db)

            interrupted = run(interrupt='after-catalog')
            debug = interrupted.returncode==86
            applied = f'state=rename-applied-v2\ncatalog={successor}\nwitness-state=advance-required\n'.encode()
            if debug:
                expect(interrupted, 86)
                self.assertEqual(anchor(), successor)
                self.assertEqual(active.read_bytes(), old_db)
                self.assertEqual(witness_file.read_bytes(), retained_witness)
                expect(run(advance), 2)
                expect(run(interrupt='after-row'), 86)
            else:
                expect(interrupted, 0, applied)
            expect(run(), 0, applied)
            self.assertEqual(anchor(), successor)
            self.assertEqual(witness_file.read_bytes(), retained_witness)
            self.assertEqual(self.command('witness-check', registry, successor, directory=witness).returncode, 2)
            expect(run(readback, cell=cell, **{'renamed-witness-token': old_token}), 2)
            expect(run(prepare_live, **{'renamed-witness-token': old_token, 'renamed-registration': reviewed}), 2)
            self.assertFalse(reviewed.exists())
            with closing(sqlite3.connect(active)) as db:
                self.assertEqual(db.execute('SELECT * FROM documents WHERE id=?', (row[0],)).fetchone(),
                                 (*row[:7], selector, *row[8:15], lookup, *row[16:]))
            current_db = active.read_bytes()
            expect(run('--preview-v2-renamed-delete', **(delete_pins | {'renamed-witness-token': old_token})), 2)
            self.assertFalse(delete_intent.exists())
            expect(run(), 0, applied)
            self.assertEqual(active.read_bytes(), current_db)

            with closing(sqlite3.connect(active)) as db, db:
                db.execute('UPDATE documents SET resourceInfo=? WHERE id=?', (row[4] + 'x', row[0]))
            expect(run(advance), 1)
            self.assertEqual(witness_file.read_bytes(), retained_witness)
            active.write_bytes(current_db)
            if debug:
                expect(run(advance, interrupt='after-witness'), 86)
            result = run(advance)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.startswith(f'state=rename-witness-advanced-v2\ncatalog={successor}\n'.encode()))
            expect(run(advance), 0, result.stdout)
            self.assertEqual(self.command('witness-check', registry, successor, directory=witness).returncode, 0)
            expect(run(), 0, applied.replace(b'advance-required', b'already-advanced'))
            new_token = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())['witness-token']
            current = {'renamed-witness-token': new_token}
            self.check_floor_two_renamed_delete_preview(run, active, row, selector, lookup, new_name, options,
                                                        successor, old_token, new_token, old_db, intent, fork,
                                                        witness_file, delete_pins)
            expect(run(readback, cell=cell, **current), 0, b'fixture-alpha')
            expect(run(readback, cell=cell | {'row': 2}, **current), 0, b'fixture-beta')
            expect(run(readback, cell=cell | {'target_password': self.password_file}, **current), 1)
            expect(run(readback, cell=cell, **{'renamed-witness-token': old_token}), 2)
            expect(run(readback, cell=cell, **(current | {'new-document-id': 'fixture-copy'})), 1)
            prepared = run(prepare_live, **(current | {'renamed-registration': reviewed}))
            self.assertEqual(prepared.returncode, 0, prepared.stderr)
            self.assertEqual(reviewed.read_bytes(), current_db)
            self.assertEqual(reviewed.stat().st_mode & 0o777, 0o600)
            expect(run(prepare_live, **(current | {'renamed-registration': reviewed})), 0, prepared.stdout)
            self.check_floor_two_renamed_https(active, reviewed, prepared.stdout, fork, witness,
                                              old_token, new_token, new_name, options, password_file)
            active.write_bytes(old_db)
            expect(run(), 2)
            expect(run(readback, cell=cell, **current), 2)
            self.assertEqual(active.read_bytes(), old_db)
            self.assertEqual((active.stat().st_ino, intent.read_bytes()), (old_inode, original_intent))
        finally:
            active.write_bytes(old_db)

    def check_floor_two_renamed_delete_preview(self, run, active, row, selector, lookup, new_name, options,
                                               catalog, old_token, token, old_db, rename_intent, fork,
                                               witness_file, pins):
        image, snapshot = options['destination_image'], options['registration_snapshot']
        intent, quarantine = pins['delete-intent-file'], pins['delete-quarantine']
        registry_file = fork / 'registry.sqlite'
        before = {path: (path.stat().st_ino, path.read_bytes())
                  for path in (image, snapshot, active, registry_file, witness_file, rename_intent)}

        def preview(**overrides):
            return run('--preview-v2-renamed-delete', **(pins | {'renamed-witness-token': token} | overrides))

        def refused(result, code):
            self.assertEqual((result.returncode, result.stdout), (code, b''), result.stderr)

        for overrides, code in (({'renamed-witness-token': old_token}, 2), ({'renamed-witness-token': None}, 1),
                                ({'new-document-id': 'fixture-copy'}, 1), ({'document-id': new_name}, 1),
                                ({'rename-intent-digest': '00' * 32}, 1), ({'delete-intent-file': rename_intent}, 1),
                                ({'delete-quarantine': active.parent / quarantine.name}, 1)):
            refused(preview(**overrides), code)
        active.write_bytes(old_db)
        refused(preview(), 2)
        active.write_bytes(before[active][1])
        with closing(sqlite3.connect(active)) as db, db:
            db.execute('UPDATE documents SET id=id+100 WHERE id=?', (row[0],))
        refused(preview(), 1)
        active.write_bytes(before[active][1])
        quarantine.symlink_to(image)
        refused(preview(), 1)
        quarantine.unlink()
        self.assertFalse(intent.exists())

        if Path('/dev/full').exists():
            with open('/dev/full', 'wb') as sink:
                lost = preview(output=sink)
            self.assertEqual(lost.returncode, 1, lost.stderr)
            self.assertTrue(intent.exists())
        outcome = preview()
        self.assertEqual((outcome.returncode, outcome.stderr), (0, b''))
        record, inode = intent.read_bytes(), intent.stat().st_ino
        fields = dict(line.split('=', 1) for line in outcome.stdout.decode().splitlines())
        self.assertEqual(fields['state'], 'renamed-delete-intent-prepared-v2')
        self.assertEqual(fields['delete-intent-digest'], hashlib.sha256(record).hexdigest())
        self.assertEqual(intent.stat().st_mode & 0o777, 0o600)
        independent = self.root / 'renamed-delete-authority'
        independent.mkdir(mode=0o700)
        self.private('renamed-delete-authority/registry.sqlite', before[registry_file][1])
        name, registry = options['destination_map'], self.current()
        tombstone = self.command('map-remove', name, registry, catalog, directory=independent)
        self.assertEqual(tombstone.returncode, 0, tombstone.stderr)
        self.assertEqual(fields['next-catalog'], tombstone.stdout.decode().strip())
        revocation = hmac.digest(b'k' * 32, b'CDSE-HKX-FLOOR2-CATALOG-REVOCATION-v1\0' +
                                 bytes.fromhex(options['catalog_preview_digest'] + token + fields['next-catalog']), 'sha256')
        cells = [value.encode() for value in (*row[1:7], selector, *row[8:15], lookup, *row[16:])]
        row_id = row[0].to_bytes(8, 'big')
        row_digest = hashlib.sha256(b'CDSE-HKX-FLOOR2-RENAME-ROW-v1\0' + row_id +
                                    b''.join(len(value).to_bytes(4, 'big') + value for value in cells)).digest()
        identity = tuple(value for path in (active, image) for entry in (path.parent, path)
                         for value in (entry.stat().st_dev, entry.stat().st_ino))
        info = image.stat()
        identity += (info.st_size, info.st_uid, info.st_gid, info.st_mode, info.st_nlink)
        resource = json.loads(self.map_read(name=name).stdout)['resource']
        text = (active, snapshot, image, quarantine, self.registration_org, self.registration_storage,
                new_name, self.metadata_profile, name, resource, 'fixture-copy')
        body = (b'CDSE-FLOOR2-RENAMED-DELETE-INTENT-v1\0' + hashlib.sha256(before[rename_intent][1]).digest() +
                bytes.fromhex(registry + catalog + token + fields['next-catalog']) + revocation +
                bytes.fromhex(options['catalog_preview_digest']) +
                b''.join(hashlib.sha256(before[path][1]).digest() for path in (snapshot, active, image)) +
                row_id + row_digest + b''.join(value.to_bytes(8, 'big') for value in identity) +
                b''.join(os.fsencode(value) + b'\0' for value in text))
        self.assertEqual(record, body + hmac.digest(b'k' * 32, body, 'sha256'))
        self.assertEqual(preview().stdout, outcome.stdout)
        refused(preview(**{'delete-quarantine': image.with_name('different-quarantine.sqlite')}), 1)
        self.assertEqual((intent.stat().st_ino, intent.read_bytes()), (inode, record))
        self.assertFalse(quarantine.exists())
        self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in before}, before)
        self.check_floor_two_renamed_delete_apply(run, active, image, row, old_db, old_token, token,
                                                  catalog, fields, pins, fork, witness_file.parent)
        self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in before}, before)

    def check_floor_two_renamed_delete_apply(self, run, active, image, row, original_db, stale_token, token,
                                             catalog, fields, pins, fork, witness):
        manager_copy, witness_copy = self.root / 'renamed-delete-apply-manager', self.root / 'renamed-delete-apply-witness'
        for target, source in ((manager_copy, fork), (witness_copy, witness)):
            target.mkdir(mode=0o700)
            for path in source.iterdir():
                self.private(str((target / path.name).relative_to(self.root)), path.read_bytes())
        manager_file, witness_file = manager_copy / 'registry.sqlite', witness_copy / 'witness.sqlite'
        successor = fields['next-catalog']
        flags = pins | {'renamed-witness-token': token, 'delete-intent-digest': fields['delete-intent-digest'],
                        'approved-delete-catalog': successor}
        current_db, old_manager, old_witness = (path.read_bytes() for path in (active, manager_file, witness_file))
        image_identity = image.stat().st_ino, image.read_bytes()

        def apply(interrupt=None, output=None, **overrides):
            return run('--apply-v2-renamed-delete', changes={'manager': str(manager_copy), 'witness': str(witness_copy)},
                       output=output, env={'CDSE_DEBUG_DELETE_INTERRUPT': interrupt} if interrupt else None,
                       **(flags | overrides))

        def quarantine_before_witness():
            return run('--quarantine-v2-renamed-delete',
                       changes={'manager': str(manager_copy), 'witness': str(witness_copy)},
                       **(flags | {'delete-witness-token': token}))

        def expect(result, code, stdout=b''):
            self.assertEqual((result.returncode, result.stdout), (code, stdout), result.stderr)
            if code == 0:
                self.assertEqual(result.stderr, b'')

        with closing(sqlite3.connect(active)) as db:
            before_rows = db.execute('SELECT * FROM documents ORDER BY id').fetchall()
        try:
            for overrides in ({'delete-intent-digest': None}, {'delete-intent-digest': '00' * 32},
                              {'rename-intent-digest': '00' * 32}, {'renamed-witness-token': stale_token},
                              {'delete-quarantine': image.with_name('other-renamed-quarantine.sqlite')}):
                expect(apply(**overrides), 1)
            active.write_bytes(original_db)
            expect(apply(), 1)
            active.write_bytes(current_db)
            with closing(sqlite3.connect(active)) as db, db:
                db.execute('UPDATE documents SET id=id+100 WHERE id=?', (row[0],))
            expect(apply(), 1)
            active.write_bytes(current_db)
            self.assertEqual((manager_file.read_bytes(), witness_file.read_bytes()), (old_manager, old_witness))
            self.assertEqual(self.command('map-anchor', directory=manager_copy).stdout.decode().strip(), catalog)
            expect(quarantine_before_witness(), 2)

            interrupted = apply(interrupt='after-row')
            if interrupted.returncode == 86:
                expect(interrupted, 86)
                self.assertEqual((manager_file.read_bytes(), witness_file.read_bytes()), (old_manager, old_witness))
                retired = active.read_bytes()
                self.set_floor_two_delete_storage_path(active, image.parent)
                expect(quarantine_before_witness(), 2)
                active.write_bytes(retired)
                expect(apply(interrupt='after-catalog'), 86)
                self.assertEqual(self.command('map-anchor', directory=manager_copy).stdout.decode().strip(), successor)
                self.assertEqual(witness_file.read_bytes(), old_witness)
                self.set_floor_two_delete_storage_path(active, image.parent)
                expect(quarantine_before_witness(), 2)
                active.write_bytes(current_db)
                expect(apply(), 2)
                self.assertEqual((active.read_bytes(), witness_file.read_bytes()), (current_db, old_witness))
                active.write_bytes(retired)
                expect(apply(interrupt='after-witness'), 86)
            else:
                self.assertEqual(interrupted.returncode, 0, interrupted.stderr)

            result = apply()
            self.assertEqual((result.returncode, result.stderr), (0, b''))
            output = dict(line.split('=', 1) for line in result.stdout.decode().splitlines())
            self.assertEqual(output['state'], 'renamed-delete-revoked-v2')
            self.assertEqual(output['catalog'], successor)
            self.assertEqual(int(output['witness-token'][:16], 16), int(token[:16], 16) + 1)
            self.assertEqual(self.command('witness-check', self.current(), successor, directory=witness_copy).returncode, 0)
            durable = tuple(path.read_bytes() for path in (active, manager_file, witness_file))
            if Path('/dev/full').exists():
                with open('/dev/full', 'wb') as sink:
                    self.assertEqual(apply(output=sink).returncode, 1)
            expect(apply(), 0, result.stdout)
            self.assertEqual(tuple(path.read_bytes() for path in (active, manager_file, witness_file)), durable)
            with closing(sqlite3.connect(active)) as db:
                self.assertEqual(db.execute('SELECT * FROM documents ORDER BY id').fetchall(),
                                 [other for other in before_rows if other[0] != row[0]])
            active.write_bytes(original_db)
            expect(apply(), 1)
            active.write_bytes(current_db)
            expect(apply(), 2)
            self.assertEqual((manager_file.read_bytes(), witness_file.read_bytes()), durable[1:])
            self.assertEqual((image.stat().st_ino, image.read_bytes()), image_identity)
            self.assertFalse(pins['delete-quarantine'].exists())
            if interrupted.returncode == 86 and self.finalize_renamed_delete:
                renamed_row = next(other for other in before_rows if other[0] == row[0])
                # Run the physical move after all checks that pin the image ctime.
                self.addCleanup(self.check_floor_two_delete_quarantine, run, manager_copy, witness_copy,
                                stale_token, output['witness-token'], flags, active, image,
                                pins['delete-quarantine'], renamed_row, durable[0], renamed=True)
        finally:
            active.write_bytes(current_db)

    def check_floor_two_renamed_https(self, *args):
        """The live test suite supplies the mutual-TLS harness."""

    def test_supplied_pins_and_original_envelope_are_required(self):
        for options, code in (
            ({'release_digest': None}, 1),
            ({'release_digest': '00' * 32}, 1),
            ({'retained_witness_token': None}, 1),
            ({'retained_witness_token': self.acknowledged}, 2),
            ({'organization': '23' * 16}, 1),
        ):
            with self.subTest(options=options):
                self.assertEqual(self.cli(**options).returncode, code)
        changed = self.global_bytes[:-1] + bytes([self.global_bytes[-1] ^ 1])
        forged = self.private('forged-envelope', changed)
        self.assertNotEqual(self.cli(release_envelope=forged, release_digest=hashlib.sha256(changed).hexdigest()).returncode, 0)
        self.read_cell()

    def recover_pending_release(self):
        before = self.authority_files()
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.authority_files(), before)
        self.assertEqual(self.invoke(self.global_args(), {'CDSE_CONTEXT_ADMISSION_CRASH': 'global-after-catalog'}).returncode, 86)
        interrupted = self.authority_files()
        self.assertEqual(interrupted, (before[0], self.final_catalog, *before[2:]))
        self.assertEqual(self.cli().returncode, 2)
        self.assertEqual(self.authority_files(), interrupted)
        token = self.released()
        recovered = self.authority_files()
        self.assertNotEqual(recovered[2], interrupted[2])
        self.assertEqual(recovered[3], before[3])
        self.assertEqual(self.released(), token)
        self.assertEqual(self.authority_files(), recovered)
        self.read_cell()

    def test_missing_or_unacknowledged_release_stays_pending(self):
        self.recover_pending_release()

    def test_selector_and_credential_failures_emit_no_plaintext(self):
        wrong = self.private('wrong-password', b'incorrect')
        oversized = self.private('large-password', b'x' * 257)
        # A terminal zero alone is equivalent under HMAC key padding.
        nul_suffix = self.private('nul-and-suffix-password', PASSWORD + b'\0x')
        for options in (dict(password_file=wrong), dict(password_file=oversized), dict(password_file=nul_suffix),
                        dict(row=0),
                        dict(row='+1'), dict(row=2**63), dict(field='MAC'),
                        dict(extra=('--row', '1')), dict(witness_key_file=self.registry_key)):
            with self.subTest(options=options):
                self.assertEqual(self.cli(**options).returncode, 1)
        self.read_cell()

    def test_private_file_and_canonical_namespace_checks(self):
        link = self.root / 'password-symlink'
        link.symlink_to(self.password_file)
        hard = self.root / 'password-hardlink'
        os.link(self.password_file, hard)
        self.assertEqual(self.cli(password_file=link).returncode, 1)
        self.assertEqual(self.cli().returncode, 1)
        hard.unlink()
        self.password_file.chmod(0o644)
        self.assertEqual(self.cli().returncode, 1)
        self.password_file.chmod(0o600)
        self.global_path.chmod(0o644)
        self.assertEqual(self.cli().returncode, 1)
        self.global_path.chmod(0o600)
        alias = self.root / 'export-alias'
        alias.symlink_to(self.published, target_is_directory=True)
        self.assertEqual(self.cli(published_export=alias).returncode, 1)
        self.read_cell()

    def test_same_bytes_image_replacement_refuses(self):
        image = self.published / 'candidate.sqlite'
        replacement = self.private('replacement', image.read_bytes())
        os.replace(replacement, image)
        self.assertEqual(self.cli().returncode, 1)

    @unittest.skipUnless(Path('/dev/full').exists(), 'requires /dev/full')
    def test_stdout_write_failure_fails_command(self):
        with open('/dev/full', 'wb') as output:
            result = subprocess.run([*COMMAND, *self.command_options()], stdout=output,
                                    stderr=subprocess.PIPE, timeout=90)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'context-column-read: could not write cell to stdout\n')
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = subprocess.run([*COMMAND, *self.command_options()], stdout=write_end,
                                    stderr=subprocess.PIPE, timeout=90)
        finally:
            os.close(write_end)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b'context-column-read: could not write cell to stdout\n')


for _parent in ReleasedReadCommandTests.__mro__[1:]:
    for _name in vars(_parent):
        if _name.startswith('test_') and _name not in vars(ReleasedReadCommandTests):
            setattr(ReleasedReadCommandTests, _name, None)
del _parent

if __name__ == '__main__':
    unittest.main()
