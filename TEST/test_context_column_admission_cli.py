#!/usr/bin/env python3
"""Exercise installed admission against a published export and retained approvals."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import unittest

import test_context_column_admission as admission
from test_context_frame import PASSWORD
from web_admin_client import serve_web_admin


ADMIN = str(Path(os.environ.get('CDSE_CONTEXT_OWNER_ADMIN', './caumedse-admin')).resolve())


class AdmissionHelpTests(unittest.TestCase):
    def test_help_and_invalid_actions(self):
        main = subprocess.run([ADMIN, '--help'], capture_output=True, timeout=30, check=True)
        self.assertIn(b'context-column-admission --help', main.stdout)
        command = [ADMIN, 'context-column-admission']
        help_result = subprocess.run([*command, '--help'], capture_output=True, timeout=30, check=True)
        for field in (b'prepare | complete', b'--approval-digest', b'--admission-digest', b'blocked catalog'):
            self.assertIn(field, help_result.stdout)
        for args in ([], ['prepare'], ['complete'], ['reset']):
            with self.subTest(args=args):
                result = subprocess.run([*command, *args], capture_output=True, timeout=30)
                self.assertEqual((result.returncode, result.stdout), (1, b''))


class OwnerApprovalFixture:
    def set_up_owner_approval(self, publication_digest=None):
        self.plan_path.chmod(0o600)
        self.receipt.chmod(0o600)
        self.acceptance.chmod(0o600)
        self.manifest_path = self.private('admission.json', b'{}')
        self.registry_key = self.private('registry.key', (b'k'*32).hex().encode())
        self.witness_key = self.private('witness.key', (b'w'*32).hex().encode() + b'\n')
        self.source_key = self.private('source.key', b'fixture-source-key')
        self.registration_key = self.private('registration.key', b'fixture-source-key')
        self.password_file = self.private('target.password', PASSWORD)
        fields = self.fields()
        profiled = bool(self.companion_profiles)
        self.manifest = dict(
            schema=2 if profiled else 1, originalRegistry=self.plan_registry, catalog=self.plan_catalog,
            sourceMap='view', lookups=self.lookups, allocationPlan=str(self.plan_path),
            allocationDigest=self.plan_digest, sourceProfile=fields['profile'], destinationMap=self.destination,
            sourceDigest=fields['source_digest'], candidateDigest=fields['image_digest'],
            registrationEvidenceDigest=self.registration_digest(), metadataProfile=fields['metadata_profile'],
            sourceFile=fields['source_file'], destinationFile=fields['destination_file'],
            sourceDocument=fields['source_document'], destinationDocument=fields['destination_document'],
            storageId=fields['storage_id'], organizationResource=fields['organization_resource'],
            columnId=fields['column_id'], storagePath=fields['storage_path'], sourceRow=fields['source_row'],
            destinationRow=fields['destination_row'], sourceResourcesDigest=fields['source_resources_digest'],
            candidateResourcesDigest=fields['candidate_resources_digest'], exportDigest=self.export_digest(),
            registrationReceipt=str(self.receipt), registrationReceiptDigest=self.sha(self.receipt.read_bytes()),
            companions=[[name, source.stat().st_size, digest] +
                        ([self.companion_profiles.get(name)] if profiled else [])
                        for name, source, _, digest in self.companions],
            acceptanceReceipt=str(self.acceptance), acceptanceDigest=self.sha(self.acceptance.read_bytes()),
            publicationDirectory=str(self.control), publicationJob=self.job,
            staging=self.candidate_root.name,
        )
        if publication_digest is not None:
            self.manifest['publicationDigest'] = publication_digest
        self.approval_pin = self.write_manifest()

    @staticmethod
    def sha(content):
        return hashlib.sha256(content).hexdigest()

    def private(self, name, content):
        path = self.root/name
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(content)
        return path

    def write_manifest(self, **changes):
        body = json.dumps(dict(self.manifest, **changes)).encode()
        self.manifest_path.write_bytes(body)
        return self.sha(body)

    def common(self):
        return dict(registry_directory=self.authority, witness_directory=self.witness,
                    deployment=self.anchor.deployment, organization=self.anchor.organization,
                    source_export=self.source_root, published_export=self.published,
                    registry_key_file=self.registry_key, witness_key_file=self.witness_key)

    @staticmethod
    def flags(options):
        return [arg for name, value in options.items() if value is not None
                for arg in ('--' + name.replace('_', '-'), str(value))]

    def args_for(self, action, **changes):
        options = dict(self.common(), admission_journal=self.journal_path)
        if action == 'prepare':
            options.update(approval=self.manifest_path, approval_digest=self.approval_pin,
                           retained_witness_token=self.retained, source_key_file=self.source_key,
                           registration_key_file=self.registration_key, password_file=self.password_file)
        else:
            options['admission_digest'] = getattr(self, 'pin', None)
        options.update(changes)
        return [ADMIN, 'context-column-admission', action, *self.flags(options)]

    def cli(self, action, **changes):
        result = self.invoke(self.args_for(action, **changes))
        for secret in (str(self.root).encode(), b'fixture-source-key', self.registry_key.read_bytes(),
                       self.witness_key.read_bytes().strip(), PASSWORD.hex().encode(), b'fixture-alpha'):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result

    def snapshots(self):
        return ((self.authority/'registry.sqlite').read_bytes(), (self.witness/'witness.sqlite').read_bytes(),
                [p.read_bytes() for root in (self.source_root, self.published) for p in sorted(root.iterdir())])

    def prepare_journal(self, **changes):
        before = self.snapshots()
        result = self.cli('prepare', **changes)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        self.journal = self.journal_path.read_bytes()
        self.pin = self.sha(self.journal)
        self.assertEqual(result.stdout, f'admission-digest={self.pin}\n'.encode())
        self.assertEqual(self.journal_path.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(self.journal_path.stat().st_nlink, 1)
        prefix = admission.DOMAIN + bytes.fromhex(self.registry + self.plan_catalog + self.retained)
        self.assertTrue(self.journal.startswith(prefix))
        self.next_catalog = self.journal[len(prefix):len(prefix)+40].hex()
        self.assertTrue(self.journal.endswith(admission.AdmissionTests.physical_proof_bytes(self)))
        self.assertEqual(self.snapshots(), before)

    def run_admission_cli(self):
        result = self.cli('complete')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        catalog, witness = result.stdout.decode().splitlines()
        self.assertEqual(catalog, 'catalog=' + self.next_catalog)
        prefix, token = witness.split('=')
        self.assertEqual(prefix, 'witness-token')
        self.assertEqual(len(bytes.fromhex(token)), 40)
        self.assertEqual(int(token[:16], 16), int(self.retained[:16], 16)+1)
        self.assertEqual(self.map_current(), self.next_catalog)
        self.assertEqual(self.current(), self.registry)
        self.assertEqual(self.journal_path.read_bytes(), self.journal)
        for name in ('view', self.destination):
            record = self.command('admission-map-read', name, self.registry, self.next_catalog)
            self.assertEqual(record.returncode, 0)
            self.assertEqual(json.loads(record.stdout)['blocked'], 1)
            self.assertNotEqual(self.map_bind(name=name).returncode, 0)
        return token


class InstalledAdmissionTests(OwnerApprovalFixture, admission.AdmissionTests):
    def retain(self):
        # The installed command creates the admission journal in these cases.
        pass

    def setUp(self):
        super().setUp()
        self.set_up_owner_approval(self.intent)

    def test_web_admin_prepares_admission_with_retained_evidence(self):
        pin = self.private('retained-approval.digest', self.approval_pin.encode() + b'\n')
        witness = self.private('retained-w0.token', self.retained.encode() + b'\n')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     approvalFile=self.manifest_path.name, approvalDigestFile=pin.name,
                     sourceKey=self.source_key.name, registrationKey=self.registration_key.name,
                     passwordFile=self.password_file.name, witnessTokenFile=witness.name,
                     admissionJournal=self.journal_path.name)
        selection = {'export': 'published'}
        target = '/api/columnfile/admission-preparation-target'
        prepare = '/api/columnfile/admission-prepare'
        before = self.snapshots()
        catalog = {'columnAdmissionPreparations': {'published': entry}}
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['columnAdmissionPreparations'], ['published'])
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 403, Origin='http://other-host.example')
            post(target, {'export': 'unknown'}, 400)
            review = post(target, selection)
            self.assertEqual(review, dict(publishedExport=self.published.name, approvalFile=self.manifest_path.name,
                                          approvalDigest=self.approval_pin, witnessTokenFile=witness.name,
                                          admissionJournal=self.journal_path.name, approvalId=review['approvalId']))
            approval = dict(selection, confirmedOffline=True, approvalId=review['approvalId'])
            post(prepare, approval, 401, Authorization='Bearer invalid')
            post(prepare, approval, 403, Origin='http://other-host.example')
            post(prepare, approval | {'confirmedOffline': False}, 400)
            post(prepare, approval | {'admissionJournal': 'browser-chosen'}, 400)
            self.source_key.chmod(0o644)
            post(prepare, approval, 400)
            self.source_key.chmod(0o600)
            pin.write_text('0' * 64)
            post(prepare, approval, 400)
            pin.write_text(self.approval_pin)
            witness.write_text(self.retained[:-1] + ('1' if self.retained.endswith('0') else '0'))
            post(prepare, approval, 409)
            stale = post(target, selection)
            post(prepare, approval | {'approvalId': stale['approvalId']}, 422)
            witness.write_text(self.retained)
            self.assertFalse(self.journal_path.exists())
            result = post(prepare, approval)
            post(prepare, approval, 409)
            journal = self.journal_path.read_bytes()
            self.assertEqual(result, dict(exitCode=0, admissionJournal=self.journal_path.name,
                                          admissionDigest=self.sha(journal)))
            self.assertEqual(self.journal_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.snapshots(), before)
            self.assertEqual(self.map_current(), self.plan_catalog)

        del self.manifest['publicationDigest']
        self.approval_pin = self.write_manifest()
        pin.write_text(self.approval_pin)
        entry['publicationDigestFile'] = self.private('publication.digest', self.intent.encode()).name
        entry['admissionJournal'] = 'separate.journal'
        with serve_web_admin(self, self.root, ADMIN, catalog) as (_, _, post):
            review = post(target, selection)
            self.assertEqual(review['publicationDigest'], self.intent)
            approval = dict(selection, confirmedOffline=True, approvalId=review['approvalId'])
            separate = post(prepare, approval)
            self.assertEqual(separate['admissionDigest'], self.sha((self.root/'separate.journal').read_bytes()))
            self.assertEqual(self.snapshots(), before)

        self.journal_path.unlink()
        self.prepare_journal(publication_digest=self.intent)
        self.assertEqual(self.journal, journal)
        self.assertEqual(self.pin, result['admissionDigest'])
        self.run_admission_cli()

    def test_web_admin_completes_admission_and_recovers_after_catalog_commit(self):
        self.prepare_journal()
        digest = self.private('retained-admission.digest', self.pin.encode() + b'\n')
        entry = dict(registryDirectory=self.authority.name, witnessDirectory=self.witness.name,
                     registryKey=self.registry_key.name, witnessKey=self.witness_key.name,
                     deployment=self.anchor.deployment, organization=self.anchor.organization,
                     sourceExport=self.source_root.name, publishedExport=self.published.name,
                     admissionJournal=self.journal_path.name, admissionDigestFile=digest.name)
        catalog = {'columnAdmissionCompletions': {'published': entry}}
        selection = {'export': 'published'}
        target = '/api/columnfile/admission-completion-target'
        complete = '/api/columnfile/admission-complete'
        before = self.snapshots()
        with serve_web_admin(self, self.root, ADMIN, catalog) as (request, authorization, post):
            status, body = request('GET', '/api/catalog', **authorization)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['columnAdmissionCompletions'], ['published'])
            post(target, selection, 401, Authorization='Bearer invalid')
            post(target, selection, 403, Origin='http://other-host.example')
            post(target, {'export': 'unknown'}, 400)
            post('/api/columnfile/release-completion-target', {'release': 'published'}, 400)
            review = post(target, selection)
            self.assertEqual(review, dict(admissionJournal=self.journal_path.name, admissionDigest=self.pin,
                                          publishedExport=self.published.name, approvalId=review['approvalId']))
            approval = dict(selection, approvalId=review['approvalId'], confirmedOffline=True,
                            confirmedCompletion=True)
            post(complete, approval, 401, Authorization='Bearer invalid')
            post(complete, approval, 403, Origin='http://other-host.example')
            post(complete, approval | {'confirmedOffline': False}, 400)
            post(complete, approval | {'confirmedCompletion': False}, 400)
            post(complete, approval | {'admissionDigest': self.pin}, 400)
            post(complete, approval | {'approvalId': 'stale'}, 409)
            digest.unlink()
            post(complete, approval, 400)
            self.private(digest.name, b'0' * 64)
            post(target, selection, 400)
            digest.write_text(self.pin + '\n')
            self.journal_path.write_bytes(self.journal + b'x')
            post(complete, approval, 400)
            self.journal_path.write_bytes(self.journal)
            self.assertEqual(self.snapshots(), before)
            self.assertEqual(self.map_current(), self.plan_catalog)

            interrupted = self.invoke(self.run_args(), {'CDSE_CONTEXT_ADMISSION_CRASH': 'after-catalog'})
            self.assertEqual(interrupted.returncode, 86)
            self.assertEqual(self.map_current(), self.next_catalog)
            self.assertEqual(self.snapshots()[1], before[1])
            for path in (self.manifest_path, self.source_key, self.registration_key, self.password_file):
                path.unlink()
            result = post(complete, approval)
            after = self.snapshots()
            self.assertEqual(result['catalog'], self.next_catalog)
            self.assertEqual(post(complete, approval), result)
            self.assertEqual(result['witnessToken'], self.run_admission_cli())
            self.assertEqual(self.snapshots(), after)
            self.assertEqual(after[2], before[2])
            self.assertEqual(digest.read_text(), self.pin + '\n')

    def test_admit_release_and_read_with_separate_acknowledgements(self):
        self.prepare_journal()
        w1 = self.run_admission_cli()
        after = self.snapshots()
        self.assertEqual(self.run_admission_cli(), w1)
        self.assertEqual(self.snapshots(), after)

        envelope = self.root/'release.envelope'
        common = dict(self.common(), release_envelope=envelope)
        result = self.invoke([ADMIN, 'context-column-release', 'prepare',
                              *self.flags(dict(common, admission_journal=self.journal_path,
                                               admission_digest=self.pin, retained_witness_token=w1))])
        self.assertEqual(result.returncode, 0, result.stderr)
        digest = self.sha(envelope.read_bytes())
        self.assertEqual(result.stdout, f'release-digest={digest}\n'.encode())
        def read(token):
            return self.invoke([ADMIN, 'context-column-read',
                                *self.flags(dict(common, release_digest=digest, retained_witness_token=token,
                                                 password_file=self.password_file, table='data', row=1, field='value'))])
        self.assertEqual(read(w1).returncode, 2)
        result = self.invoke([ADMIN, 'context-column-release', 'complete', *self.flags(dict(common, release_digest=digest))])
        self.assertEqual(result.returncode, 0, result.stderr)
        w2 = dict(line.split('=') for line in result.stdout.decode().splitlines())['witness-token']
        self.assertEqual(read(w1).returncode, 2)
        result = read(w2)
        self.assertEqual((result.returncode, result.stdout), (0, b'fixture-alpha'))

    def test_complete_metadata_cbc(self):
        self.prepare_journal()
        self.run_admission_cli()

    def test_recovers_after_catalog_commit_without_prepare_inputs(self):
        self.prepare_journal()
        before = (self.witness/'witness.sqlite').read_bytes()
        result = self.invoke(self.run_args(), {'CDSE_CONTEXT_ADMISSION_CRASH': 'after-catalog'})
        self.assertEqual(result.returncode, 86)
        self.assertEqual(self.map_current(), self.next_catalog)
        self.assertEqual((self.witness/'witness.sqlite').read_bytes(), before)
        for path in (self.manifest_path, self.plan_path, self.receipt, self.acceptance,
                     self.source_key, self.registration_key, self.password_file):
            path.unlink()
        self.run_admission_cli()

    def test_recovers_lost_completion_output(self):
        self.prepare_journal()
        read_end, write_end = os.pipe()
        os.close(read_end)
        try:
            result = subprocess.run(self.args_for('complete'), stdout=write_end, stderr=subprocess.PIPE, timeout=90)
        finally:
            os.close(write_end)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'could not write admission results', result.stderr)
        self.assertEqual(self.map_current(), self.next_catalog)
        before = self.snapshots()
        self.run_admission_cli()
        self.assertEqual(self.snapshots(), before)

    def test_prepare_refuses_wrong_or_malformed_independent_approvals(self):
        before = self.snapshots()
        self.assertEqual(self.cli('prepare', approval_digest='00'*32).returncode, 1)
        self.assertEqual(self.cli('prepare', publication_digest=self.intent).returncode, 1)
        for changes in (dict(schema=True), dict(unexpected='value'), dict(sourceRow=True),
                        dict(companions=[['RolesDB', True, '00'*32]]),
                        dict(acceptanceDigest='00'*32), dict(publicationDigest='00'*32),
                        dict(lookups=list(reversed(self.lookups)))):
            with self.subTest(changes=changes):
                self.assertNotEqual(self.cli('prepare', approval_digest=self.write_manifest(**changes)).returncode, 0)
                self.assertFalse(self.journal_path.exists())
        duplicate = json.dumps(self.manifest).encode().replace(b'{"schema": 1,', b'{"schema": 1, "schema": 1,', 1)
        self.manifest_path.write_bytes(duplicate)
        self.assertEqual(self.cli('prepare', approval_digest=self.sha(duplicate)).returncode, 1)
        self.assertEqual(self.snapshots(), before)

    def test_prepare_refuses_existing_paths_and_exposed_credentials(self):
        before = self.snapshots()
        for path in (self.manifest_path, self.published/'new-journal', self.authority/'new-journal'):
            self.assertEqual(self.cli('prepare', admission_journal=path).returncode, 1)
        self.source_key.chmod(0o644)
        self.assertEqual(self.cli('prepare').returncode, 1)
        self.source_key.chmod(0o600)
        self.prepare_journal()
        self.assertEqual(self.cli('prepare').returncode, 1)
        self.assertEqual(self.journal_path.read_bytes(), self.journal)
        self.assertEqual(self.snapshots(), before)

    def test_complete_rejects_changed_proof_and_unretained_digest(self):
        self.prepare_journal()
        before = self.snapshots()
        for args in (dict(admission_digest=None), dict(admission_digest='00'*32), dict(approval=self.manifest_path)):
            self.assertEqual(self.cli('complete', **args).returncode, 1)
        image = self.published/'candidate.sqlite'
        replacement = self.private('replacement', image.read_bytes())
        os.replace(replacement, image)
        self.assertEqual(self.cli('complete').returncode, 1)
        self.assertEqual(self.snapshots(), before)


for _parent in InstalledAdmissionTests.__mro__[1:]:
    for _name in vars(_parent):
        if _name.startswith('test_') and _name not in vars(InstalledAdmissionTests):
            setattr(InstalledAdmissionTests, _name, None)
del _parent

if __name__ == '__main__':
    unittest.main()
