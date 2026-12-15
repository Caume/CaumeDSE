#!/usr/bin/env python3
"""Exercise the optional archive through the DEBUG engine and a local TLS origin."""
from contextlib import closing, contextmanager
from concurrent.futures import ThreadPoolExecutor
from email.utils import formatdate
import fcntl
import hashlib
import hmac
import csv
import io
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote, urlencode
from xml.etree import ElementTree
from xml.sax.saxutils import escape
import uuid


CERTS = Path(__file__).resolve().parent / 'testCertAuth'
SERVER = Path('./CaumeDSE-debug-tests').resolve()
FIXTURE = Path('./reprotect-fixture').resolve()
STORAGE = '/organizations/EngineOrg/storage/ArchiveStorage'
DOCUMENTS = STORAGE + '/documentTypes/file.raw/documents'
AUTH = dict(userId='EngineAdmin', orgId='EngineOrg', orgKey='fixture-source-key')
PLAINTEXT = b'archive fixture\0\x93\n'
S3_VERSIONING_PATH = '/?versioning='


def s3_versioning_response(contents):
    return (200, (f'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                  f'{contents}</VersioningConfiguration>').encode(), {})


S3_VERSIONING_ENABLED = s3_versioning_response('<Status>Enabled</Status><MfaDelete>Disabled</MfaDelete>')


def verify_s3_signature(request, hostname, expected_owner, credentials, payload=None):
    # Independently canonicalize and verify the request with the current fixture credentials.
    access, secret, token = credentials
    headers = request.headers
    stamp = headers.get('x-amz-date', '')
    scope = f'{stamp[:8]}/us-west-2/s3/aws4_request'
    scheme = f'AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders='
    authorization = headers.get('Authorization', '')
    digest = 'UNSIGNED-PAYLOAD' if payload is None else hashlib.sha256(payload).hexdigest()
    if (not stamp or not authorization.startswith(scheme) or headers.get('Host') != hostname or
        headers.get('x-amz-security-token') != token or headers.get('x-amz-expected-bucket-owner') != expected_owner or
        headers.get('x-amz-content-sha256') != digest):
        return False
    signed, sep, signature = authorization[len(scheme):].partition(', Signature=')
    names = signed.split(';')
    required = {'host', 'x-amz-date', 'x-amz-expected-bucket-owner', 'x-amz-security-token', 'x-amz-content-sha256'}
    if payload is not None:
        condition = 'if-match' if 'If-Match' in headers else 'if-none-match'
        required.update((condition, 'x-amz-meta-cdse-upload'))
    if not sep or not required.issubset(names) or any(name not in headers for name in names):
        return False
    path, _, query = request.path.partition('?')
    canonical = '\n'.join((request.command, path, query, ''.join(f'{name}:{headers[name]}\n' for name in names),
                            signed, digest))
    message = '\n'.join(('AWS4-HMAC-SHA256', stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    signing_key = ('AWS4' + secret).encode()
    for part in scope.split('/'):
        signing_key = hmac.digest(signing_key, part.encode(), 'sha256')
    return hmac.compare_digest(signature, hmac.new(signing_key, message.encode(), 'sha256').hexdigest())


class ArchiveOrigin(BaseHTTPRequestHandler):
    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            self.close_connection = True

    def do_GET(self):
        if self.path == S3_VERSIONING_PATH:
            self.server.versioning_requests.append(self.headers.get('x-amz-expected-bucket-owner'))
        else:
            self.server.requests.append(self.path)
        self.server.client_certificates.append(self.connection.getpeercert(binary_form=True))
        if self.server.authenticate and not self.server.authenticate(self):
            self.send_response(403)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if self.server.observe and self.path != S3_VERSIONING_PATH:
            self.server.observe()
        delay = self.server.delays.get(self.path)
        if delay:
            time.sleep(delay)
        status, body, headers = self.server.responses.get(self.path, (404, b'', {}))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if 'Content-Length' not in headers:
            self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (OSError, ssl.SSLError):
            pass

    def do_PUT(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        if self.server.s3_put:
            self.server.s3_put(self, body)
            return
        with self.server.write_lock:
            self.server.puts.append((self.path, body))
            attempt = len(self.server.puts)
        if self.server.before_put:
            self.server.before_put()
        with self.server.write_lock:
            if self.headers.get('If-None-Match') != '*':
                status = 428
            elif attempt in self.server.fail_puts:
                status = 503
            elif self.path in self.server.responses or self.path in self.server.tombstones:
                status = 412
            else:
                self.server.responses[self.path] = (200, body, {})
                status = 201
        if status == 201 and attempt in self.server.lost_receipts:
            self.close_connection = True
            return
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_DELETE(self):
        if self.server.s3_delete:
            self.server.s3_delete(self)
            return
        with self.server.write_lock:
            self.server.deletes.append(self.path)
            attempt = len(self.server.deletes)
            existing = self.server.responses.get(self.path)
            known_tag = self.server.tombstones.get(self.path)
            if existing:
                known_tag = '"' + hashlib.sha256(existing[1]).hexdigest() + '"'
            condition = self.headers.get('If-Match')
            if attempt in self.server.fail_deletes:
                status = 503
            elif not condition or (known_tag and condition != known_tag):
                status = 412
            else:
                self.server.responses.pop(self.path, None)
                self.server.tombstones[self.path] = condition
                status = 204
        if status == 204 and attempt in self.server.lost_deletes:
            self.close_connection = True
            return
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def log_message(self, *_args):
        pass


class HTTPSArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.data = self.root / 'engine'
        self.data.mkdir(mode=0o700)
        (self.data / 'secureTmp').mkdir(mode=0o700)
        self.local = self.root / 'registered'
        self.local.mkdir(mode=0o700)
        for name in ('ca.pem', 'server.pem', 'server.key'):
            shutil.copyfile(CERTS / name, self.data / name)
        self.chain = self.root / 'client.pem'
        self.chain.write_bytes((CERTS / 'engineAdmin.pem').read_bytes() + (CERTS / 'engineOrg.pem').read_bytes())
        self.client = ssl.create_default_context(cafile=CERTS / 'ca.pem')
        self.client.load_cert_chain(self.chain, CERTS / 'engineAdmin.key')
        fixture_env = dict(os.environ, CDSE_DEFAULT_ENC_ALG='aes-256-cbc')
        fixture_env.pop('CDSE_TEST_GCS_ACCESS_TOKEN', None)
        result = subprocess.run([FIXTURE, self.data, 'init-test-engine'], env=fixture_env,
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, 'engine fixture initialization failed')
        self.environment = {
            'CDSE_DEBUG_TEST_SKIP_AUTHZ': '0',
            'CDSE_DEFAULT_ENC_ALG': 'aes-256-cbc',
            'CDSE_HTTPS_STORAGE_ORG': 'EngineOrg',
            'CDSE_HTTPS_STORAGE_ID': 'ArchiveStorage',
            'CDSE_HTTPS_STORAGE_CA_FILE': str(CERTS / 'ca.pem'),
            'CDSE_HTTPS_STORAGE_CLIENT_CERT': str(self.chain),
            'CDSE_HTTPS_STORAGE_CLIENT_KEY': str(CERTS / 'engineAdmin.key'),
        }

    @contextmanager
    def origin(self, *, certificate=CERTS / 'server.pem', key=CERTS / 'server.key', client_required=True):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.load_verify_locations(CERTS / 'ca.pem')
        context.verify_mode = ssl.CERT_REQUIRED if client_required else ssl.CERT_OPTIONAL
        with ThreadingHTTPServer(('127.0.0.1', 0), ArchiveOrigin) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.responses = {}
            server.requests = []
            server.versioning_requests = []
            server.client_certificates = []
            server.observe = None
            server.authenticate = None
            server.s3_put = None
            server.s3_delete = None
            server.delays = {}
            server.puts = []
            server.deletes = []
            server.tombstones = {}
            server.fail_puts = set()
            server.fail_deletes = set()
            server.lost_deletes = set()
            server.lost_receipts = set()
            server.before_put = None
            server.write_lock = threading.Lock()
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield server, f'https://localhost:{server.server_port}/objects/'
            finally:
                server.shutdown()
                thread.join(timeout=5)

    @contextmanager
    def engine(self, base=None, **overrides):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        env = {name: value for name, value in os.environ.items() if not name.startswith('CDSE_HTTPS_STORAGE_')}
        env.update(CDSE_DEBUG_TEST_HTTPS_PORT=str(port))
        env.update({name: value for name, value in self.environment.items()
                    if base is not None or not name.startswith('CDSE_HTTPS_STORAGE_')})
        if base is not None:
            env['CDSE_HTTPS_STORAGE_BASE_URL'] = base
        for name, value in overrides.items():
            if value is None:
                env.pop(name, None)
            else:
                env[name] = value
        log = self.root / 'engine.log'
        with log.open('wb') as stream, subprocess.Popen(
            [SERVER, '--web-service', 'https', '--data-dir', self.data],
            env=env, stdout=stream, stderr=subprocess.STDOUT,
        ) as process:
            try:
                marker = f'HTTPS server started on port {port}.'.encode()
                deadline = time.monotonic() + 20
                while marker not in log.read_bytes():
                    self.assertIsNone(process.poll(), 'engine stopped during startup')
                    self.assertLess(time.monotonic(), deadline, 'engine startup timed out')
                    time.sleep(0.05)
                yield port
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                self.assertEqual(process.returncode, 0, 'engine did not shut down cleanly')

    def request(self, port, method, path, fields=None, *, file=None, certificate=True, operation=None, timeout=12):
        query = urlencode(dict(AUTH, **(fields or {})))
        headers = {}
        archive_write = fields and 'archiveAction' in fields
        if operation is not None:
            headers['Idempotency-Key'] = operation
        if archive_write:
            path = f'{path}?{query}'
        if file is not None:
            boundary = b'caumedse-archive-fixture'
            form = {} if archive_write else dict(AUTH, newOrgKey=AUTH['orgKey'], **(fields or {}))
            body = b''.join(b'--' + boundary + b'\r\nContent-Disposition: form-data; name="' + name.encode() +
                           b'"\r\n\r\n' + value.encode() + b'\r\n'
                           for name, value in form.items())
            body += (b'--' + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="fixture.raw"\r\n'
                     b'Content-Type: application/octet-stream\r\n\r\n' + file + b'\r\n--' + boundary + b'--\r\n')
            headers['Content-Type'] = 'multipart/form-data; boundary=' + boundary.decode()
        else:
            body = None
            if not archive_write:
                path = f'{path}?{query}'
        client = http.client.HTTPSConnection('localhost', port, timeout=timeout, context=self.client if certificate else
                                             ssl.create_default_context(cafile=CERTS / 'ca.pem'))
        try:
            client.request(method, path, body, headers)
            response = client.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            client.close()

    def storage(self, port, method, kind, path, *, resource=STORAGE):
        status, _, _ = self.request(port, method, resource, {
            'newOrgKey': AUTH['orgKey'], '*resourceInfo': 'archive fixture', '*location': 'fixture',
            '*type': kind, '*accessPath': str(path), '*accessUser': 'undefined', '*accessPassword': 'undefined',
        })
        self.assertEqual(status, 201 if method == 'POST' else 200, 'storage registration failed')

    def archive_document(self, port, resource, directory, base, plaintext):
        self.storage(port, 'POST', 'local', directory, resource=resource)
        document = resource + '/documentTypes/file.raw/documents/archived'
        status, _, _ = self.request(port, 'POST', document, {'*resourceInfo': 'archive fixture'}, file=plaintext)
        self.assertEqual(status, 201, 'raw document registration failed')
        payload, = directory.iterdir()
        self.storage(port, 'PUT', 'https-archive', base, resource=resource)
        return document + '/content', '/objects/' + payload.name, payload.read_bytes()

    def write_scopes(self, path, *rows):
        path.write_text(''.join('\t'.join(map(str, row)) + '\n' for row in rows))
        path.chmod(0o600)

    def archive_write(self, port, path, action, operation, file=None, *, timeout=12):
        return self.request(port, 'POST', path, {'archiveAction': action}, file=file,
                            operation=operation, timeout=timeout)[0]

    def s3_sandbox(self, role_variable):
        bucket = os.environ.get('CDSE_TEST_S3_BUCKET', '')
        region = os.environ.get('CDSE_TEST_S3_REGION', '')
        owner = os.environ.get('CDSE_TEST_S3_OWNER', '')
        role = os.environ.get(role_variable, '')
        self.assertTrue(re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', bucket), 'invalid S3 sandbox bucket')
        self.assertTrue(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,30}[a-z0-9]', region), 'invalid S3 sandbox region')
        self.assertTrue(re.fullmatch(r'[0-9]{12}', owner), 'invalid S3 sandbox account')
        self.assertTrue(re.fullmatch(rf'arn:aws:iam::{owner}:role/[A-Za-z0-9_+=,.@/-]+', role),
                        'expected a role in the sandbox account')
        self.assertNotEqual(os.environ.get('CDSE_TEST_HTTPS_ARCHIVE'), 'disabled', 'an enabled build is required')
        aws = shutil.which('aws')
        self.assertIsNotNone(aws, 'AWS CLI v2 is required')
        aws_environment = dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS='true', AWS_MAX_ATTEMPTS='1')
        bucket_args = ('--bucket', bucket, '--expected-bucket-owner', owner)

        def aws_json(service, operation, *args, location=None):
            result = subprocess.run([aws, '--region', region, '--output', 'json', '--no-cli-pager',
                                     '--no-cli-auto-prompt', service, operation, *args],
                                    env=aws_environment, capture_output=True, timeout=45)
            message = f'AWS {service} {operation} failed (exit {result.returncode})'
            if location:
                message += f' for {location}; inspect the sandbox prefix for leftover versions'
            self.assertEqual(result.returncode, 0, message)
            return json.loads(result.stdout) if result.stdout.strip() else {}

        self.assertEqual(aws_json('s3api', 'get-bucket-versioning', *bucket_args).get('Status'), 'Enabled',
                         'use a versioned sandbox bucket so cleanup can delete only the test versions')
        return bucket, region, owner, role, bucket_args, aws_json

    @unittest.skipUnless(os.environ.get('CDSE_TEST_S3_SANDBOX') == '1', 'AWS sandbox acceptance is opt-in')
    def test_s3_aws_sandbox(self):
        bucket, region, owner, role, bucket_args, aws_json = self.s3_sandbox('CDSE_TEST_S3_READ_ROLE_ARN')
        run_id = uuid.uuid4().hex
        prefix = f'caumedse-acceptance/{run_id}/'
        address = f's3://{bucket}/{prefix}'
        print(f'AWS sandbox canary uses {address}', flush=True)
        scopes = self.root / 'scopes.tsv'
        credentials = self.root / 'credentials.tsv'
        local_settings = dict.fromkeys(name for name in os.environ if name.startswith('AWS_'))
        local_settings.update(CDSE_DEBUG_TEST_S3_PORT=None, CDSE_DEBUG_TEST_S3_CA=None,
                              CDSE_DEBUG_TEST_S3_AWS_SCOPE=None)
        engine_settings = dict(local_settings, CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes))

        def assume(label, effect):
            policy = json.dumps({'Version': '2012-10-17', 'Statement': [{
                'Effect': effect, 'Action': 's3:GetObject', 'Resource': f'arn:aws:s3:::{bucket}/{prefix}*',
            }]}, separators=(',', ':'))
            issued = aws_json('sts', 'assume-role', '--role-arn', role, '--role-session-name',
                              f'cdse-{run_id}-{label}', '--duration-seconds', '900', '--policy', policy)['Credentials']
            return tuple(issued[field] for field in ('AccessKeyId', 'SecretAccessKey', 'SessionToken'))

        def publish(session):
            with tempfile.NamedTemporaryFile(mode='w', dir=self.root, delete=False) as staged:
                staged.write('\t'.join(session) + '\n')
            Path(staged.name).replace(credentials)

        def configure_scope(expected_owner):
            self.write_scopes(scopes, ('EngineOrg', 'ArchiveStorage', address, region, expected_owner, credentials, 's3'))

        document = DOCUMENTS + '/sandbox-canary'
        content = document + '/content'
        plaintext = PLAINTEXT * 300

        def assert_refused(port):
            status, _, body = self.request(port, 'GET', content)
            self.assertEqual(status, 503)
            self.assertNotIn(PLAINTEXT, body)

        with self.engine(**local_settings) as port:
            self.storage(port, 'POST', 'local', self.local)
            self.assertEqual(self.request(port, 'POST', document, {'*resourceInfo': 'S3 sandbox canary'},
                                          file=plaintext)[0], 201)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
        parts = list(self.local.iterdir())
        self.assertGreater(len(parts), 1, 'the sandbox canary must span multiple parts')
        for part in parts:
            key = prefix + part.name
            location = f's3://{bucket}/{key}'
            result = aws_json('s3api', 'put-object', *bucket_args, '--key', key,
                              '--body', str(part), '--if-none-match', '*',
                              '--server-side-encryption', 'AES256', location=location)
            version = result.get('VersionId')
            self.assertTrue(version and version != 'null', f'no version receipt for {location}')
            self.addCleanup(aws_json, 's3api', 'delete-object', *bucket_args, '--key', key,
                            f'--version-id={version}', location=location)

        original = assume('original', 'Allow')
        publish(original)
        configure_scope(owner)
        with self.engine(**engine_settings) as port:
            self.storage(port, 'PUT', 'https-archive', address)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
            self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))

            publish(assume('denied', 'Deny'))
            assert_refused(port)
            refreshed = assume('refreshed', 'Allow')
            self.assertTrue(original[0] != refreshed[0], 'STS did not issue a distinct access key')
            publish(refreshed)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))

            self.storage(port, 'PUT', 'https-archive', address + 'other/')
            assert_refused(port)
            self.storage(port, 'PUT', 'https-archive', address)
        configure_scope('111111111111' if owner != '111111111111' else '222222222222')
        with self.engine(**engine_settings) as port:
            assert_refused(port)
        configure_scope(owner)
        with self.engine(**engine_settings) as port:
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))

    @unittest.skipUnless(os.environ.get('CDSE_TEST_S3_WRITE_SANDBOX') == '1', 'AWS write acceptance is opt-in')
    def test_s3_aws_write_sandbox(self):
        bucket, region, owner, role, bucket_args, aws_json = self.s3_sandbox('CDSE_TEST_S3_WRITE_ROLE_ARN')
        run_id = uuid.uuid4().hex
        prefix = f'caumedse-acceptance/{run_id}/'
        address = f's3://{bucket}/{prefix}'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        print(f'AWS sandbox write canary uses {address}', flush=True)
        bucket_arn = f'arn:aws:s3:::{bucket}'

        def list_versions():
            result = aws_json('s3api', 'list-object-versions', *bucket_args, '--prefix', prefix, location=address)
            self.assertFalse(result.get('IsTruncated') or result.get('NextToken'), 'incomplete AWS CLI listing')
            entries = result.get('Versions', []) + result.get('DeleteMarkers', [])
            for entry in entries:
                self.assertRegex(entry['Key'], rf'^{re.escape(prefix)}[0-9a-f]{{64}}$')
                self.assertTrue(entry.get('VersionId'), 'missing exact S3 version ID')
            return entries

        def clean_versions():
            for entry in list_versions():
                aws_json('s3api', 'delete-object', *bucket_args, '--key', entry['Key'],
                         f"--version-id={entry['VersionId']}", location=address)
            self.assertEqual(list_versions(), [], f'leftover S3 versions under {address}')

        self.assertEqual(list_versions(), [], 'sandbox run prefix must be empty')
        self.addCleanup(clean_versions)
        policy = json.dumps({'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': 's3:GetBucketVersioning', 'Resource': bucket_arn},
            {'Effect': 'Allow', 'Action': 's3:ListBucketVersions', 'Resource': bucket_arn,
             'Condition': {'StringLike': {'s3:prefix': prefix + '*'}}},
            {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:GetObjectVersion', 's3:PutObject',
                                           's3:DeleteObjectVersion'], 'Resource': f'{bucket_arn}/{prefix}*'},
        ]}, separators=(',', ':'))
        issued = aws_json('sts', 'assume-role', '--role-arn', role, '--role-session-name',
                          f'cdse-write-{run_id}', '--duration-seconds', '900', '--policy', policy)['Credentials']
        credentials, manifest = self.root / 'credentials.tsv', self.root / 'scopes.tsv'
        self.write_scopes(credentials, tuple(issued[field] for field in ('AccessKeyId', 'SecretAccessKey', 'SessionToken')))
        self.write_scopes(manifest, (*scope, region, owner, credentials, 's3-managed'))
        settings = dict.fromkeys(name for name in os.environ if name.startswith(('AWS_', 'CDSE_DEBUG_TEST_S3_')))
        settings.update(CDSE_DEBUG_TEST_S3_AWS_SCOPE=address, CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest))
        upload, plaintext = self.root / 'upload', PLAINTEXT * 300
        upload.write_bytes(plaintext)
        upload.chmod(0o600)
        document, upload_id, delete_id = 'sandbox-write-canary', uuid.uuid4().hex, uuid.uuid4().hex
        content = DOCUMENTS + f'/{document}/content'

        def run(command, label, operation, status, *args):
            env = {name: value for name, value in os.environ.items() if not name.startswith(('AWS_', 'CDSE_HTTPS_STORAGE_',
                                                                                              'CDSE_DEBUG_TEST_S3_'))}
            env.update({name: value for name, value in settings.items() if value is not None},
                       CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_S3_ORG_KEY=AUTH['orgKey'])
            result = subprocess.run([SERVER, command, self.data, *scope, document, operation, *args],
                                    env=env, capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, f'{command} failed for {address} with code {result.returncode}')
            self.assertIn(f'S3 {label} status {status}\n'.encode(), result.stdout)

        with self.engine(**settings) as port:
            self.storage(port, 'POST', 'https-archive', address)
            run('--stage-s3-upload', 'staging', upload_id, 202, upload)
            run('--stage-s3-upload', 'staging', upload_id, 202, upload)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--publish-s3-upload', 'publication', upload_id, 201, upload)
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                pins = db.execute('SELECT name,version FROM archive_s3_published_parts WHERE operation=?',
                                  (upload_id,)).fetchall()
            versions = {(prefix + name, version) for name, version in pins}
            self.assertGreater(len(versions), 1, 'the AWS canary must span multiple parts')
            self.assertEqual({(entry['Key'], entry['VersionId']) for entry in list_versions()}, versions)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
            self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
            run('--stage-s3-delete', 'delete intent', delete_id, 202)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--reserve-s3-delete', 'reservation', delete_id, 202)
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                receipts = db.execute('SELECT p.name,r.marker_version FROM archive_s3_reservations r '
                                      'JOIN archive_write_parts p USING(slot,operation,part) WHERE r.operation=?',
                                      (delete_id,)).fetchall()
            markers = {(prefix + name, version) for name, version in receipts}
            self.assertEqual({key for key, _ in markers}, {key for key, _ in versions})
            self.assertTrue(versions.isdisjoint(markers))
            remote = list_versions()
            self.assertEqual({(entry['Key'], entry['VersionId']) for entry in remote}, versions | markers)
            self.assertEqual({(entry['Key'], entry['VersionId']) for entry in remote if entry['IsLatest']}, markers)

        with self.engine(**settings) as port:
            run('--cleanup-s3-delete', 'cleanup', delete_id, 204)
            run('--cleanup-s3-delete', 'cleanup', delete_id, 204)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            self.assertEqual({(entry['Key'], entry['VersionId']) for entry in list_versions()}, markers)

    @unittest.skipUnless(os.environ.get('CDSE_TEST_GCS_WRITE_SANDBOX') == '1', 'GCS write acceptance is opt-in')
    def test_gcs_write_sandbox(self):
        bucket = os.environ.get('CDSE_TEST_GCS_BUCKET', '')
        self.assertRegex(bucket, r'\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\Z')
        self.assertNotEqual(os.environ.get('CDSE_TEST_HTTPS_ARCHIVE'), 'disabled', 'an enabled build is required')
        token = os.environ.get('CDSE_TEST_GCS_ACCESS_TOKEN')
        if token is None:
            gcloud = shutil.which('gcloud')
            self.assertIsNotNone(gcloud, 'Google Cloud CLI is required')
            issued = subprocess.run([gcloud, 'auth', 'print-access-token', '--quiet'],
                                    capture_output=True, timeout=45)
            self.assertEqual(issued.returncode, 0, 'gcloud could not issue a sandbox access token')
            token = issued.stdout.decode('ascii').strip()
        self.assertTrue(re.fullmatch(r'[A-Za-z0-9._~+/=-]+', token), 'invalid GCS access token format')
        prefix = f'caumedse-acceptance/{uuid.uuid4().hex}/'
        address = f'gs://{bucket}/{prefix}'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        bucket_path = f'/storage/v1/b/{bucket}'

        def request(method, path, expected):
            with closing(http.client.HTTPSConnection('storage.googleapis.com', timeout=15)) as connection:
                connection.request(method, path, headers={'Authorization': f'Bearer {token}'})
                with closing(connection.getresponse()) as response:
                    self.assertEqual(response.status, expected, f'GCS {method} {address} returned {response.status}')
                    body = response.read(262145)
                    self.assertLessEqual(len(body), 262144, 'GCS sandbox response exceeds the size limit')
                    return json.loads(body) if body else {}

        properties = request('GET', bucket_path + '?fields=versioning,softDeletePolicy,retentionPolicy,iamConfiguration', 200)
        self.assertIs(properties.get('versioning', {}).get('enabled'), True, 'use a versioned GCS sandbox bucket')
        self.assertEqual(properties.get('iamConfiguration', {}).get('publicAccessPrevention'), 'enforced',
                         'enforce public access prevention on the sandbox bucket')
        self.assertEqual(int(properties.get('retentionPolicy', {}).get('retentionPeriod', 0)), 0,
                         'use a sandbox bucket without a retention lock on the canary data')
        soft_delete = int(properties.get('softDeletePolicy', {}).get('retentionDurationSeconds', 0)) > 0
        print(f'GCS sandbox write canary uses {address}', flush=True)

        def inventory(mode=None):
            query = {'prefix': prefix, 'maxResults': 64,
                     'fields': 'nextPageToken,items(name,generation,metageneration,metadata)'}
            if mode:
                query[mode] = 'true'
            result = request('GET', bucket_path + '/o?' + urlencode(query), 200)
            self.assertFalse(result.get('nextPageToken'), 'incomplete GCS sandbox inventory')
            entries = {}
            for entry in result.get('items', []):
                name, generation, meta = (entry[field] for field in ('name', 'generation', 'metageneration'))
                self.assertRegex(name, rf'\A{re.escape(prefix)}[0-9a-fA-F]{{64}}\Z')
                for value in (generation, meta):
                    self.assertRegex(value, r'\A[1-9][0-9]{0,18}\Z')
                    self.assertLessEqual(int(value), 9223372036854775807)
                self.assertNotIn((name, generation), entries)
                entries[name, generation] = (meta, entry.get('metadata', {}).get('cdse-upload'))
            return entries

        def teardown():
            for (name, generation), (meta, _) in inventory('versions').items():
                query = urlencode({'generation': generation, 'ifGenerationMatch': generation,
                                   'ifMetagenerationMatch': meta})
                request('DELETE', f'{bucket_path}/o/{quote(name, safe="")}?{query}', 204)
            self.assertEqual(inventory('versions'), {}, f'active canary generations remain under {address}')

        self.assertEqual(inventory('versions'), {}, 'sandbox run prefix must be empty')
        self.addCleanup(teardown)
        credentials, manifest, upload = (self.root / name for name in ('token', 'scope', 'upload'))
        self.write_scopes(credentials, (token,))
        self.write_scopes(manifest, (*scope, '', '', credentials, 'gcs-managed'))
        settings = dict.fromkeys(name for name in os.environ if name.startswith('CDSE_DEBUG_TEST_GCS_'))
        settings.update(CDSE_DEBUG_TEST_GCS_SANDBOX_SCOPE=address, CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest),
                        CDSE_TEST_GCS_ACCESS_TOKEN=None)
        plaintext = PLAINTEXT * 300
        upload.write_bytes(plaintext)
        upload.chmod(0o600)
        document, upload_id, deletion = 'gcs-write-canary', uuid.uuid4().hex, uuid.uuid4().hex
        content = DOCUMENTS + f'/{document}/content'

        def run(command, label, operation, status, *args):
            env = {name: value for name, value in os.environ.items()
                   if name != 'CDSE_TEST_GCS_ACCESS_TOKEN' and
                   not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_GCS_'))}
            env.update({name: value for name, value in settings.items() if value is not None},
                       CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_GCS_ORG_KEY=AUTH['orgKey'])
            result = subprocess.run([SERVER, command, self.data, *scope, document, operation, *args],
                                    env=env, capture_output=True, timeout=45)
            self.assertIn(f'GCS {label} status {status}'.encode(), result.stdout.splitlines()[-3:])
            self.assertEqual(result.returncode, 0)

        with self.engine(**settings) as port:
            self.storage(port, 'POST', 'https-archive', address)
            run('--stage-gcs-upload', 'staging', upload_id, 202, upload)
            run('--stage-gcs-upload', 'staging', upload_id, 202, upload)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--publish-gcs-upload', 'publication', upload_id, 201, upload)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
            self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                rows = db.execute('SELECT p.name,p.generation,p.metageneration,u.tag '
                                  'FROM archive_gcs_published_parts p JOIN archive_gcs_upload_receipts u '
                                  'USING(slot,operation,part) WHERE p.operation=?', (upload_id,)).fetchall()
            published = {(prefix + name, generation): (meta, tag) for name, generation, meta, tag in rows}
            self.assertGreater(len(published), 1, 'use a multipart canary')
            self.assertEqual(inventory('versions'), published)
            run('--stage-gcs-delete', 'delete intent', deletion, 202)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--reserve-gcs-delete', 'reservation', deletion, 202)
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                rows = db.execute('SELECT p.name,r.marker_generation,r.marker_metageneration '
                                  'FROM archive_gcs_reservations r JOIN archive_write_parts p '
                                  'USING(slot,operation,part) WHERE r.operation=?', (deletion,)).fetchall()
            markers = {(prefix + name, generation): meta for name, generation, meta in rows}
            self.assertEqual({name for name, _ in markers}, {name for name, _ in published})
            self.assertTrue(markers.keys().isdisjoint(published))
            current = inventory()
            self.assertEqual({key: meta for key, (meta, _) in current.items()}, markers)
            self.assertEqual(inventory('versions'), {**published, **current})

        with self.engine(**settings) as port:
            run('--cleanup-gcs-delete', 'cleanup', deletion, 204)
            run('--cleanup-gcs-delete', 'cleanup', deletion, 204)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            self.assertEqual(inventory('versions'), current)
            if soft_delete:
                self.assertEqual(set(inventory('softDeleted')), set(published))

    @unittest.skipUnless(os.environ.get('CDSE_TEST_AZURE_WRITE_SANDBOX') == '1', 'Azure write acceptance is opt-in')
    def test_azure_write_sandbox(self):
        account = os.environ.get('CDSE_TEST_AZURE_ACCOUNT', '')
        container = os.environ.get('CDSE_TEST_AZURE_CONTAINER', '')
        group = os.environ.get('CDSE_TEST_AZURE_RESOURCE_GROUP', '')
        subscription = os.environ.get('CDSE_TEST_AZURE_SUBSCRIPTION', '')
        self.assertRegex(account, r'\A[a-z0-9]{3,24}\Z')
        self.assertRegex(container, r'\A[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,61}[a-z0-9]\Z')
        self.assertRegex(group, r'\A[\w().-]{1,90}\Z')
        self.assertRegex(subscription, r'\A[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z')
        self.assertNotEqual(os.environ.get('CDSE_TEST_HTTPS_ARCHIVE'), 'disabled', 'an enabled build is required')
        az = shutil.which('az')
        self.assertIsNotNone(az, 'Azure CLI is required')

        def az_json(*args):
            result = subprocess.run([az, *args, '--subscription', subscription, '--output', 'json',
                                     '--only-show-errors'], capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, f'Azure CLI {" ".join(args[:3])} failed')
            return json.loads(result.stdout)

        properties = az_json('storage', 'account', 'blob-service-properties', 'show',
                             '--account-name', account, '--resource-group', group)
        self.assertIs(properties.get('isVersioningEnabled'), True, 'use a versioned sandbox account')
        soft_delete = (properties.get('deleteRetentionPolicy') or {}).get('enabled', False)
        token = az_json('account', 'get-access-token', '--resource', 'https://storage.azure.com/')['accessToken']
        self.assertTrue(re.fullmatch(r'[A-Za-z0-9._~+/=-]+', token), 'invalid Azure bearer token format')
        prefix = f'caumedse-acceptance/{uuid.uuid4().hex}/'
        address = f'azblob://{account}/{container}/{prefix}'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        hostname = f'{account}.blob.core.windows.net'
        print(f'Azure sandbox write canary uses {address}', flush=True)

        def request(method, path, expected, **condition):
            with closing(http.client.HTTPSConnection(hostname, timeout=15)) as connection:
                connection.request(method, path, headers={
                    'Authorization': f'Bearer {token}', 'x-ms-date': formatdate(usegmt=True),
                    'x-ms-version': '2023-11-03', **condition,
                })
                with closing(connection.getresponse()) as response:
                    self.assertEqual(response.status, expected, f'{method} {address} returned {response.status} '
                                     f'({response.getheader("x-ms-error-code", "no Azure error code")})')
                    body = response.read(262145)
                    self.assertLessEqual(len(body), 262144, 'Azure sandbox response exceeds the size limit')
                    return response.headers, body

        def list_versions():
            query = urlencode({'restype': 'container', 'comp': 'list', 'prefix': prefix,
                               'include': 'versions,deleted', 'maxresults': 64})
            _, body = request('GET', f'/{container}?{query}', 200)
            result = ElementTree.fromstring(body)
            self.assertEqual(result.tag, 'EnumerationResults')
            self.assertEqual(result.get('ContainerName'), container)
            self.assertEqual(result.findtext('Prefix'), prefix)
            self.assertEqual(result.findtext('NextMarker'), '', 'incomplete Azure version listing')
            blobs = result.find('Blobs')
            self.assertIsNotNone(blobs, 'missing Azure version list')
            entries = {}
            for blob in blobs:
                self.assertEqual(blob.tag, 'Blob')
                name, version, etag = (blob.findtext(field, '') for field in ('Name', 'VersionId', 'Properties/Etag'))
                self.assertRegex(name, rf'\A{re.escape(prefix)}[0-9a-fA-F]{{64}}\Z')
                self.assertRegex(version, r'\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z\Z')
                self.assertRegex(etag, r'\A(?:0x[0-9a-fA-F]+|"0x[0-9a-fA-F]+")\Z')
                self.assertNotIn((name, version), entries)
                if not etag.startswith('"'):
                    etag = f'"{etag}"'
                entries[name, version] = (blob.findtext('IsCurrentVersion') == 'true',
                                          blob.findtext('Deleted') == 'true', etag)
            return entries

        def clean_versions():
            # Unpublish the canary's current versions conditionally before removing its version history.
            for (name, _), (current, deleted, etag) in list_versions().items():
                if current and not deleted:
                    request('DELETE', f'/{container}/{name}', 202, **{'If-Match': etag})
            for (name, version), (current, deleted, etag) in list_versions().items():
                self.assertFalse(current and not deleted, 'unexpected current Azure version during teardown')
                if not deleted:
                    path = f'/{container}/{name}?' + urlencode({'versionid': version})
                    request('DELETE', path, 202, **{'If-Match': etag})
            self.assertFalse(any(not deleted for _, deleted, _ in list_versions().values()),
                             f'active canary versions remain under {address}')

        headers, _ = request('GET', f'/{container}?restype=container', 200)
        self.assertIsNone(headers.get('x-ms-blob-public-access'), 'use a private Azure sandbox container')
        self.assertEqual(list_versions(), {}, 'sandbox run prefix must be empty')
        self.addCleanup(clean_versions)
        credentials, manifest = self.root / 'token.tsv', self.root / 'scopes.tsv'
        self.write_scopes(credentials, (token,))
        self.write_scopes(manifest, (*scope, '', '', credentials, 'azure-managed'))
        settings = dict.fromkeys(name for name in os.environ if name.startswith('CDSE_DEBUG_TEST_AZURE_'))
        settings.update(CDSE_DEBUG_TEST_AZURE_SANDBOX_SCOPE=address, CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest))
        upload, plaintext = self.root / 'upload', PLAINTEXT * 300
        upload.write_bytes(plaintext)
        upload.chmod(0o600)
        document, upload_id, delete_id = 'sandbox-write-canary', uuid.uuid4().hex, uuid.uuid4().hex
        content = DOCUMENTS + f'/{document}/content'

        def run(command, label, operation, status, *args):
            env = {name: value for name, value in os.environ.items()
                   if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_AZURE_'))}
            env.update({name: value for name, value in settings.items() if value is not None},
                       CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_AZURE_ORG_KEY=AUTH['orgKey'])
            result = subprocess.run([SERVER, command, self.data, *scope, document, operation, *args],
                                    env=env, capture_output=True, timeout=45)
            self.assertIn(f'Azure {label} status {status}\n'.encode(), result.stdout,
                          f'{command} did not return {status} for {address}')
            self.assertEqual(result.returncode, 0)

        with self.engine(**settings) as port:
            self.storage(port, 'POST', 'https-archive', address)
            run('--stage-azure-upload', 'staging', upload_id, 202, upload)
            run('--stage-azure-upload', 'staging', upload_id, 202, upload)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--publish-azure-upload', 'publication', upload_id, 201, upload)
            self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
            self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                pins = db.execute('SELECT name,version,etag FROM archive_azure_published_parts WHERE operation=?',
                                  (upload_id,)).fetchall()
            durable = {(prefix + name, version): etag for name, version, etag in pins}
            self.assertGreater(len(durable), 1, 'use a multipart canary')
            self.assertEqual(list_versions(), {key: (True, False, etag) for key, etag in durable.items()})
            run('--stage-azure-delete', 'delete intent', delete_id, 202)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            run('--reserve-azure-delete', 'reservation', delete_id, 202)
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                rows = db.execute('SELECT p.name,r.marker_version FROM archive_azure_reservations r '
                                  'JOIN archive_write_parts p USING(slot,operation,part) WHERE r.operation=?',
                                  (delete_id,)).fetchall()
            markers = {(prefix + name, version) for name, version in rows}
            self.assertEqual({name for name, _ in markers}, {name for name, _ in durable})
            self.assertTrue(markers.isdisjoint(durable))
            remote = list_versions()
            self.assertEqual(set(remote), set(durable) | markers)
            self.assertEqual({key for key, (current, _, _) in remote.items() if current}, markers)

        with self.engine(**settings) as port:
            run('--cleanup-azure-delete', 'cleanup', delete_id, 204)
            run('--cleanup-azure-delete', 'cleanup', delete_id, 204)
            self.assertEqual(self.request(port, 'GET', content)[0], 404)
            remaining = list_versions()
            self.assertEqual({key for key, (_, deleted, _) in remaining.items() if not deleted}, markers)
            self.assertEqual({key for key, (_, deleted, _) in remaining.items() if deleted},
                             set(durable) if soft_delete else set())
            for name, version in durable:
                path = f'/{container}/{name}?' + urlencode({'versionid': version})
                headers, _ = request('GET', path, 404)
                self.assertEqual(headers.get('x-ms-error-code'), 'BlobNotFound')

    def cloud_certificate(self, hostname):
        certificate = self.root / 'cloud-origin.pem'
        key = self.root / 'cloud-origin.key'
        generated = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                                    '-subj', f'/CN={hostname}', '-addext', f'subjectAltName=DNS:{hostname}',
                                    '-keyout', key, '-out', certificate], capture_output=True, timeout=30)
        self.assertEqual(generated.returncode, 0, 'cloud TLS fixture generation failed')
        return certificate, key

    def test_azure_read_only_scope_and_rotating_token(self):
        self.check_bearer_archive('azure', 'azblob://cdsearchive/cold-blobs/protected/cold/',
                                  'cdsearchive.blob.core.windows.net', '/cold-blobs/protected/cold/',
                                  ('azblob://otherarchive/cold-blobs/protected/cold/',
                                   'azblob://cdsearchive/other-blobs/protected/cold/'))

    def test_gcs_read_only_scope_and_rotating_token(self):
        self.check_bearer_archive('gcs', 'gs://cdse-cold-bucket/protected/cold/', 'cdse-cold-bucket.storage.googleapis.com',
                                  '/protected/cold/', ('gs://other-bucket/protected/cold/',))

    def test_azure_version_pinned_reads(self):
        self.check_pinned_bearer_archive(
            'azure', 'azblob://cdsearchive/cold-blobs/protected/cold/', 'cdsearchive.blob.core.windows.net',
            '/cold-blobs/protected/cold/', 'versionid', 'x-ms-version-id',
            '2026-12-11T12:15:30.1234567Z', '2026-12-11T12:16:30.1234567Z',
        )

    def test_azure_conditional_staging_and_atomic_publication(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('Azure staging and publication require HTTPS storage support')
        address = 'azblob://cdsearchive/cold-blobs/protected/cold/'
        hostname = 'cdsearchive.blob.core.windows.net'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        certificate, key = self.cloud_certificate(hostname)
        manifest, token_file, upload = (self.root / name for name in ('scopes.tsv', 'token', 'upload'))
        self.write_scopes(token_file, ('fixture.Azure.Stage',))
        self.write_scopes(manifest, (*scope, '', '', token_file, 'azure'))
        plaintext = PLAINTEXT * 300
        upload.write_bytes(plaintext)
        upload.chmod(0o600)
        operation, replacement, recreated = 'a' * 32, 'b' * 32, 'd' * 32
        updated = b'azure replacement\0\x93\n' * 300
        replace_file = self.root / 'replacement'
        replace_file.write_bytes(updated)
        replace_file.chmod(0o600)
        content = DOCUMENTS + '/azure-stage/content'

        def ledger():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                return db.execute('SELECT p.name,p.sealed,r.digest,r.tag,r.version,r.etag FROM archive_write_parts p '
                                  'JOIN archive_azure_upload_receipts r USING(slot,operation,part) '
                                  'WHERE p.operation IN (?,?,?) ORDER BY p.operation,p.part',
                                  (operation, replacement, recreated)).fetchall()

        def published(operation_id=operation):
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                state, = db.execute('SELECT state FROM archive_writes WHERE operation=?', (operation_id,)).fetchone()
                if not db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_azure_published_parts'").fetchone():
                    return state, []
                return state, db.execute('SELECT name,version,digest,etag FROM archive_azure_published_parts '
                                         'WHERE operation=? ORDER BY part', (operation_id,)).fetchall()

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_AZURE_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_AZURE_CA=str(certificate))
            blobs, uploads = {}, []

            def authorize(request):
                return (request.headers.get('Host') == hostname and
                        request.headers.get('Authorization') == 'Bearer fixture.Azure.Stage' and
                        request.headers.get('x-ms-version') == '2023-11-03' and bool(request.headers.get('x-ms-date')))

            def put(handler, body):
                path = handler.path
                _, sealed, digest, tag, version, etag = next(row for row in ledger() if path.endswith('/' + row[0]))
                valid = (authorize(handler) and handler.headers.get('If-None-Match') == '*' and
                         handler.headers.get('x-ms-blob-type') == 'BlockBlob' and
                         handler.headers.get('x-ms-meta-cdse-upload') == tag and body == sealed and
                         digest == hashlib.sha256(body).hexdigest() and version is None and etag is None)
                uploads.append((path, valid))
                headers = {}
                if not valid:
                    status = 403
                elif path in blobs:
                    status = 412
                else:
                    index = len(blobs) + 1
                    version = f'2026-12-11T12:00:0{index}.0000000Z'
                    headers = {'x-ms-version-id': version, 'ETag': f'"blob-{index}"', 'x-ms-meta-cdse-upload': tag}
                    blobs[path] = (200, body, headers)
                    origin.responses[path + '?versionid=' + quote(version, safe='')] = blobs[path]
                    if index == 2:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    origin.responses[path] = blobs[path]
                    status = 201
                handler.send_response(status)
                for header, value in headers.items():
                    handler.send_header(header, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run_upload(action, expected, *, loopback=True, operation_id=operation, source=upload, replace=False,
                           scopes=manifest, sandbox=None, target=scope):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_AZURE_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_AZURE_ORG_KEY=AUTH['orgKey'])
                if loopback:
                    env.update(settings)
                if sandbox is not None:
                    env['CDSE_DEBUG_TEST_AZURE_SANDBOX_SCOPE'] = sandbox
                env['CDSE_HTTPS_STORAGE_SCOPES_FILE'] = str(scopes)
                command = {'delete': '--stage-azure-delete', 'reserve': '--reserve-azure-delete',
                           'cleanup': '--cleanup-azure-delete'}.get(action, f'--{action}-azure-upload')
                args = [SERVER, command, self.data, *target, 'azure-stage', operation_id]
                if action in ('stage', 'publish'):
                    args.append(source)
                    if replace:
                        args.append('replace')
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                if expected == 2:
                    self.assertIn(b'Invalid DEBUG Azure archive sandbox scope.', result.stderr)
                    self.assertEqual(result.returncode, 2)
                    return
                label = {'stage': 'staging', 'publish': 'publication', 'delete': 'delete intent',
                         'reserve': 'reservation', 'cleanup': 'cleanup'}[action]
                self.assertIn(f'Azure {label} status {expected}\n'.encode(), result.stdout, result.stderr.decode())
                self.assertEqual(result.returncode, int(expected >= 300))

            origin.authenticate = authorize
            origin.s3_put = put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', address)
                self.assertEqual(self.archive_write(port, content, 'create', operation, plaintext), 405)
                run_upload('stage', 405, loopback=False)
                run_upload('stage', 2, loopback=False, sandbox=address)
                other_address = 'azblob://cdsearchive/cold-blobs/caumedse-acceptance/' + 'f' * 32 + '/'
                run_upload('stage', 2, sandbox=other_address)
                run_upload('stage', 405, loopback=False, sandbox=other_address)
                sandbox_manifest = self.root / 'sandbox-scopes.tsv'
                sandbox_scope = (*scope[:2], other_address)
                self.write_scopes(sandbox_manifest, (*sandbox_scope, '', '', token_file, 'azure-managed'))
                self.storage(port, 'PUT', 'https-archive', other_address)
                # The matched sandbox scope can reach the local catalog without making an Azure request.
                run_upload('delete', 404, loopback=False, sandbox=other_address, target=sandbox_scope,
                           scopes=sandbox_manifest)
                self.storage(port, 'PUT', 'https-archive', address)
                overlapping = self.root / 'overlapping-stage-scopes.tsv'
                self.write_scopes(overlapping, (*scope, '', '', token_file, 'azure'),
                                  ('OtherOrg', 'OtherArchive', address + 'nested/', '', '', token_file, 'azure'))
                start = len(origin.requests)
                run_upload('stage', 409, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(uploads, [])
                run_upload('stage', 503)
                first, second = blobs
                self.assertEqual(uploads, [(first, True), (second, True)])
                self.assertEqual([row[-1] for row in ledger()], ['"blob-1"', None])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                run_upload('publish', 405)
                run_upload('stage', 405, operation_id=replacement, source=replace_file, replace=True)

            self.write_scopes(manifest, (*scope, '', '', token_file, 'azure-managed'))
            with self.engine(**settings) as port:
                run_upload('publish', 405, loopback=False)
                run_upload('stage', 404, operation_id=replacement, source=replace_file, replace=True)
                run_upload('publish', 503)
                self.assertEqual(published(), (0, []))
                status, body, headers = blobs[second]
                origin.responses[second] = (status, body, {**headers, 'x-ms-meta-cdse-upload': 'f' * 64})
                run_upload('stage', 503)
                self.assertEqual(ledger()[1][-2:], (None, None))
                origin.responses[second] = blobs[second]
                pin = second + '?versionid=' + quote(headers['x-ms-version-id'], safe='')
                origin.responses[pin] = (status, body, {**headers, 'ETag': '"different"'})
                run_upload('stage', 503)
                self.assertEqual(ledger()[1][-2:], (None, None))
                origin.responses[pin] = blobs[second]
                run_upload('stage', 202)
                self.assertEqual([row[-2:] for row in ledger()],
                                 [(record[2]['x-ms-version-id'], record[2]['ETag']) for record in blobs.values()])
                self.assertEqual(uploads, [(first, True)] + [(second, True)] * 4)
                start = len(origin.requests)
                run_upload('stage', 202)
                upload.write_bytes(b'changed request')
                run_upload('stage', 409)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.deletes, [])
                self.assertEqual(self.request(port, 'HEAD', content)[0], 404)
                run_upload('publish', 409)
                upload.write_bytes(plaintext)
                self.write_scopes(overlapping, (*scope, '', '', token_file, 'azure-managed'),
                                  ('OtherOrg', 'OtherArchive', address + 'nested/', '', '', token_file, 'azure'))
                run_upload('publish', 409, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(published(), (0, []))
                expected_pins = [(name, version, digest, etag) for name, _, digest, _, version, etag in ledger()]
                first_pin = first + '?versionid=' + quote(blobs[first][2]['x-ms-version-id'], safe='')

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    previous, = db.execute('SELECT previous FROM archive_writes WHERE operation=?', (operation,)).fetchone()
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', ('0' * 64, operation))
                start = len(origin.requests)
                run_upload('publish', 409)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (previous, operation))

                for table, column in (('archive_write_parts', 'mac'), ('archive_azure_upload_receipts', 'digest')):
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                        original, = db.execute(f'SELECT {column} FROM {table} WHERE operation=? AND part=2',
                                               (operation,)).fetchone()
                        db.execute(f'UPDATE {table} SET {column}=? WHERE operation=? AND part=2', ('0' * 64, operation))
                    start = len(origin.requests)
                    run_upload('publish', 503)
                    self.assertEqual(origin.requests[start:], [first_pin])
                    self.assertEqual(published(), (0, []))
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                        db.execute(f'UPDATE {table} SET {column}=? WHERE operation=? AND part=2', (original, operation))

                for invalid in ((404, b'', {}), (200, b'corrupt', headers),
                                (200, body, {**headers, 'x-ms-version-id': 'wrong-version'}),
                                (200, body, {**headers, 'x-ms-meta-cdse-upload': 'f' * 64}),
                                (200, body, {**headers, 'ETag': '"different"'})):
                    origin.responses[pin] = invalid
                    start = len(origin.requests)
                    run_upload('publish', 503)
                    self.assertEqual(origin.requests[start:], [first_pin, pin])
                    self.assertEqual(published(), (0, []))
                    self.assertEqual(self.request(port, 'GET', content)[0], 404)

                origin.responses[pin] = blobs[second]
                run_upload('publish', 201)
                self.assertEqual(published(), (1, expected_pins))

            with self.engine(**settings) as port:
                origin.responses[second] = (200, b'new current blob', {})
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(origin.requests[start:], [first_pin, pin] * 2)

                origin.responses[pin] = (200, body, {**headers, 'ETag': '"different"'})
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                start = len(origin.requests)
                run_upload('publish', 201)
                upload.write_bytes(b'changed request')
                run_upload('publish', 409)
                self.assertEqual(published(), (1, expected_pins))
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(uploads, [(first, True)] + [(second, True)] * 4)
                self.assertEqual(origin.deletes, [])
                self.assertEqual(self.archive_write(port, content, 'replace', replacement, updated), 405)

                origin.responses[pin] = blobs[second]
                replacement_args = dict(operation_id=replacement, source=replace_file, replace=True)
                run_upload('stage', 405, loopback=False, **replacement_args)
                run_upload('stage', 202, **replacement_args)
                new_paths = list(blobs)[2:]
                self.assertEqual(len(new_paths), 2)
                new_pins = [path + '?versionid=' + quote(blobs[path][2]['x-ms-version-id'], safe='')
                            for path in new_paths]
                new_records = [(name, version, digest, etag) for name, _, digest, _, version, etag in ledger()]
                self.assertEqual(published(replacement), (0, []))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))

                start = len(origin.requests)
                run_upload('publish', 409, operation_id=replacement, source=replace_file)
                self.assertEqual(origin.requests[start:], [])

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    stale, = db.execute('SELECT previous FROM archive_writes WHERE operation=?', (operation,)).fetchone()
                    current, = db.execute('SELECT previous FROM archive_writes WHERE operation=?', (replacement,)).fetchone()
                    self.assertNotEqual(current, stale)
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (stale, replacement))
                start = len(origin.requests)
                run_upload('publish', 409, **replacement_args)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(published(replacement), (0, []))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (current, replacement))

                last_pin = new_pins[-1]
                origin.responses[last_pin] = (404, b'', {})
                start = len(origin.requests)
                run_upload('publish', 503, **replacement_args)
                self.assertEqual(origin.requests[start:], new_pins)
                self.assertEqual(published(replacement), (0, []))
                self.assertEqual(published(), (1, expected_pins))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                origin.responses[last_pin] = blobs[new_paths[-1]]

                reading, resume = threading.Event(), threading.Event()

                def pause_first_read():
                    if not reading.is_set():
                        reading.set()
                        resume.wait(10)

                origin.observe = pause_first_read
                with ThreadPoolExecutor(max_workers=1) as executor:
                    old_reader = executor.submit(self.request, port, 'GET', content)
                    try:
                        self.assertTrue(reading.wait(10), 'reader did not reach the original blob version')
                        run_upload('publish', 200, **replacement_args)
                    finally:
                        resume.set()
                        origin.observe = None
                    self.assertEqual(old_reader.result(timeout=12)[::2], (200, plaintext))
                self.assertEqual(published(), (1, expected_pins))
                self.assertEqual(published(replacement), (1, new_records))

                start = len(origin.requests)
                run_upload('publish', 200, **replacement_args)
                run_upload('publish', 409, **{**replacement_args, 'source': upload})
                upload.write_bytes(plaintext)
                run_upload('publish', 201)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(uploads[-2:], [(path, True) for path in new_paths])
                self.assertEqual(len(uploads), 7)
                self.assertEqual(origin.deletes, [])

            with self.engine(**settings) as port:
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(origin.requests[start:], new_pins * 2)

                deletion = 'c' * 32
                self.assertEqual(self.request(port, 'DELETE', content, operation=deletion)[0], 405)
                start = len(origin.requests)
                run_upload('delete', 405, loopback=False, operation_id=deletion)
                run_upload('delete', 409, operation_id=replacement)
                read_only = self.root / 'read-only-scopes.tsv'
                self.write_scopes(read_only, (*scope, '', '', token_file, 'azure'))
                run_upload('delete', 405, operation_id=deletion, scopes=read_only)
                overlapping = self.root / 'overlapping-scopes.tsv'
                self.write_scopes(overlapping, (*scope, '', '', token_file, 'azure-managed'),
                                  (scope[0], 'OtherArchive', scope[2] + 'subprefix/', '', '', token_file, 'azure'))
                run_upload('delete', 409, operation_id=deletion, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    missing_pin = db.execute('SELECT * FROM archive_azure_published_parts WHERE operation=? AND part=2',
                                             (replacement,)).fetchone()
                    db.execute('DELETE FROM archive_azure_published_parts WHERE operation=? AND part=2', (replacement,))
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'HEAD', content)[0], 503)
                self.assertEqual(origin.requests[start:], new_pins[:1])
                start = len(origin.requests)
                run_upload('delete', 503, operation_id=deletion)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('INSERT INTO archive_azure_published_parts VALUES (?,?,?,?,?,?,?,?)', missing_pin)
                    # Reuse a protected field from the same row to give the copy a different type.
                    columns = [column[1] for column in db.execute('PRAGMA table_info(documents)')]
                    values = ['NULL' if name == 'id' else 'columnId' if name == 'type' else name for name in columns]
                    alias = db.execute(f'INSERT INTO documents SELECT {",".join(values)} '
                                       'FROM documents ORDER BY id LIMIT 1').lastrowid
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                start = len(origin.requests)
                run_upload('delete', 503, operation_id=deletion)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('DELETE FROM documents WHERE id=?', (alias,))

                last_path = new_pins[-1]
                good = origin.responses[last_path]
                for changed_headers in ({'ETag': '"different"'}, {'x-ms-meta-cdse-upload': 'f' * 64}):
                    origin.responses[last_path] = (200, good[1], {**good[2], **changed_headers})
                    start = len(origin.requests)
                    run_upload('delete', 503, operation_id=deletion)
                    self.assertEqual(origin.requests[start:], new_pins)
                    origin.responses[last_path] = good
                    self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                        self.assertIsNone(db.execute('SELECT 1 FROM archive_writes WHERE operation=?',
                                                     (deletion,)).fetchone())
                        self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master "
                                                     "WHERE name='archive_azure_delete_parts'").fetchone())

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute("CREATE TRIGGER refuse_removal BEFORE DELETE ON documents "
                               "BEGIN SELECT RAISE(ABORT,'fixture catalog failure'); END")
                start = len(origin.requests)
                run_upload('delete', 503, operation_id=deletion)
                self.assertEqual(origin.requests[start:], new_pins)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    self.assertIsNone(db.execute('SELECT 1 FROM archive_writes WHERE operation=?',
                                                 (deletion,)).fetchone())
                    self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master "
                                                 "WHERE name='archive_azure_delete_parts'").fetchone())
                    db.execute('DROP TRIGGER refuse_removal')
                    published_row = db.execute('SELECT * FROM documents ORDER BY id LIMIT 1').fetchone()

                reading, resume = threading.Event(), threading.Event()

                def pause_reader():
                    if not reading.is_set():
                        reading.set()
                        resume.wait(20)

                origin.observe = pause_reader
                with ThreadPoolExecutor(max_workers=1) as executor:
                    old_reader = executor.submit(self.request, port, 'GET', content, timeout=25)
                    try:
                        self.assertTrue(reading.wait(10), 'reader did not reach the published blob version')
                        run_upload('delete', 202, operation_id=deletion)
                        directory = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            os.close(directory)
                        self.assertEqual(self.request(port, 'GET', content)[0], 404)
                        self.assertEqual(self.request(port, 'HEAD', content)[0], 404)
                    finally:
                        resume.set()
                        origin.observe = None
                    self.assertEqual(old_reader.result(timeout=25)[::2], (200, updated))

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))
                    inventory = db.execute(
                        'SELECT p.name,d.source_operation,d.version,d.etag,d.digest,d.tag,p.sealed '
                        'FROM archive_azure_delete_parts d JOIN archive_write_parts p USING(slot,operation,part) '
                        'WHERE d.operation=? ORDER BY part', (deletion,)).fetchall()
                self.assertEqual(inventory, [
                    (path.rsplit('/', 1)[1], replacement, headers['x-ms-version-id'], headers['ETag'],
                     hashlib.sha256(body).hexdigest(), headers['x-ms-meta-cdse-upload'], body)
                    for path, (_, body, headers) in ((path, blobs[path]) for path in new_paths)
                ])
                self.assertEqual(published(), (1, expected_pins))
                self.assertEqual(published(replacement), (1, new_records))
                self.assertEqual(origin.deletes, [])
                self.assertEqual(len(uploads), 7)

            with self.engine(**settings) as port:
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                run_upload('delete', 202, operation_id=deletion)
                run_upload('delete', 404, operation_id='d' * 32)
                run_upload('stage', 409, operation_id='d' * 32)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.deletes, [])

                run_upload('reserve', 405, operation_id=deletion, loopback=False)
                run_upload('reserve', 405, operation_id=deletion, scopes=read_only)
                run_upload('reserve', 409, operation_id=deletion, scopes=overlapping)
                run_upload('reserve', 409, operation_id=replacement)
                run_upload('reserve', 404, operation_id='d' * 32)
                run_upload('cleanup', 405, operation_id=deletion, loopback=False)
                run_upload('cleanup', 405, operation_id=deletion, scopes=read_only)
                run_upload('cleanup', 409, operation_id=deletion, scopes=overlapping)
                run_upload('cleanup', 409, operation_id=replacement)
                run_upload('cleanup', 404, operation_id=recreated)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    placeholders = ','.join('?' for _ in published_row)
                    db.execute(f'INSERT INTO documents VALUES ({placeholders})', published_row)
                run_upload('reserve', 503, operation_id=deletion)
                run_upload('cleanup', 503, operation_id=deletion)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('DELETE FROM documents WHERE id=?', (published_row[0],))

                first, second = new_paths
                attempts, markers = [], {}
                missing = (404, b'', {'x-ms-error-code': 'BlobNotFound'})
                foreign = (200, b'foreign current blob', {
                    'x-ms-version-id': '2026-12-13T13:50:00.1234567Z', 'ETag': '"foreign"',
                    'x-ms-meta-cdse-upload': 'f' * 64,
                })

                def reserve(handler, body):
                    path = handler.path
                    etag = handler.headers.get('If-Match')
                    tag = handler.headers.get('x-ms-meta-cdse-upload')
                    expected = blobs[path][2]['ETag']
                    valid = (authorize(handler) and handler.headers.get('x-ms-blob-type') == 'BlockBlob' and
                             not handler.headers.get('If-None-Match') and etag == expected and
                             body == f'CDSE-AZURE-RESERVATION-1\n{tag}\n'.encode() and
                             bool(re.fullmatch(r'[a-fA-F0-9]{64}', tag or '')))
                    attempts.append((path, valid))
                    headers = {}
                    if not valid:
                        status = 403
                    elif path == second and attempts.count((second, True)) == 1:
                        origin.responses[path] = foreign
                        status = 412
                    else:
                        headers = {'x-ms-version-id': f'2026-12-13T13:00:0{len(attempts)}.0000000Z',
                                   'ETag': f'"reserve-{len(attempts)}"', 'x-ms-meta-cdse-upload': tag}
                        marker_path = path + '?versionid=' + quote(headers['x-ms-version-id'], safe='')
                        marker = (200, body, headers)
                        markers[path] = (marker_path, marker)
                        origin.responses[marker_path] = marker
                        origin.responses[path] = marker
                        if path == first:
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                        status = 201
                    handler.send_response(status)
                    for header, value in headers.items():
                        handler.send_header(header, value)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_put = reserve
                origin.responses[first] = missing
                origin.responses[second] = blobs[second]
                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [])
                origin.responses[first] = blobs[first]
                origin.responses[new_pins[0]] = (200, blobs[first][1], {**blobs[first][2], 'ETag': '"wrong"'})
                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [])
                origin.responses[new_pins[0]] = blobs[first]
                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [(first, True)])
                marker_path, marker = markers[first]
                origin.responses[first] = marker
                origin.responses[marker_path] = missing
                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [(first, True)])
                origin.responses[marker_path] = marker

                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [(first, True), (second, True)])
                self.assertEqual(origin.responses[second], foreign)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    receipts = db.execute('SELECT part,data_version,data_etag,marker_version '
                                          'FROM archive_azure_reservations WHERE operation=? ORDER BY part',
                                          (deletion,)).fetchall()
                self.assertEqual(receipts, [(1, blobs[first][2]['x-ms-version-id'], blobs[first][2]['ETag'],
                                              marker[2]['x-ms-version-id'])])
                run_upload('reserve', 503, operation_id=deletion)
                self.assertEqual(attempts, [(first, True), (second, True)])
                origin.responses[second] = blobs[second]
                run_upload('reserve', 202, operation_id=deletion)
                run_upload('reserve', 202, operation_id=deletion)
                self.assertEqual(attempts, [(first, True), (second, True), (second, True)])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    receipts = db.execute('SELECT part,data_version,data_etag,marker_version '
                                          'FROM archive_azure_reservations WHERE operation=? ORDER BY part',
                                          (deletion,)).fetchall()
                self.assertEqual(receipts, [
                    (i, blobs[path][2]['x-ms-version-id'], blobs[path][2]['ETag'],
                     markers[path][1][2]['x-ms-version-id']) for i, path in enumerate(new_paths, 1)
                ])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual([origin.responses[pin] for pin in new_pins], [blobs[path] for path in new_paths])
                self.assertEqual(published(), (1, expected_pins))
                self.assertEqual(published(replacement), (1, new_records))
                self.assertEqual(origin.deletes, [])

                start = len(origin.requests)
                directory = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    fcntl.flock(directory, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    run_upload('cleanup', 503, operation_id=deletion)
                finally:
                    os.close(directory)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.deletes, [])

                last_marker_path, last_marker = markers[second]
                origin.responses[last_marker_path] = missing
                run_upload('cleanup', 503, operation_id=deletion)
                self.assertEqual(origin.deletes, [])
                origin.responses[last_marker_path] = last_marker
                prior_versions = {path: origin.responses[path] for path in (first_pin, pin)}
                marker_versions = {path: value for path, (_, value) in markers.items()}
                marker_versions.update(markers.values())
                unrelated = first + '?versionid=unrelated-version'
                origin.responses[unrelated] = foreign
                data_versions = dict(zip(new_pins, (blobs[path] for path in new_paths)))
                deny_second = True

                def delete(handler):
                    path = handler.path
                    origin.deletes.append(path)
                    expected = data_versions.get(path)
                    if (not authorize(handler) or not expected or
                        handler.headers.get('If-Match') != expected[2]['ETag'] or
                        'x-ms-delete-snapshots' in handler.headers):
                        status = 412
                    elif path == new_pins[0]:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    elif deny_second:
                        status = 403
                    else:
                        origin.responses[path] = missing
                        status = 202
                    handler.send_response(status)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete
                run_upload('cleanup', 503, operation_id=deletion)
                self.assertEqual(origin.deletes, new_pins[:1])
                self.assertEqual(origin.responses[new_pins[1]], data_versions[new_pins[1]])

            with self.engine(**settings) as port:
                origin.responses[new_pins[0]] = (404, b'', {'x-ms-error-code': 'ContainerNotFound'})
                run_upload('cleanup', 503, operation_id=deletion)
                self.assertEqual(origin.deletes, new_pins[:1])
                origin.responses[new_pins[0]] = missing
                run_upload('cleanup', 503, operation_id=deletion)
                self.assertEqual(origin.deletes, new_pins)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))
                run_upload('stage', 409, operation_id=recreated)
                deny_second = False
                run_upload('cleanup', 204, operation_id=deletion)
                self.assertEqual(origin.deletes, new_pins + new_pins[1:])
                self.assertEqual([origin.responses[path] for path in new_pins], [missing, missing])
                for path, response in {**prior_versions, **marker_versions, unrelated: foreign}.items():
                    self.assertEqual(origin.responses[path], response)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (3,))
                    self.assertEqual(db.execute('SELECT length(sealed) FROM archive_write_parts WHERE operation=? '
                                                'ORDER BY part', (deletion,)).fetchall(), [(0,), (0,)])
                    self.assertEqual(db.execute('SELECT part,data_version,data_etag,marker_version FROM '
                                                'archive_azure_reservations WHERE operation=? ORDER BY part',
                                                (deletion,)).fetchall(), receipts)
                    self.assertEqual(db.execute('SELECT count(*) FROM archive_azure_delete_parts WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))
                start = len(origin.requests)
                run_upload('cleanup', 204, operation_id=deletion)
                run_upload('delete', 204, operation_id=deletion)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                origin.s3_put = put
                run_upload('stage', 202, operation_id=recreated)
                self.assertEqual(len(blobs), 6)
                run_upload('publish', 201, operation_id=recreated)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))

    def test_azure_cancellation_reserves_only_owned_staged_names(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('Azure cancellation and cleanup require HTTPS storage support')
        scope = ('EngineOrg', 'ArchiveStorage', 'azblob://cdsearchive/cold-blobs/protected/cold/')
        hostname = 'cdsearchive.blob.core.windows.net'
        certificate, key = self.cloud_certificate(hostname)
        manifest, token = self.root / 'scopes.tsv', self.root / 'token'
        self.write_scopes(token, ('fixture.Azure.Reservation',))
        self.write_scopes(manifest, (*scope, '', '', token, 'azure-managed'))
        created, replacement = 'a' * 32, 'b' * 32
        original, update = self.root / 'original', self.root / 'update'
        for path, data in ((original, PLAINTEXT), (update, PLAINTEXT * 500)):
            path.write_bytes(data)
            path.chmod(0o600)
        content = DOCUMENTS + '/azure-reserved/content'
        marker_prefix = b'CDSE-AZURE-RESERVATION-1\n'
        missing = (404, b'', {'x-ms-error-code': 'BlobNotFound'})

        def reservations():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                state, = db.execute('SELECT state FROM archive_writes WHERE operation=?', (replacement,)).fetchone()
                rows = db.execute('SELECT part,data_version,data_etag,marker_version FROM archive_azure_reservations '
                                  'WHERE operation=? ORDER BY part', (replacement,)).fetchall()
                return state, rows

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_AZURE_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_AZURE_CA=str(certificate))
            versions, attempts = {}, []
            staged_paths, late = [], {}
            lose_marker = True

            def exact(path, headers):
                return path + '?versionid=' + quote(headers['x-ms-version-id'], safe='')

            def install(path, data, tag):
                index = len(versions) + 1
                headers = {'x-ms-version-id': f'2026-12-12T12:00:{index:02}.0000000Z',
                           'ETag': f'"blob-{index}"', 'x-ms-meta-cdse-upload': tag}
                result = (200, data, headers)
                versions[exact(path, headers)] = result
                origin.responses[exact(path, headers)] = origin.responses[path] = result
                return headers

            def authorize(request):
                return (request.headers.get('Host') == hostname and
                        request.headers.get('Authorization') == 'Bearer fixture.Azure.Reservation' and
                        request.headers.get('x-ms-blob-type', 'BlockBlob') == 'BlockBlob')

            def put(handler, data):
                nonlocal lose_marker
                path = handler.path
                tag = handler.headers.get('x-ms-meta-cdse-upload')
                match = handler.headers.get('If-Match')
                absent = handler.headers.get('If-None-Match')
                marker = data.startswith(marker_prefix)
                headers = {}
                if not authorize(handler) or not tag:
                    status = 403
                elif not marker:
                    self.assertEqual(absent, '*')
                    staged_paths.append(path)
                    if len(staged_paths) == 3:
                        late[path] = (data, tag)
                        status = 503
                    else:
                        headers = install(path, data, tag)
                        status = 201
                else:
                    attempts.append((path, match, absent))
                    current = origin.responses.get(path, missing)
                    if match and not absent and match == current[2].get('ETag'):
                        _, rows = reservations()
                        self.assertIn((current[2]['x-ms-version-id'], match, None), [row[1:] for row in rows])
                        headers = install(path, data, tag)
                        if lose_marker:
                            lose_marker = False
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                        status = 201
                    elif absent == '*' and not match and current == missing:
                        if path in late:
                            install(path, *late.pop(path))
                            status = 412
                        else:
                            headers = install(path, data, tag)
                            status = 201
                    else:
                        status = 412
                handler.send_response(status)
                for header, value in headers.items():
                    handler.send_header(header, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run(command, op, status, *, source=None, replace=False, loopback=True):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_AZURE_'))}
                env.update(CDSE_DEBUG_TEST_AZURE_ORG_KEY=AUTH['orgKey'], CDSE_DEFAULT_ENC_ALG='aes-256-cbc')
                env.update(settings if loopback else {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest)})
                args = [SERVER, f'--{command}-azure-upload', self.data, *scope, 'azure-reserved', op]
                if source:
                    args.append(source)
                if replace:
                    args.append('replace')
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                label = {'stage': 'staging', 'publish': 'publication', 'cancel': 'reservation', 'cleanup': 'cleanup'}[command]
                self.assertIn(f'Azure {label} status {status}\n'.encode(), result.stdout, result.stderr.decode())
                self.assertEqual(result.returncode, int(status >= 300))

            origin.authenticate, origin.s3_put = authorize, put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', scope[2])
                run('cancel', replacement, 405, loopback=False)
                run('cancel', replacement, 404)
                run('cleanup', replacement, 404)
                run('stage', created, 202, source=original)
                run('publish', created, 201, source=original)
                run('cancel', created, 409)
                run('cleanup', created, 409)
                run('stage', replacement, 503, source=update, replace=True)
                run('cleanup', replacement, 409)
                published, first, second = staged_paths
                published_data = origin.responses[published]
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    name, = db.execute('SELECT name FROM archive_write_parts WHERE operation=? AND part=3',
                                       (replacement,)).fetchone()
                third = second.rsplit('/', 1)[0] + '/' + name
                first_data = origin.responses[first]
                first_version = exact(first, first_data[2])
                origin.responses[second] = origin.responses[third] = missing
                bad_pin = (200, first_data[1], {**first_data[2], 'ETag': '"wrong"'})
                origin.responses[first_version] = bad_pin
                run('cancel', replacement, 503)
                first_identity = (first_data[2]['x-ms-version-id'], first_data[2]['ETag'])
                self.assertEqual(reservations(), (2, [(1, *first_identity, None)]))
                self.assertEqual(attempts, [])
                run('publish', replacement, 409, source=update, replace=True)
                origin.responses[first_version] = first_data
                run('cancel', replacement, 503)
                self.assertEqual(attempts, [(first, first_identity[1], None)])
                self.assertEqual(reservations(), (2, [(1, *first_identity, None)]))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))

            with self.engine(**settings) as port:
                first_marker = next(value for value in versions.values() if value[1].startswith(marker_prefix))
                origin.responses[first] = first_marker
                origin.responses[second] = (200, b'foreign blob',
                                            {'x-ms-version-id': 'foreign', 'ETag': '"foreign"',
                                             'x-ms-meta-cdse-upload': 'f' * 64})
                run('cancel', replacement, 503)
                self.assertEqual(reservations(), (2, [(1, *first_identity, first_marker[2]['x-ms-version-id'])]))
                origin.responses[second] = (404, b'', {'x-ms-error-code': 'ContainerNotFound'})
                run('cancel', replacement, 503)
                self.assertEqual(len(attempts), 1)
                origin.responses[second] = missing
                run('cancel', replacement, 202)
                state, rows = reservations()
                self.assertEqual(state, 2)
                self.assertEqual([row[0] for row in rows], [1, 2, 3])
                self.assertEqual([row[3] for row in rows],
                                 [origin.responses[path][2]['x-ms-version-id'] for path in (first, second, third)])
                self.assertEqual(attempts, [(first, first_identity[1], None), (second, None, '*'),
                                            (second, rows[1][2], None), (third, None, '*')])
                self.assertTrue(rows[1][1] and rows[1][2])
                self.assertEqual(rows[2][1:3], (None, None))
                self.assertEqual(origin.responses[first_version], first_data)
                self.assertEqual(origin.responses[published], published_data)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                run('stage', replacement, 409, source=update, replace=True)
                marker_pin = exact(first, first_marker[2])
                origin.responses[marker_pin] = (200, first_marker[1], {**first_marker[2], 'ETag': '"wrong"'})
                run('cancel', replacement, 503)
                self.assertEqual(reservations(), (state, rows))
                origin.responses[marker_pin] = first_marker
                run('cancel', replacement, 202)
                self.assertEqual(reservations(), (state, rows))
                self.assertEqual(len(attempts), 4)
                self.assertEqual(origin.deletes, [])

                markers = {path: origin.responses[path] for path in (first, second, third)}
                marker_versions = {exact(path, entry[2]): entry for path, entry in markers.items()}
                second_version = second + '?versionid=' + quote(rows[1][1], safe='')
                unrelated = first + '?versionid=other-version'
                foreign_data = (200, b'unrelated version', {'x-ms-version-id': 'other-version', 'ETag': '"other"'})
                origin.responses[unrelated] = foreign_data
                delete_denied = True

                def delete(handler):
                    path = handler.path
                    origin.deletes.append(path)
                    expected = versions.get(path)
                    if (not authorize(handler) or path not in (first_version, second_version) or
                        not expected or handler.headers.get('If-Match') != expected[2]['ETag'] or
                        handler.headers.get('x-ms-delete-snapshots')):
                        status = 403
                    elif path == first_version:
                        # The delete takes effect, but its reply and the first confirmation are lost.
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    elif delete_denied:
                        status = 403
                    else:
                        origin.responses[path] = missing
                        status = 202
                    handler.send_response(status)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete
                start = len(origin.requests)
                run('cleanup', replacement, 405, loopback=False)
                self.write_scopes(manifest, (*scope, '', '', token, 'azure-managed'),
                                  (scope[0], 'OtherArchive', scope[2] + 'nested/', '', '', token, 'azure'))
                run('cleanup', replacement, 409)
                self.write_scopes(manifest, (*scope, '', '', token, 'azure-managed'))
                self.assertEqual(origin.requests[start:], [])
                last_marker = exact(third, markers[third][2])
                origin.responses[last_marker] = (200, markers[third][1], {**markers[third][2], 'ETag': '"wrong"'})
                run('cleanup', replacement, 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[last_marker] = markers[third]

                origin.responses[first_version] = bad_pin
                run('cleanup', replacement, 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[first_version] = first_data
                run('cleanup', replacement, 503)
                self.assertEqual(origin.deletes, [first_version])
                self.assertEqual(reservations(), (2, rows))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))

            with self.engine(**settings) as port:
                origin.responses[first_version] = (404, b'', {'x-ms-error-code': 'ContainerNotFound'})
                run('cleanup', replacement, 503)
                self.assertEqual(origin.deletes, [first_version])
                origin.responses[first_version] = missing
                run('cleanup', replacement, 503)
                self.assertEqual(origin.deletes, [first_version, second_version])
                self.assertEqual(reservations(), (2, rows))

                delete_denied = False
                run('cleanup', replacement, 204)
                self.assertEqual(origin.deletes, [first_version, second_version, second_version])
                self.assertEqual(reservations(), (3, rows))
                for path, expected in {**markers, **marker_versions, unrelated: foreign_data}.items():
                    self.assertEqual(origin.responses[path], expected)
                self.assertEqual(origin.responses[published], published_data)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT length(sealed) FROM archive_write_parts WHERE operation=? '
                                                'ORDER BY part', (replacement,)).fetchall(), [(0,), (0,), (0,)])
                start = len(origin.requests)
                run('cleanup', replacement, 204)
                run('cancel', replacement, 204)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(len(origin.deletes), 3)
                run('stage', 'c' * 32, 202, source=original, replace=True)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))

    def test_gcs_conditional_upload_staging(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('GCS staging requires HTTPS storage support')
        address = 'gs://example-cold-bucket/protected/cold/'
        hostname = 'example-cold-bucket.storage.googleapis.com'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        certificate, key = self.cloud_certificate(hostname)
        manifest, token_file, upload = (self.root / name for name in ('scopes.tsv', 'token', 'upload'))
        token = 'fixture.GCS.Stage'
        self.write_scopes(token_file, (token,))
        self.write_scopes(manifest, (*scope, '', '', token_file, 'gcs'))
        plaintext = PLAINTEXT * 300
        upload.write_bytes(plaintext)
        upload.chmod(0o600)
        operation, replacement, recreated = 'a' * 32, 'c' * 32, 'e' * 32
        content = DOCUMENTS + '/gcs-stage/content'
        updated = b'GCS replacement\0\xa1\n' * 300
        replacement_file = self.root / 'replacement'
        replacement_file.write_bytes(updated)
        replacement_file.chmod(0o600)

        def ledger(operation_id=operation):
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                return db.execute('SELECT p.name,p.sealed,r.digest,r.tag,r.generation,r.metageneration '
                                  'FROM archive_write_parts p JOIN archive_gcs_upload_receipts r '
                                  'USING(slot,operation,part) WHERE p.operation=? ORDER BY p.part',
                                  (operation_id,)).fetchall()

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_GCS_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_GCS_CA=str(certificate))
            objects, puts = {}, []

            def authorize(handler):
                return (handler.headers.get('Host') == hostname and
                        handler.headers.get('Authorization') == f'Bearer {token}' and
                        'x-ms-version' not in handler.headers and 'x-amz-date' not in handler.headers)

            def put(handler, body):
                path = handler.path
                name = path.rsplit('/', 1)[-1]
                staged = {row[0]: row[1:] for row in ledger() + ledger(replacement) + ledger(recreated)}.get(name)
                valid = (authorize(handler) and path == f'/protected/cold/{name}' and
                         handler.headers.get('x-goog-if-generation-match') == '0' and
                         bool(handler.headers.get('Date')) and 'If-None-Match' not in handler.headers and
                         staged is not None and staged[0] == body and
                         staged[1] == hashlib.sha256(body).hexdigest() and
                         staged[2] == handler.headers.get('x-goog-meta-cdse-upload') and
                         staged[3:] == (None, None))
                puts.append((path, valid))
                headers = {}
                if not valid:
                    status = 403
                elif path in objects:
                    status = 412
                else:
                    index = len(objects) + 1
                    generation = str(9223372036854775805 + index if index <= 2 else 3000 + index)
                    headers = {'x-goog-generation': generation, 'x-goog-metageneration': '1',
                               'x-goog-meta-cdse-upload': staged[2]}
                    objects[path] = (200, body, headers)
                    origin.responses[f'{path}?generation={generation}'] = objects[path]
                    if index == 2:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    origin.responses[path] = objects[path]
                    headers = {'x-goog-generation': generation}
                    status = 200
                handler.send_response(status)
                for header, value in headers.items():
                    handler.send_header(header, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run(expected, *, loopback=True, publish=False, operation_id=operation, source=upload, replace=False,
                    delete_action=None, scopes=manifest, sandbox=None, target=scope):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_GCS_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_GCS_ORG_KEY=AUTH['orgKey'])
                env.update(settings if loopback else {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest)})
                env['CDSE_HTTPS_STORAGE_SCOPES_FILE'] = str(scopes)
                if sandbox is not None:
                    env['CDSE_DEBUG_TEST_GCS_SANDBOX_SCOPE'] = sandbox
                command = f'--{delete_action}-gcs-delete' if delete_action else (
                    '--publish-gcs-upload' if publish else '--stage-gcs-upload')
                args = [SERVER, command, self.data, *target, 'gcs-stage', operation_id]
                if not delete_action:
                    args.append(source)
                    if replace:
                        args.append('replace')
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                if expected == 2:
                    self.assertIn(b'Invalid DEBUG GCS archive sandbox scope.', result.stderr)
                    self.assertEqual(result.returncode, 2)
                    return
                label = {'stage': 'delete intent', 'reserve': 'reservation', 'cleanup': 'cleanup'}.get(
                    delete_action, 'publication' if publish else 'staging')
                self.assertIn(f'GCS {label} status {expected}'.encode(), result.stdout.splitlines()[-3:])
                self.assertEqual(result.returncode, int(expected >= 300))

            def publication(operation_id=operation):
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    state, = db.execute('SELECT state FROM archive_writes WHERE operation=?', (operation_id,)).fetchone()
                    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_gcs_published_parts'").fetchone():
                        return state, []
                    return state, db.execute('SELECT name,generation,digest,metageneration '
                                             'FROM archive_gcs_published_parts WHERE operation=? ORDER BY part',
                                             (operation_id,)).fetchall()

            origin.authenticate, origin.s3_put = authorize, put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', address)
                run(405, loopback=False)
                run(2, loopback=False, sandbox=address)
                other_address = 'gs://example-cold-bucket/caumedse-acceptance/' + 'f' * 32 + '/'
                run(2, sandbox=other_address)
                run(405, loopback=False, sandbox=other_address)
                sandbox_scope = (*scope[:2], other_address)
                sandbox_manifest = self.root / 'sandbox-scopes.tsv'
                self.write_scopes(sandbox_manifest, (*sandbox_scope, '', '', token_file, 'gcs-managed'))
                self.storage(port, 'PUT', 'https-archive', other_address)
                # The matched scope can reach the local catalog without a GCS request.
                run(404, loopback=False, sandbox=other_address, target=sandbox_scope, scopes=sandbox_manifest,
                    delete_action='stage')
                self.storage(port, 'PUT', 'https-archive', address)
                self.assertEqual(self.archive_write(port, content, 'create', operation, plaintext), 405)
                overlapping = self.root / 'overlapping-stage-scopes.tsv'
                parent = address.removesuffix('cold/')
                self.write_scopes(overlapping, (*scope, '', '', token_file, 'gcs'),
                                  ('OtherOrg', 'OtherArchive', parent, '', '', token_file, 'gcs'))
                start = len(origin.requests)
                run(409, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(puts, [])
                run(503)
                first, second = list(objects)
                first_generation = objects[first][2]['x-goog-generation']
                self.assertEqual([row[4:] for row in ledger()], [(first_generation, '1'), (None, None)])
                self.assertEqual(puts, [(first, True), (second, True)])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)

            run(405, publish=True)
            run(405, operation_id=replacement, source=replacement_file, replace=True)
            self.write_scopes(manifest, (*scope, '', '', token_file, 'gcs-managed'))
            with self.engine(**settings) as port:
                token = 'fixture.GCS.Rotated'
                self.write_scopes(token_file, (token,))
                start = len(origin.requests)
                run(405, publish=True, loopback=False)
                run(409, publish=True, operation_id='b' * 32)
                self.assertEqual(origin.requests[start:], [])
                run(503, publish=True)
                self.assertEqual(publication(), (0, []))
                _, body, headers = objects[second]
                generation = headers['x-goog-generation']
                pin = f'{second}?generation={generation}'
                for changed in ({'x-goog-meta-cdse-upload': 'f' * 64}, {'x-goog-generation': '01'},
                                {'x-goog-metageneration': '9223372036854775808'}):
                    origin.responses[second] = (200, body, {**headers, **changed})
                    start = len(origin.requests)
                    run(503)
                    self.assertEqual(origin.requests[start:], [second])
                    self.assertEqual(ledger()[1][4:], (None, None))
                origin.responses[second] = objects[second]
                for response in ((200, body, {**headers, 'x-goog-generation': first_generation}),
                                 (200, body, {**headers, 'x-goog-metageneration': '2'}),
                                 (200, body, {k: v for k, v in headers.items() if k != 'x-goog-metageneration'}),
                                 (200, body, {**headers, 'X-Goog-Metageneration': '1'}),
                                 (200, b'bad sealed bytes', headers)):
                    origin.responses[pin] = response
                    start = len(origin.requests)
                    run(503)
                    self.assertEqual(origin.requests[start:], [second, pin])
                    self.assertEqual(ledger()[1][4:], (None, None))

                origin.responses[pin] = objects[second]
                run(202)
                receipts = ledger()
                self.assertEqual([row[4:] for row in receipts], [(first_generation, '1'), (generation, '1')])
                self.assertEqual([row[0] for row in receipts], [path.rsplit('/', 1)[-1] for path in objects])
                start, attempted = len(origin.requests), len(puts)
                run(202)
                upload.write_bytes(b'changed request')
                run(409)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(self.request(port, 'DELETE', content, operation=operation)[0], 405)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(len(puts), attempted)
                self.assertTrue(all(valid for _, valid in puts))
                self.assertEqual(origin.deletes, [])
                self.assertEqual(ledger(), receipts)

                run(409, publish=True)
                upload.write_bytes(plaintext)
                self.write_scopes(overlapping, (*scope, '', '', token_file, 'gcs-managed'),
                                  ('OtherOrg', 'OtherArchive', parent, '', '', token_file, 'gcs'))
                run(409, publish=True, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(publication(), (0, []))
                first_pin = f'{first}?generation={first_generation}'
                pins = [first_pin, pin]
                expected = [(name, part_generation, digest, meta)
                            for name, _, digest, _, part_generation, meta in receipts]
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    previous, = db.execute('SELECT previous FROM archive_writes WHERE operation=?',
                                           (operation,)).fetchone()
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', ('0' * 64, operation))
                start = len(origin.requests)
                run(409, publish=True)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (previous, operation))

                for table, field, invalid in (('archive_write_parts', 'mac', '0' * 64),
                                              ('archive_gcs_upload_receipts', 'metageneration', '01')):
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                        original, = db.execute(f'SELECT {field} FROM {table} WHERE operation=? AND part=2',
                                               (operation,)).fetchone()
                        db.execute(f'UPDATE {table} SET {field}=? WHERE operation=? AND part=2', (invalid, operation))
                    start = len(origin.requests)
                    run(503, publish=True)
                    self.assertEqual(origin.requests[start:], [first_pin])
                    self.assertEqual(publication(), (0, []))
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                        db.execute(f'UPDATE {table} SET {field}=? WHERE operation=? AND part=2', (original, operation))

                for response in ((404, b'', {}), (200, body, {**headers, 'x-goog-metageneration': '2'}),
                                 (200, body, {**headers, 'x-goog-meta-cdse-upload': 'f' * 64}),
                                 (200, b'bad sealed bytes', headers)):
                    origin.responses[pin] = response
                    start = len(origin.requests)
                    run(503, publish=True)
                    self.assertEqual(origin.requests[start:], pins)
                    self.assertEqual(publication(), (0, []))
                    self.assertEqual(self.request(port, 'GET', content)[0], 404)
                origin.responses[pin] = objects[second]

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute("CREATE TRIGGER refuse_publication BEFORE INSERT ON documents "
                               "BEGIN SELECT RAISE(ABORT,'fixture catalog failure'); END")
                run(503, publish=True)
                self.assertEqual(publication(), (0, []))
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(ledger(), receipts)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('DROP TRIGGER refuse_publication')

                reading, resume = threading.Event(), threading.Event()
                start = len(origin.requests)

                def pause_second_read():
                    if len(origin.requests) == start + 2:
                        reading.set()
                        resume.wait(10)

                origin.observe = pause_second_read
                with ThreadPoolExecutor(max_workers=1) as executor:
                    publisher = executor.submit(run, 201, publish=True)
                    try:
                        self.assertTrue(reading.wait(10), 'publication did not reach the second pinned generation')
                        self.assertEqual(publication(), (0, []))
                        self.assertEqual(self.request(port, 'GET', content)[0], 404)
                    finally:
                        resume.set()
                        origin.observe = None
                    publisher.result(timeout=15)
                self.assertEqual(origin.requests[start:], pins)
                self.assertEqual(publication(), (1, expected))

            with self.engine(**settings) as port:
                origin.responses[second] = (200, b'new current object', {'x-goog-generation': '123'})
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(origin.requests[start:], pins * 2)
                origin.responses[pin] = (200, body, {**headers, 'x-goog-metageneration': '2'})
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                origin.responses[pin] = objects[second]
                start = len(origin.requests)
                run(201, publish=True)
                upload.write_bytes(b'changed request')
                run(409, publish=True)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(publication(), (1, expected))
                self.assertEqual(len(puts), attempted)
                self.assertEqual(origin.deletes, [])

                self.assertEqual(self.archive_write(port, content, 'replace', replacement, updated), 405)
                replace_args = dict(operation_id=replacement, source=replacement_file, replace=True)
                run(405, loopback=False, **replace_args)
                run(202, **replace_args)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                self.assertEqual(publication(replacement), (0, []))
                replacement_paths = list(objects)[2:]
                self.assertEqual(len(replacement_paths), 2)
                new_pins = [f'{path}?generation={objects[path][2]["x-goog-generation"]}' for path in replacement_paths]
                new_records = [(name, part_generation, digest, metadata)
                               for name, _, digest, _, part_generation, metadata in ledger(replacement)]

                start = len(origin.requests)
                run(409, publish=True, operation_id=replacement, source=replacement_file)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    absent, = db.execute('SELECT previous FROM archive_writes WHERE operation=?', (operation,)).fetchone()
                    previous, = db.execute('SELECT previous FROM archive_writes WHERE operation=?',
                                           (replacement,)).fetchone()
                    self.assertNotEqual(previous, absent)
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (absent, replacement))
                run(409, publish=True, **replace_args)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(publication(replacement), (0, []))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (previous, replacement))

                last_pin = new_pins[-1]
                good = origin.responses[last_pin]
                origin.responses[last_pin] = (200, good[1], {**good[2], 'x-goog-metageneration': '2'})
                start = len(origin.requests)
                run(503, publish=True, **replace_args)
                self.assertEqual(origin.requests[start:], new_pins)
                self.assertEqual(publication(), (1, expected))
                self.assertEqual(publication(replacement), (0, []))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                origin.responses[last_pin] = good

                reading, resume = threading.Event(), threading.Event()

                def pause_old_reader():
                    if not reading.is_set():
                        reading.set()
                        resume.wait(10)

                origin.observe = pause_old_reader
                with ThreadPoolExecutor(max_workers=1) as executor:
                    reader = executor.submit(self.request, port, 'GET', content)
                    try:
                        self.assertTrue(reading.wait(10), 'reader did not reach the original generation')
                        run(200, publish=True, **replace_args)
                        self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                    finally:
                        resume.set()
                        origin.observe = None
                    self.assertEqual(reader.result(timeout=12)[::2], (200, plaintext))
                self.assertEqual(publication(), (1, expected))
                self.assertEqual(publication(replacement), (1, new_records))

            with self.engine(**settings) as port:
                start = len(origin.requests)
                run(200, publish=True, **replace_args)
                run(409, publish=True, **{**replace_args, 'source': upload})
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(origin.requests[start:], new_pins * 2)
                self.assertEqual(len(puts), attempted + len(replacement_paths))
                self.assertEqual(origin.deletes, [])

                deletion = 'd' * 32
                delete_args = dict(delete_action='stage', operation_id=deletion)
                start = len(origin.requests)
                run(405, loopback=False, **delete_args)
                read_only = self.root / 'read-only-scopes'
                self.write_scopes(read_only, (*scope, '', '', token_file, 'gcs'))
                run(405, scopes=read_only, **delete_args)
                overlap = self.root / 'overlapping-scopes'
                self.write_scopes(overlap, (*scope, '', '', token_file, 'gcs-managed'),
                                  (scope[0], 'OtherArchive', address + 'nested/', '', '', token_file, 'gcs'))
                run(409, scopes=overlap, **delete_args)
                run(409, delete_action='stage', operation_id=replacement)
                self.assertEqual(origin.requests[start:], [])

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    # Copy a row with a different protected type and the same part reference.
                    columns = [column[1] for column in db.execute('PRAGMA table_info(documents)')]
                    values = ['NULL' if name == 'id' else 'columnId' if name == 'type' else name for name in columns]
                    alias = db.execute(f'INSERT INTO documents SELECT {",".join(values)} '
                                       'FROM documents ORDER BY id LIMIT 1').lastrowid
                run(503, **delete_args)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('DELETE FROM documents WHERE id=?', (alias,))

                last_pin = new_pins[-1]
                good = origin.responses[last_pin]
                for invalid in ((200, good[1], {**good[2], 'x-goog-metageneration': '2'}),
                                (200, good[1], {**good[2], 'x-goog-meta-cdse-upload': 'f' * 64}),
                                (200, b'bad sealed bytes', good[2])):
                    origin.responses[last_pin] = invalid
                    start = len(origin.requests)
                    run(503, **delete_args)
                    self.assertEqual(origin.requests[start:], new_pins)
                    origin.responses[last_pin] = good
                    self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute("CREATE TRIGGER refuse_removal BEFORE DELETE ON documents "
                               "BEGIN SELECT RAISE(ABORT,'fixture catalog failure'); END")
                run(503, **delete_args)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    self.assertIsNone(db.execute('SELECT 1 FROM archive_writes WHERE operation=?', (deletion,)).fetchone())
                    self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master "
                                                 "WHERE name='archive_gcs_delete_parts'").fetchone())
                    db.execute('DROP TRIGGER refuse_removal')
                    published_row = db.execute('SELECT * FROM documents ORDER BY id LIMIT 1').fetchone()

                reading, resume = threading.Event(), threading.Event()

                def pause_reader_for_deletion():
                    if not reading.is_set():
                        reading.set()
                        resume.wait(10)

                origin.observe = pause_reader_for_deletion
                with ThreadPoolExecutor(max_workers=1) as executor:
                    reader = executor.submit(self.request, port, 'GET', content)
                    try:
                        self.assertTrue(reading.wait(10), 'reader did not reach the current pinned generation')
                        run(202, **delete_args)
                        directory = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            os.close(directory)
                        self.assertEqual(self.request(port, 'GET', content)[0], 404)
                        self.assertEqual(self.request(port, 'HEAD', content)[0], 404)
                    finally:
                        resume.set()
                        origin.observe = None
                    self.assertEqual(reader.result(timeout=12)[::2], (200, updated))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))
                    retired = db.execute(
                        'SELECT p.name,d.source_operation,d.generation,d.metageneration,d.digest,d.tag,p.sealed '
                        'FROM archive_gcs_delete_parts d JOIN archive_write_parts p USING(slot,operation,part) '
                        'WHERE d.operation=? ORDER BY part', (deletion,)).fetchall()
                self.assertEqual(retired, [
                    (path.rsplit('/', 1)[-1], replacement, headers['x-goog-generation'],
                     headers['x-goog-metageneration'], hashlib.sha256(body).hexdigest(),
                     headers['x-goog-meta-cdse-upload'], body)
                    for path, (_, body, headers) in ((path, objects[path]) for path in replacement_paths)
                ])
                self.assertEqual(publication(), (1, expected))
                self.assertEqual(publication(replacement), (1, new_records))
                self.assertEqual(origin.deletes, [])

            with self.engine(**settings) as port:
                start = len(origin.requests)
                run(202, **delete_args)
                run(404, delete_action='stage', operation_id='e' * 32)
                run(409, operation_id='e' * 32)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(len(puts), attempted + len(replacement_paths))
                self.assertEqual(origin.deletes, [])

                reserve_args = dict(delete_action='reserve', operation_id=deletion)
                run(405, loopback=False, **reserve_args)
                run(405, scopes=read_only, **reserve_args)
                run(409, scopes=overlap, **reserve_args)
                run(409, delete_action='reserve', operation_id=replacement)
                run(404, delete_action='reserve', operation_id='e' * 32)
                cleanup_args = dict(delete_action='cleanup', operation_id=deletion)
                run(405, loopback=False, **cleanup_args)
                run(405, scopes=read_only, **cleanup_args)
                run(409, scopes=overlap, **cleanup_args)
                run(409, delete_action='cleanup', operation_id=replacement)
                run(404, delete_action='cleanup', operation_id=recreated)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    placeholders = ','.join('?' for _ in published_row)
                    db.execute(f'INSERT INTO documents VALUES ({placeholders})', published_row)
                run(503, **reserve_args)
                run(503, **cleanup_args)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('DELETE FROM documents WHERE id=?', (published_row[0],))
                    db.execute('UPDATE archive_gcs_delete_parts SET digest=? WHERE operation=? AND part=1',
                               ('0' * 64, deletion))
                run(503, **reserve_args)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_gcs_delete_parts SET digest=? WHERE operation=? AND part=1',
                               (retired[0][4], deletion))

                first, second = replacement_paths
                attempts, markers = [], {}
                missing = (404, b'<Error><Code>NoSuchKey</Code></Error>', {})
                status, body, headers = objects[second]
                changed = (status, body, {**headers, 'x-goog-metageneration': '2'})

                def reserve(handler, body):
                    path = handler.path
                    expected = objects[path][2]
                    tag = handler.headers.get('x-goog-meta-cdse-upload') or ''
                    valid = (authorize(handler) and bool(handler.headers.get('Date')) and
                             handler.headers.get('x-goog-if-generation-match') == expected['x-goog-generation'] and
                             handler.headers.get('x-goog-if-metageneration-match') == expected['x-goog-metageneration'] and
                             bool(re.fullmatch(r'[a-fA-F0-9]{64}', tag)) and
                             body == f'CDSE-GCS-RESERVATION-1\n{tag}\n'.encode())
                    attempts.append((path, valid))
                    headers = {}
                    if not valid:
                        status = 403
                    elif path == second and attempts.count((second, True)) == 1:
                        origin.responses[path] = changed
                        status = 412
                    else:
                        generation = str(6000 + len(attempts))
                        headers = {'x-goog-generation': generation, 'x-goog-metageneration': '1',
                                   'x-goog-meta-cdse-upload': tag}
                        pinned = f'{path}?generation={generation}'
                        marker = (200, body, headers)
                        markers[path] = (pinned, marker)
                        origin.responses[pinned] = origin.responses[path] = marker
                        if path == first:
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                        status = 200
                    handler.send_response(status)
                    for header, value in headers.items():
                        handler.send_header(header, value)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                def reservations():
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                        return db.execute('SELECT part,data_generation,data_metageneration,marker_generation,'
                                          'marker_metageneration FROM archive_gcs_reservations '
                                          'WHERE operation=? ORDER BY part', (deletion,)).fetchall()

                origin.s3_put = reserve
                origin.responses[first] = missing
                run(503, **reserve_args)
                self.assertEqual(attempts, [])
                origin.responses[first] = objects[first]
                origin.responses[new_pins[0]] = missing
                run(503, **reserve_args)
                self.assertEqual(attempts, [])
                origin.responses[new_pins[0]] = objects[first]
                run(503, **reserve_args)
                self.assertEqual(attempts, [(first, True)])
                marker_path, marker = markers[first]
                origin.responses[first] = marker
                origin.responses[marker_path] = missing
                run(503, **reserve_args)
                self.assertEqual(attempts, [(first, True)])
                origin.responses[marker_path] = marker

                run(503, **reserve_args)
                self.assertEqual(attempts, [(first, True), (second, True)])
                self.assertEqual(origin.responses[second], changed)
                self.assertEqual(reservations(), [
                    (1, objects[first][2]['x-goog-generation'], '1', marker[2]['x-goog-generation'], '1'),
                ])
                run(503, **reserve_args)
                self.assertEqual(len(attempts), 2)
                origin.responses[second] = objects[second]
                run(202, **reserve_args)
                run(202, **reserve_args)
                self.assertEqual(attempts, [(first, True), (second, True), (second, True)])
                self.assertEqual(reservations(), [
                    (i, objects[path][2]['x-goog-generation'], '1', markers[path][1][2]['x-goog-generation'], '1')
                    for i, path in enumerate(replacement_paths, 1)
                ])
                self.assertEqual([origin.responses[pinned] for pinned in new_pins],
                                 [objects[path] for path in replacement_paths])
                self.assertEqual(publication(), (1, expected))
                self.assertEqual(publication(replacement), (1, new_records))
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(origin.deletes, [])

                start = len(origin.requests)
                directory = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    fcntl.flock(directory, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    run(503, **cleanup_args)
                finally:
                    os.close(directory)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.deletes, [])

                last_marker_path, last_marker = markers[second]
                origin.responses[last_marker_path] = missing
                run(503, **cleanup_args)
                self.assertEqual(origin.deletes, [])
                origin.responses[last_marker_path] = last_marker
                preserved = {path: origin.responses[path] for path in pins}
                for path, (pinned, marker) in markers.items():
                    preserved[path] = preserved[pinned] = marker
                unrelated = f'{first}?generation=9000'
                origin.responses[unrelated] = preserved[unrelated] = (200, b'unrelated generation', {})
                data_versions = dict(zip(new_pins, (objects[path] for path in replacement_paths)))
                deny_second = True

                def delete(handler):
                    path = handler.path
                    origin.deletes.append(path)
                    expected = data_versions.get(path)
                    if (not authorize(handler) or not expected or not handler.headers.get('Date') or
                        handler.headers.get('Content-Length') != '0' or
                        handler.headers.get('x-goog-if-generation-match') != expected[2]['x-goog-generation'] or
                        handler.headers.get('x-goog-if-metageneration-match') != expected[2]['x-goog-metageneration']):
                        status = 403
                    elif path == new_pins[0]:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    elif deny_second:
                        status = 412
                    else:
                        origin.responses[path] = missing
                        status = 204
                    handler.send_response(status)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete
                run(503, **cleanup_args)
                self.assertEqual(origin.deletes, new_pins[:1])
                self.assertEqual(origin.responses[new_pins[1]], data_versions[new_pins[1]])
                saved_receipts = reservations()

            with self.engine(**settings) as port:
                origin.responses[new_pins[0]] = (404, b'<Error><Code>NoSuchBucket</Code></Error>', {})
                run(503, **cleanup_args)
                self.assertEqual(origin.deletes, new_pins[:1])
                origin.responses[new_pins[0]] = missing
                run(503, **cleanup_args)
                self.assertEqual(origin.deletes, new_pins)
                run(409, operation_id=recreated)
                deny_second = False
                run(204, **cleanup_args)
                self.assertEqual(origin.deletes, new_pins + new_pins[1:])
                self.assertEqual([origin.responses[path] for path in new_pins], [missing, missing])
                self.assertEqual({path: origin.responses[path] for path in preserved}, preserved)
                self.assertEqual(reservations(), saved_receipts)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (3,))
                    self.assertEqual(db.execute('SELECT length(sealed) FROM archive_write_parts WHERE operation=? '
                                                'ORDER BY part', (deletion,)).fetchall(), [(0,), (0,)])
                start = len(origin.requests)
                run(204, **cleanup_args)
                run(204, **delete_args)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(origin.requests[start:], [])
                origin.s3_put = put
                run(202, operation_id=recreated, source=replacement_file)
                run(201, publish=True, operation_id=recreated, source=replacement_file)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))

    def test_gcs_cancellation_reserves_staged_names(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('GCS cancellation requires HTTPS storage support')
        scope = ('EngineOrg', 'ArchiveStorage', 'gs://example-cold-bucket/protected/cold/')
        hostname = 'example-cold-bucket.storage.googleapis.com'
        certificate, key = self.cloud_certificate(hostname)
        manifest, token_file, original, replacement = (self.root / name for name in ('scopes', 'token', 'old', 'new'))
        self.write_scopes(token_file, ('fixture.GCS.Cancel',))
        self.write_scopes(manifest, (*scope, '', '', token_file, 'gcs-managed'))
        for path, data in ((original, PLAINTEXT), (replacement, PLAINTEXT * 500)):
            path.write_bytes(data)
            path.chmod(0o600)
        created, cancelled = 'a' * 32, 'b' * 32
        content = DOCUMENTS + '/gcs-cancel/content'
        missing = (404, b'<Error><Code>NoSuchKey</Code></Error>', {})
        marker_prefix = b'CDSE-GCS-RESERVATION-1\n'

        def reservations():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                return db.execute('SELECT part,data_generation,data_metageneration,marker_generation,marker_metageneration '
                                  'FROM archive_gcs_reservations WHERE operation=? ORDER BY part', (cancelled,)).fetchall()

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_GCS_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_GCS_CA=str(certificate))
            names, attempts, markers = [], [], {}
            late = None
            sequence = 4000

            def authorize(handler):
                return (handler.headers.get('Host') == hostname and
                        handler.headers.get('Authorization') == 'Bearer fixture.GCS.Cancel')

            def install(path, data, tag):
                nonlocal sequence
                sequence += 1
                headers = {'x-goog-generation': str(sequence), 'x-goog-metageneration': '1',
                           'x-goog-meta-cdse-upload': tag, 'ETag': f'"{sequence}"'}
                origin.responses[path] = origin.responses[f'{path}?generation={sequence}'] = (200, data, headers)
                return headers

            def put(handler, data):
                nonlocal late
                path = handler.path
                generation = handler.headers.get('x-goog-if-generation-match')
                meta = handler.headers.get('x-goog-if-metageneration-match')
                tag = handler.headers.get('x-goog-meta-cdse-upload', '')
                headers = {}
                if not authorize(handler) or not re.fullmatch(r'[0-9a-fA-F]{64}', tag):
                    status = 403
                elif not data.startswith(marker_prefix):
                    self.assertEqual((generation, meta), ('0', None))
                    names.append(path)
                    if len(names) == 3:
                        late = (data, tag)
                        status = 503
                    else:
                        headers = install(path, data, tag)
                        status = 200
                else:
                    attempts.append((path, generation, meta))
                    self.assertEqual(data, marker_prefix + tag.encode() + b'\n')
                    current = origin.responses.get(path, missing)
                    if generation == '0' and meta is None and current == missing:
                        if late:
                            install(path, *late)
                            late = None
                            status = 412
                        else:
                            headers = markers[path] = install(path, data, tag)
                            status = 200
                    elif (generation, meta) == (current[2].get('x-goog-generation'),
                                                 current[2].get('x-goog-metageneration')) and generation and meta:
                        self.assertIn((generation, meta, None, None), [row[1:] for row in reservations()])
                        headers = markers[path] = install(path, data, tag)
                        if path == names[1]:
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                        status = 200
                    else:
                        status = 412
                handler.send_response(status)
                for header, value in headers.items():
                    handler.send_header(header, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run(action, operation, status, *, source=None, replace=False, loopback=True, scopes=manifest):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_GCS_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_GCS_ORG_KEY=AUTH['orgKey'])
                env.update(settings if loopback else {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest)})
                env['CDSE_HTTPS_STORAGE_SCOPES_FILE'] = str(scopes)
                args = [SERVER, f'--{action}-gcs-upload', self.data, *scope, 'gcs-cancel', operation]
                if source:
                    args.append(source)
                if replace:
                    args.append('replace')
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                label = {'stage': 'staging', 'publish': 'publication', 'cancel': 'reservation', 'cleanup': 'cleanup'}[action]
                self.assertIn(f'GCS {label} status {status}'.encode(), result.stdout.splitlines()[-3:])
                self.assertEqual(result.returncode, int(status >= 300))

            origin.authenticate, origin.s3_put = authorize, put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', scope[2])
                run('cancel', cancelled, 405, loopback=False)
                run('cancel', cancelled, 404)
                run('cleanup', cancelled, 405, loopback=False)
                run('cleanup', cancelled, 404)
                run('stage', created, 202, source=original)
                run('publish', created, 201, source=original)
                run('cancel', created, 409)
                run('cleanup', created, 409)
                run('stage', cancelled, 503, source=replacement, replace=True)
                published, first, second = names
                run('cleanup', cancelled, 409)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    third_name, = db.execute('SELECT name FROM archive_write_parts WHERE operation=? AND part=3',
                                             (cancelled,)).fetchone()
                third = f'/protected/cold/{third_name}'
                original_data, first_data = origin.responses[published], origin.responses[first]
                run('cancel', cancelled, 503)
                first_generation = first_data[2]['x-goog-generation']
                self.assertEqual(attempts, [(first, first_generation, '1')])
                self.assertEqual(reservations(), [(1, first_generation, '1', None, None)])
                run('cleanup', cancelled, 503)
                self.assertEqual(origin.deletes, [])
                run('stage', cancelled, 409, source=replacement, replace=True)
                run('publish', cancelled, 409, source=replacement, replace=True)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))

            with self.engine(**settings) as port:
                first_marker = markers[first]['x-goog-generation']
                origin.responses[first] = origin.responses[f'{first}?generation={first_marker}']
                origin.responses[second] = (404, b'<Error><Code>NoSuchBucket</Code></Error>', {})
                run('cancel', cancelled, 503)
                self.assertEqual(len(attempts), 1)
                self.assertEqual(reservations(), [(1, first_generation, '1', first_marker, '1')])
                origin.responses[second] = missing
                origin.responses[third] = missing
                run('cancel', cancelled, 202)
                second_generation = str(int(markers[second]['x-goog-generation']) - 1)
                self.assertEqual(attempts[1:], [(second, '0', None), (second, second_generation, '1'), (third, '0', None)])
                self.assertEqual(reservations(), [
                    (1, first_generation, '1', first_marker, '1'),
                    (2, second_generation, '1', markers[second]['x-goog-generation'], '1'),
                    (3, None, None, markers[third]['x-goog-generation'], '1'),
                ])
                run('cancel', cancelled, 202)
                _, body, headers = origin.responses[first]
                origin.responses[first] = (200, body, {**headers, 'x-goog-metageneration': '2'})
                run('cancel', cancelled, 503)
                self.assertEqual(len(attempts), 4)
                self.assertEqual(origin.responses[f'{first}?generation={first_generation}'], first_data)
                self.assertEqual(origin.responses[published], original_data)
                self.assertEqual(origin.deletes, [])
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))

                origin.responses[first] = origin.responses[f'{first}?generation={first_marker}']
                data_pins = [f'{first}?generation={first_generation}', f'{second}?generation={second_generation}']
                data = {path: origin.responses[path] for path in data_pins}
                marker_pins = {path: f'{path}?generation={headers["x-goog-generation"]}'
                               for path, headers in markers.items()}
                current_markers = {path: origin.responses[path] for path in markers}
                unrelated = f'{first}?generation=9000'
                origin.responses[unrelated] = (200, b'unrelated generation', {'x-goog-generation': '9000'})
                foreign = origin.responses[unrelated]
                deny_second = True

                def delete(handler):
                    path = handler.path
                    origin.deletes.append(path)
                    headers = data[path][2] if path in data else {}
                    if (not authorize(handler) or path not in data or not handler.headers.get('Date') or
                        handler.headers.get('Content-Length') != '0' or
                        handler.headers.get('x-goog-if-generation-match') != headers['x-goog-generation'] or
                        handler.headers.get('x-goog-if-metageneration-match') != headers['x-goog-metageneration']):
                        status = 403
                    elif path == data_pins[0]:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    elif deny_second:
                        status = 412
                    else:
                        origin.responses[path] = missing
                        status = 204
                    handler.send_response(status)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete
                overlap = self.root / 'overlap'
                self.write_scopes(overlap, (*scope, '', '', token_file, 'gcs-managed'),
                                  (scope[0], 'OtherArchive', scope[2] + 'nested/', '', '', token_file, 'gcs'))
                start = len(origin.requests)
                run('cleanup', cancelled, 409, scopes=overlap)
                self.assertEqual(origin.requests[start:], [])
                origin.responses[marker_pins[third]] = missing
                run('cleanup', cancelled, 503)
                origin.responses[marker_pins[third]] = current_markers[third]
                status, body, headers = data[data_pins[0]]
                origin.responses[data_pins[0]] = (status, body, {**headers, 'x-goog-metageneration': '2'})
                run('cleanup', cancelled, 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[data_pins[0]] = data[data_pins[0]]
                run('cleanup', cancelled, 503)
                self.assertEqual(origin.deletes, data_pins[:1])
                receipts = reservations()

            with self.engine(**settings) as port:
                origin.responses[data_pins[0]] = (404, b'<Error><Code>NoSuchBucket</Code></Error>', {})
                run('cleanup', cancelled, 503)
                self.assertEqual(origin.deletes, data_pins[:1])
                origin.responses[data_pins[0]] = missing
                run('cleanup', cancelled, 503)
                self.assertEqual(origin.deletes, data_pins)
                self.assertEqual(reservations(), receipts)
                run('stage', 'c' * 32, 409, source=original, replace=True)
                deny_second = False
                run('cleanup', cancelled, 204)
                self.assertEqual(origin.deletes, data_pins + data_pins[1:])
                self.assertEqual([origin.responses[path] for path in data_pins], [missing, missing])
                self.assertEqual(reservations(), receipts)
                for path, marker in current_markers.items():
                    self.assertEqual(origin.responses[path], marker)
                    self.assertEqual(origin.responses[marker_pins[path]], marker)
                self.assertEqual(origin.responses[unrelated], foreign)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (cancelled,)).fetchone(), (3,))
                    self.assertEqual(db.execute('SELECT length(sealed) FROM archive_write_parts WHERE operation=? '
                                                'ORDER BY part', (cancelled,)).fetchall(), [(0,), (0,), (0,)])
                start = len(origin.requests)
                run('cleanup', cancelled, 204)
                run('cancel', cancelled, 204)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                run('stage', 'c' * 32, 202, source=original, replace=True)

    def test_gcs_generation_pinned_reads(self):
        self.check_pinned_bearer_archive(
            'gcs', 'gs://example-cold-bucket/protected/cold/', 'example-cold-bucket.storage.googleapis.com',
            '/protected/cold/', 'generation', 'x-goog-generation', '9223372036854775806', '9223372036854775807',
            invalid_versions=('0', '01', '-1', '1e3', '9223372036854775808'),
        )

    def check_pinned_bearer_archive(self, provider, address, hostname, prefix, parameter, version_header, version,
                                    newer, invalid_versions=()):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        scope = ('EngineOrg', 'ArchiveStorage', address)
        receipt_header = (f'{provider.upper()}-RECEIPTS-1', *scope)
        certificate, key = self.cloud_certificate(hostname)
        token_file, manifest, receipt = (self.root / name for name in ('token', 'scopes.tsv', 'receipt.tsv'))
        self.write_scopes(token_file, ('fixture.Cloud.Token',))
        self.write_scopes(manifest, (*scope, '', '', token_file, provider + '-pinned', receipt))
        with self.engine() as port:
            content, object_path, sealed = self.archive_document(port, STORAGE, self.local, address, PLAINTEXT)
        name = object_path.rsplit('/', 1)[-1]
        path = prefix + name
        pinned = path + '?' + parameter + '=' + quote(version, safe='')
        digest = hashlib.sha256(sealed).hexdigest()
        self.write_scopes(receipt, receipt_header, (name, version, digest))

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            def authorize(request):
                headers = request.headers
                if (headers.get('Host') != hostname or headers.get('Authorization') != 'Bearer fixture.Cloud.Token'
                        or 'x-amz-date' in headers):
                    return False
                if provider == 'gcs':
                    return 'x-ms-version' not in headers and 'x-ms-date' not in headers
                return headers.get('x-ms-version') == '2023-11-03' and bool(headers.get('x-ms-date'))

            origin.authenticate = authorize
            env_prefix = f'CDSE_DEBUG_TEST_{provider.upper()}'
            settings = {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest), f'{env_prefix}_PORT': str(origin.server_port),
                        f'{env_prefix}_CA': str(certificate)}
            correct = (200, sealed, {version_header: version})
            origin.responses[path] = correct
            origin.responses[pinned] = correct
            with self.engine(**settings) as port:
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                origin.responses[path] = (200, b'replaced', {version_header: newer})
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.archive_write(port, content, 'create', '1' * 32, PLAINTEXT), 405)
                self.assertEqual(self.request(port, 'DELETE', content, operation='2' * 32)[0], 405)
                failures = (
                    (200, sealed, {version_header: newer}),
                    (200, sealed, {}),
                    (200, sealed, {version_header: version, version_header.upper(): version}),
                    (200, b'wrong sealed bytes', {version_header: version}),
                    (404, b'', {}),
                )
                for response in failures:
                    origin.responses[pinned] = response
                    status, _, body = self.request(port, 'GET', content)
                    self.assertEqual(status, 503)
                    self.assertNotIn(PLAINTEXT, body)
                self.assertEqual(origin.requests, [pinned] * (3 + len(failures)))
            origin.responses[pinned] = correct

            # A valid version and intact ciphertext still require the provisioned digest.
            self.write_scopes(receipt, receipt_header, (name, version, '0' * 64))
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'HEAD', content)[0], 503)
            self.assertEqual(origin.requests[-1], pinned)
            changed = sealed[:-1] + bytes([sealed[-1] ^ 1])
            self.write_scopes(receipt, receipt_header,
                              (name, version, hashlib.sha256(changed).hexdigest()))
            origin.responses[pinned] = (200, changed, correct[2])
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
            origin.responses[pinned] = correct
            start = len(origin.requests)
            for header, parts in (
                ((*receipt_header[:-1], address + 'other/'), ((name, version, digest),)),
                (receipt_header, ((name, version),)),
                (receipt_header, ((name + 'a', version, digest),)),
                *((receipt_header, ((name, invalid, digest),)) for invalid in invalid_versions),
            ):
                self.write_scopes(receipt, header, *parts)
                with self.engine(**settings) as port:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
            self.assertEqual(origin.requests[start:], [])
            self.write_scopes(receipt, receipt_header, (name, version, digest))
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
            self.assertEqual(origin.requests[start:], [pinned])
            self.assertEqual((origin.puts, origin.deletes), ([], []))

    def check_bearer_archive(self, provider, address, hostname, object_prefix, wrong_scopes):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        certificate, key = self.cloud_certificate(hostname)
        token = 'fixture.Cloud.TokenOne'
        manifest = self.root / 'scopes.tsv'
        token_file = self.root / 'cloud-token'
        self.write_scopes(token_file, (token,))
        self.write_scopes(manifest, ('EngineOrg', 'ArchiveStorage', address, '', '', token_file, provider))

        def authorize(request):
            headers = request.headers
            if headers.get('Host') != hostname or headers.get('Authorization') != f'Bearer {token}':
                return False
            if provider == 'gcs':
                return 'x-ms-version' not in headers and 'x-ms-date' not in headers
            return (headers.get('x-ms-version') == '2023-11-03' and
                    bool(re.fullmatch(r'[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT',
                                      headers.get('x-ms-date', ''))))

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            origin.authenticate = authorize
            env_prefix = f'CDSE_DEBUG_TEST_{provider.upper()}'
            settings = {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest), f'{env_prefix}_PORT': str(origin.server_port),
                        f'{env_prefix}_CA': str(certificate)}
            with self.engine(**settings) as port:
                content, object_path, sealed = self.archive_document(port, STORAGE, self.local, address, PLAINTEXT)
                path = object_prefix + object_path.rsplit('/', 1)[-1]
                origin.responses[path] = (200, sealed, {})
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.archive_write(port, content, 'create', '1' * 32, PLAINTEXT), 405)
                self.assertEqual(self.request(port, 'DELETE', content, operation='2' * 32)[0], 405)
                for wrong in (*wrong_scopes, address + 'other/'):
                    self.storage(port, 'PUT', 'https-archive', wrong)
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.assertEqual(origin.requests, [path, path])
                self.storage(port, 'PUT', 'https-archive', address)

                token = 'fixture.Cloud.TokenTwo'
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                replacement = self.root / 'cloud-token.new'
                self.write_scopes(replacement, (token,))
                replacement.replace(token_file)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                origin.responses[path] = (302, b'', {'Location': f'https://{hostname}/other/'})
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                origin.responses[path] = (200, sealed[:-1] + bytes([sealed[-1] ^ 1]), {})
                status, _, body = self.request(port, 'GET', content)
                self.assertEqual(status, 503)
                self.assertNotIn(PLAINTEXT, body)
                self.write_scopes(token_file, ('bad\r\nX-Extra: value',))
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.write_scopes(token_file, (token,))
                token_file.chmod(0o644)
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.assertEqual(origin.requests, [path] * 6)
                self.assertEqual((origin.puts, origin.deletes), ([], []))

            token_file.chmod(0o600)
            origin.responses[path] = (200, sealed, {})
            settings[f'{env_prefix}_CA'] = str(CERTS / 'ca.pem')
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
            self.assertEqual(origin.requests, [path] * 6)

    def test_s3_read_only_scope_and_rotating_credentials(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        address = 's3://example-archive/protected/cold/'
        hostname = 'example-archive.s3.us-west-2.amazonaws.com'
        owner = '123456789012'
        expected_owner = owner
        credentials = ('ASIATESTONE', 'fixtureSigningSecretOne', 'fixtureSession/One=')
        certificate, key = self.cloud_certificate(hostname)
        manifest = self.root / 'scopes.tsv'
        credential_path = self.root / 'credentials.tsv'
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, ('EngineOrg', 'ArchiveStorage', address, 'us-west-2', owner, credential_path, 's3'))

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, expected_owner, credentials)
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest),
                             CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port), CDSE_DEBUG_TEST_S3_CA=str(certificate)) as port:
                content, object_path, sealed = self.archive_document(port, STORAGE, self.local, address, PLAINTEXT)
                path = '/protected/cold/' + object_path.rsplit('/', 1)[-1]
                origin.responses[path] = (200, sealed, {})
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(origin.requests, [path, path])
                self.assertEqual(self.archive_write(port, content, 'create', '1' * 32, PLAINTEXT), 405)
                self.assertEqual(self.request(port, 'DELETE', content, operation='2' * 32)[0], 405)
                for wrong in ('s3://different-bucket/protected/cold/', 's3://example-archive/protected/other/'):
                    self.storage(port, 'PUT', 'https-archive', wrong)
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.assertEqual(origin.requests, [path, path])
                self.storage(port, 'PUT', 'https-archive', address)

                expected_owner = '987654321098'
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                expected_owner = owner
                origin.responses[path] = (302, b'', {'Location': f'https://{hostname}/other/'})
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.assertEqual(origin.requests, [path] * 4)
                origin.responses[path] = (200, sealed, {})

                replacement = self.root / 'credentials.new'
                credentials = ('ASIATESTTWO', 'fixtureSigningSecretTwo', 'fixtureSession/Two=')
                self.write_scopes(replacement, credentials)
                replacement.replace(credential_path)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                origin.responses[path] = (200, sealed[:-1] + bytes([sealed[-1] ^ 1]), {})
                status, _, body = self.request(port, 'GET', content)
                self.assertEqual(status, 503)
                self.assertNotIn(PLAINTEXT, body)
                credential_path.chmod(0o644)
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.write_scopes(credential_path, (*credentials[:2], 'token\r\nX-Extra: invalid'))
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                self.assertEqual(origin.requests, [path] * 6)
                self.assertEqual((origin.puts, origin.deletes), ([], []))

    def test_s3_receipt_recovery_and_version_pinned_reads(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        address = 's3://example-archive/protected/cold/'
        hostname = 'example-archive.s3.us-west-2.amazonaws.com'
        owner = '123456789012'
        version = 'v/+?&#=%-._~'
        credentials = ('ASIATESTPIN', 'fixtureSigningSecret', 'fixtureSession/Pin=')
        certificate, key = self.cloud_certificate(hostname)
        manifest = self.root / 'scopes.tsv'
        credential_path = self.root / 'credentials.tsv'
        receipt = self.root / 'receipt.tsv'
        scope = ('EngineOrg', 'ArchiveStorage', address, 'us-west-2', owner)
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, (*scope, credential_path, 's3-pinned', receipt))
        with self.engine() as port:
            content, object_path, sealed = self.archive_document(port, STORAGE, self.local, address, PLAINTEXT)
        name = object_path.rsplit('/', 1)[-1]
        requests = []
        pinned_bytes = sealed

        def aws_read(command, **kwargs):
            self.assertEqual(command[0], '/mock/aws')
            self.assertEqual(command[command.index('--expected-bucket-owner') + 1], owner)
            self.assertEqual(command[command.index('--key') + 1], 'protected/cold/' + name)
            self.assertEqual(command[command.index('--range') + 1], f'bytes=0-{len(sealed)-1}')
            self.assertEqual(kwargs['env']['AWS_IGNORE_CONFIGURED_ENDPOINT_URLS'], 'true')
            pin = next((arg for arg in command if arg.startswith('--version-id=')), None)
            requests.append(pin)
            Path(command[-1]).write_bytes(pinned_bytes if pin else sealed)
            metadata = {'VersionId': version, 'ContentRange': f'bytes 0-{len(sealed)-1}/{len(sealed)}'}
            return subprocess.CompletedProcess(command, 0, json.dumps(metadata).encode(), b'')

        script = CERTS.parent.parent / 'samples' / 's3-archive' / 'confirm_s3_receipts.py'
        confirm = runpy.run_path(str(script))['confirm_receipts']
        with patch('subprocess.run', side_effect=aws_read), patch('shutil.which', return_value='/mock/aws'):
            pinned_bytes = b'wrong'
            with self.assertRaisesRegex(ValueError, 'could not be verified'):
                confirm(*scope, self.local, receipt)
            self.assertFalse(receipt.exists())
            pinned_bytes = sealed
            confirm(*scope, self.local, receipt)
            with self.assertRaisesRegex(ValueError, 'choose a new receipt file'):
                confirm(*scope, self.local, receipt)
        self.assertEqual(requests, [None, f'--version-id={version}'] * 2)
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt.read_text(), '\t'.join(('S3-RECEIPTS-1', *scope)) + f'\n{name}\t{version}\n')

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, owner, credentials)
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest),
                            CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port), CDSE_DEBUG_TEST_S3_CA=str(certificate))
            path = '/protected/cold/' + name
            pinned_path = path + '?versionId=' + quote(version, safe='')
            origin.responses[path] = (200, b'new current version', {'x-amz-version-id': 'other'})
            origin.responses[pinned_path] = (200, sealed, {'x-amz-version-id': version})
            with self.engine(**settings) as port:
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.archive_write(port, content, 'create', '1' * 32, PLAINTEXT), 405)
                self.assertEqual(self.request(port, 'DELETE', content, operation='2' * 32)[0], 405)
                for response in ((200, sealed, {'x-amz-version-id': 'wrong'}), (200, sealed, {}),
                                 (404, b'', {}), (200, b'corrupt', {'x-amz-version-id': version})):
                    origin.responses[pinned_path] = response
                    status, _, body = self.request(port, 'GET', content)
                    self.assertEqual(status, 503)
                    self.assertNotIn(PLAINTEXT, body)
                self.assertEqual(origin.requests, [pinned_path] * 6)
            origin.responses[pinned_path] = (200, sealed, {'x-amz-version-id': version})
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
            self.write_scopes(receipt, ('S3-RECEIPTS-1', *scope), (name + 'a', version))
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
            self.write_scopes(receipt, ('S3-RECEIPTS-1', *scope[:-1], '987654321098'), (name, version))
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
            self.assertEqual(origin.requests, [pinned_path] * 7)

    def test_s3_catalog_receipts_are_atomic_and_replayable(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        address = 's3://example-archive/protected/cold/'
        hostname = 'example-archive.s3.us-west-2.amazonaws.com'
        owner = '123456789012'
        scope = ('EngineOrg', 'ArchiveStorage', address, 'us-west-2', owner)
        operation = 'e' * 32
        credentials = ('ASIATESTCATALOG', 'fixtureSigningSecret', 'fixtureSession/Catalog=')
        catalog = self.data / 'ResourcesDB'
        document = DOCUMENTS + '/catalog-canary'
        content = document + '/content'
        plaintext = PLAINTEXT * 300
        with self.engine() as port:
            self.storage(port, 'POST', 'local', self.local)
            self.assertEqual(self.request(port, 'POST', document, {'*resourceInfo': 'S3 catalog canary'},
                                          file=plaintext)[0], 201)
            self.storage(port, 'PUT', 'https-archive', address)
        parts = {part.name: part.read_bytes() for part in sorted(self.local.iterdir())}
        self.assertEqual(len(parts), 2)
        versions = {name: f'fixture/{index}+&' for index, name in enumerate(parts)}
        bad_part = next(reversed(parts))
        reads = []

        def aws_read(command, **kwargs):
            name = command[command.index('--key') + 1].rsplit('/', 1)[-1]
            self.assertEqual(command[command.index('--expected-bucket-owner') + 1], owner)
            pin = next((arg for arg in command if arg.startswith('--version-id=')), None)
            if pin:
                self.assertEqual(pin, '--version-id=' + versions[name])
            reads.append((name, pin))
            data = parts[name]
            Path(command[-1]).write_bytes(b'wrong' if pin and name == bad_part else data)
            response = {'VersionId': versions[name], 'ContentRange': f'bytes 0-{len(data)-1}/{len(data)}'}
            return subprocess.CompletedProcess(command, 0, json.dumps(response).encode(), b'')

        script = CERTS.parent.parent / 'samples' / 's3-archive' / 'confirm_s3_receipts.py'
        confirm = runpy.run_path(str(script))['confirm_receipts']
        with patch('subprocess.run', side_effect=aws_read), patch('shutil.which', return_value='/mock/aws'):
            with self.assertRaisesRegex(ValueError, 'could not be verified'):
                confirm(*scope, self.local, catalog=catalog, operation=operation)
            with closing(sqlite3.connect(catalog)) as db:
                self.assertIsNone(db.execute("SELECT name FROM sqlite_schema WHERE name='archive_s3_receipt_batches'").fetchone())
            bad_part = None
            confirm(*scope, self.local, catalog=catalog, operation=operation)
            self.assertEqual(len(reads), 8)
            confirm(*scope, self.local, catalog=catalog, operation=operation)
            path = self.local / next(iter(parts))
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'different staged parts'):
                confirm(*scope, self.local, catalog=catalog, operation=operation)
            self.assertEqual(len(reads), 8, 'replay must use the committed receipt rather than a mutable current version')

        scope_hash = hashlib.sha256('\t'.join(scope).encode()).hexdigest()
        expected = [f'S3-CATALOG-RECEIPTS-1\t{scope_hash}\t{operation}']
        expected.extend(f'{name}\t{versions[name]}\t{hashlib.sha256(data).hexdigest()}' for name, data in parts.items())
        with closing(sqlite3.connect(catalog)) as db:
            self.assertEqual(db.execute('SELECT scope, operation, receipts FROM archive_s3_receipt_batches').fetchall(),
                             [(scope_hash, operation, ('\n'.join(expected) + '\n').encode())])

        certificate, key = self.cloud_certificate(hostname)
        manifest = self.root / 'scopes.tsv'
        credential_path = self.root / 'credentials.tsv'
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, (*scope, credential_path, 's3-catalog', operation))
        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, owner, credentials)
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest),
                            CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port), CDSE_DEBUG_TEST_S3_CA=str(certificate))
            for name, data in parts.items():
                path = '/protected/cold/' + name
                origin.responses[path] = (200, b'new current version', {'x-amz-version-id': 'other'})
                path += '?versionId=' + quote(versions[name], safe='')
                origin.responses[path] = (200, data, {'x-amz-version-id': versions[name]})
            with self.engine(**settings) as port:
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, plaintext))
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.archive_write(port, content, 'replace', '1' * 32, b'other'), 405)
            self.assertEqual(len(origin.requests), 4)
            self.assertTrue(all('?versionId=' in path for path in origin.requests))
            with closing(sqlite3.connect(catalog)) as db, db:
                changed = expected[:-1] + [expected[-1].rsplit('\t', 1)[0] + '\t' + '0' * 64]
                db.execute('UPDATE archive_s3_receipt_batches SET receipts=?', (('\n'.join(changed) + '\n').encode(),))
            with self.engine(**settings) as port:
                status, _, body = self.request(port, 'GET', content)
                self.assertEqual(status, 503)
                self.assertNotIn(PLAINTEXT, body)
                self.assertEqual(self.request(port, 'HEAD', content)[0], 503)

    def test_s3_upload_ledger_recovers_a_lost_put_response(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        scope = ('EngineOrg', 'ArchiveStorage', 's3://example-archive/protected/cold/')
        hostname = 'example-archive.s3.us-west-2.amazonaws.com'
        owner = '123456789012'
        credentials = ('ASIATESTUPLOAD', 'fixtureSigningSecret', 'fixtureSession/Upload=')
        certificate, key = self.cloud_certificate(hostname)
        manifest = self.root / 'scopes.tsv'
        credential_path = self.root / 'credentials.tsv'
        upload = self.root / 'upload'
        upload.write_bytes(PLAINTEXT * 300)
        upload.chmod(0o600)
        operation = 'd' * 32
        document = DOCUMENTS + '/unpublished'
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, (*scope, 'us-west-2', owner, credential_path, 's3'))

        def ledger():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                rows = db.execute('SELECT p.part,p.name,p.sealed,r.digest,r.tag,r.version FROM archive_write_parts p '
                                  'JOIN archive_s3_upload_receipts r USING(slot,operation,part) '
                                  'WHERE p.operation=? ORDER BY p.part', (operation,)).fetchall()
                state, = db.execute('SELECT state FROM archive_writes WHERE operation=?', (operation,)).fetchone()
                return rows, state

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_S3_CA=str(certificate))
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, owner, credentials)
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', scope[2])
                self.assertEqual(self.archive_write(port, document + '/content', 'create', operation, PLAINTEXT), 405)
            self.assertEqual(origin.puts, [])
            if not enabled:
                return

            objects = {}
            observed = []

            def put(handler, body):
                path = handler.path
                origin.puts.append((path, body))
                tag = handler.headers.get('x-amz-meta-cdse-upload')
                rows, state = ledger()
                staged = next(row for row in rows if path.endswith('/' + row[1]))
                observed.append((staged[2] == body, staged[3] == hashlib.sha256(body).hexdigest(), staged[4] == tag,
                                 state == 0, len(rows) == 2))
                if (handler.headers.get('If-None-Match') != '*' or not tag or
                    not verify_s3_signature(handler, hostname, owner, credentials, body)):
                    status, headers = 403, {}
                elif path in objects:
                    status, headers = 412, {}
                else:
                    version = f'version/{len(objects) + 1}+&'
                    headers = {'x-amz-version-id': version, 'x-amz-meta-cdse-upload': tag}
                    objects[path] = (200, body, headers)
                    origin.responses[path + '?versionId=' + quote(version, safe='')] = objects[path]
                    if len(objects) == 2:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    origin.responses[path] = objects[path]
                    status = 200
                handler.send_response(status)
                for name, value in headers.items():
                    handler.send_header(name, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def stage(expected, overrides):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_S3_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_S3_ORG_KEY=AUTH['orgKey'], **overrides)
                result = subprocess.run([SERVER, '--stage-s3-upload', self.data, *scope, 'unpublished', operation, upload],
                                        env=env, capture_output=True, timeout=35)
                self.assertEqual(result.returncode, int(expected != 202))
                self.assertIn(f'S3 staging status {expected}\n'.encode(), result.stdout)

            stage(405, {name: value for name, value in settings.items() if name.startswith('CDSE_HTTPS_STORAGE_')})
            origin.s3_put = put
            origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
            stage(503, settings)
            first, second = origin.puts
            rows, state = ledger()
            self.assertEqual([row[-1] for row in rows], ['version/1+&', None])
            self.assertEqual(state, 0)

            _, sealed, headers = objects[second[0]]
            origin.responses[second[0]] = (200, sealed, dict(headers, **{'x-amz-meta-cdse-upload': 'foreign'}))
            stage(503, settings)
            self.assertIsNone(ledger()[0][1][-1])
            origin.responses[second[0]] = objects[second[0]]
            stage(202, settings)
            self.assertEqual(origin.puts, [first, second, second, second])
            rows, state = ledger()
            self.assertEqual([row[-1] for row in rows], ['version/1+&', 'version/2+&'])
            self.assertEqual(state, 0)
            count = len(origin.requests)
            stage(202, settings)
            upload.write_bytes(b'different input')
            stage(409, settings)
            self.assertEqual(ledger(), (rows, state))
            self.assertEqual(len(origin.requests), count)
            self.assertEqual(len(origin.puts), 4)
            self.assertEqual(observed, [(True, True, True, True, True)] * 4)
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', document + '/content')[0], 404)
            self.assertEqual(origin.deletes, [])

    def test_s3_publication_is_atomic_and_replays(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('S3 publication requires HTTPS storage support')
        scope = ('EngineOrg', 'ArchiveStorage', 's3://example-archive/protected/cold/')
        hostname, owner = 'example-archive.s3.us-west-2.amazonaws.com', '123456789012'
        credentials = ('ASIAPUBLICATION', 'fixtureSigningSecret', 'fixtureSession/Publication=')
        certificate, key = self.cloud_certificate(hostname)
        manifest, credential_path = self.root / 'scopes.tsv', self.root / 'credentials.tsv'
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, (*scope, 'us-west-2', owner, credential_path, 's3-managed'))
        content = DOCUMENTS + '/managed/content'
        created, replacement = 'a' * 32, 'b' * 32
        original, updated = PLAINTEXT * 300, b'new\x00payload' * 400
        first_upload, second_upload = self.root / 'first-upload', self.root / 'second-upload'
        for upload, plaintext in ((first_upload, original), (second_upload, updated)):
            upload.write_bytes(plaintext)
            upload.chmod(0o600)

        def pins():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                if not db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_s3_published_parts'").fetchone():
                    return []
                return db.execute('SELECT operation,name,version,digest FROM archive_s3_published_parts '
                                  'ORDER BY operation,part').fetchall()

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_S3_CA=str(certificate))
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, owner, credentials)
            origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
            objects = {}

            def put(handler, body):
                path = handler.path
                tag = handler.headers.get('x-amz-meta-cdse-upload')
                headers = {}
                origin.puts.append((path, body))
                if (handler.headers.get('If-None-Match') != '*' or not tag or
                    not verify_s3_signature(handler, hostname, owner, credentials, body)):
                    status = 403
                elif path in objects:
                    status = 412
                else:
                    status = 200
                    version = f'managed/{len(objects) + 1}+&'
                    headers = {'x-amz-version-id': version, 'x-amz-meta-cdse-upload': tag,
                               'ETag': f'"managed-{len(objects) + 1}"'}
                    exact_path = path + '?versionId=' + quote(version, safe='')
                    objects[path] = exact_path
                    origin.responses[exact_path] = (200, body, headers)
                    origin.responses[path] = (200, b'wrong current version', {'x-amz-version-id': 'foreign'})
                handler.send_response(status)
                for name, value in headers.items():
                    handler.send_header(name, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run_upload(command, operation, upload, expected, *, replace=False, loopback=True, scopes=manifest,
                           sandbox=None):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_S3_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_S3_ORG_KEY=AUTH['orgKey'])
                if loopback:
                    env.update(settings)
                env['CDSE_HTTPS_STORAGE_SCOPES_FILE'] = str(scopes)
                if sandbox is not None:
                    env['CDSE_DEBUG_TEST_S3_AWS_SCOPE'] = sandbox
                option = {'delete': '--stage-s3-delete', 'reserve': '--reserve-s3-delete',
                          'cleanup-delete': '--cleanup-s3-delete'}.get(command, f'--{command}-s3-upload')
                args = [SERVER, option, self.data, *scope, 'managed', operation]
                if upload is not None:
                    args.append(upload)
                if replace:
                    args.append('replace')
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                if expected == 2:
                    self.assertEqual(result.returncode, 2, result.stderr.decode())
                    self.assertIn(b'Invalid DEBUG AWS archive sandbox scope', result.stderr)
                    return
                label = {'publish': 'publication', 'stage': 'staging', 'delete': 'delete intent',
                         'reserve': 'reservation', 'cancel': 'reservation', 'cleanup': 'cleanup',
                         'cleanup-delete': 'cleanup'}[command]
                self.assertIn(f'S3 {label} status {expected}\n'.encode(), result.stdout, result.stderr.decode())
                self.assertEqual(result.returncode, int(expected >= 300), result.stderr.decode())

            origin.s3_put = put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', scope[2])
                self.assertEqual(self.archive_write(port, content, 'create', created, original), 405)
                run_upload('publish', created, first_upload, 405, loopback=False)
                sandbox = f's3://example-archive/caumedse-acceptance/{"e" * 32}/'
                run_upload('stage', created, first_upload, 405, loopback=False, sandbox=sandbox)
                run_upload('stage', created, first_upload, 2, loopback=False, sandbox=scope[2])
                run_upload('stage', created, first_upload, 2, sandbox=sandbox)
                run_upload('publish', created, first_upload, 409)
                self.assertEqual((origin.requests, origin.puts), ([], []))
                overlapping = self.root / 'overlapping-stage-scopes.tsv'
                self.write_scopes(overlapping, (*scope, 'us-west-2', owner, credential_path, 's3-managed'),
                                  ('OtherOrg', 'OtherArchive', scope[2], 'us-west-2', owner, credential_path, 's3'))
                start = len(origin.versioning_requests)
                run_upload('stage', created, first_upload, 409, scopes=overlapping)
                self.assertEqual(origin.versioning_requests[start:], [])
                self.assertEqual((origin.requests, origin.puts), ([], []))
                for unavailable in (
                    s3_versioning_response('<Status>Suspended</Status>'),
                    s3_versioning_response(''),
                    s3_versioning_response('<Status>Enabled</Status><Status>Enabled</Status>'),
                    s3_versioning_response('<Status><Nested>Enabled</Nested></Status>'),
                    (200, b'<!DOCTYPE VersioningConfiguration>' + S3_VERSIONING_ENABLED[1], {}),
                    (200, S3_VERSIONING_ENABLED[1] + b'\0', {}),
                    (200, b' ' * 4097, {}),
                    (403, b'', {}),
                    (302, b'', {'Location': 'https://example.invalid/'}),
                ):
                    with self.subTest(versioning_status=unavailable[0], body=unavailable[1][:120]):
                        start = len(origin.versioning_requests)
                        origin.responses[S3_VERSIONING_PATH] = unavailable
                        run_upload('stage', created, first_upload, 503)
                        self.assertEqual(origin.versioning_requests[start:], [owner])
                        self.assertEqual((origin.requests, origin.puts), ([], []))
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                wrong_owner = '123456789013'
                wrong_scope = self.root / 'wrong-owner.tsv'
                self.write_scopes(wrong_scope, (*scope, 'us-west-2', wrong_owner, credential_path, 's3-managed'))
                run_upload('stage', created, first_upload, 503, scopes=wrong_scope)
                self.assertEqual(origin.versioning_requests[-1], wrong_owner)
                self.assertEqual((origin.requests, origin.puts), ([], []))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_writes'").fetchone())

                run_upload('stage', created, first_upload, 202)
                first_paths = list(objects.values())
                self.assertEqual(len(first_paths), 2)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                start, versioning = len(origin.requests), len(origin.versioning_requests)
                run_upload('publish', created, first_upload, 409, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.versioning_requests[versioning:], [])
                self.assertEqual(pins(), [])

                origin.responses[S3_VERSIONING_PATH] = s3_versioning_response('<Status>Suspended</Status>')
                start = len(origin.requests)
                run_upload('stage', created, first_upload, 503)
                run_upload('publish', created, first_upload, 503)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(pins(), [])
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                second_part = first_paths[-1]
                response = origin.responses[second_part]
                origin.responses[second_part] = (503, b'', {})
                start = len(origin.requests)
                run_upload('publish', created, first_upload, 503)
                self.assertEqual(origin.requests[start:], first_paths)
                self.assertEqual(pins(), [])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                origin.responses[second_part] = response
                run_upload('publish', created, first_upload, 201)
                old_pins = pins()
                self.assertEqual(len(old_pins), 2)
                start = len(origin.requests)
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, original))
                self.assertEqual(origin.requests[start:], first_paths * 2)
                origin.responses[second_part] = (200, b'wrong sealed bytes', response[2])
                self.assertEqual(self.request(port, 'GET', content)[0], 503)
                origin.responses[second_part] = response

                self.assertEqual(self.archive_write(port, content, 'replace', replacement, updated), 405)
                run_upload('stage', replacement, second_upload, 202, replace=True)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, original))
                self.assertEqual(pins(), old_pins)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    previous, = db.execute('SELECT previous FROM archive_writes WHERE operation=?', (replacement,)).fetchone()
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', ('0' * 64, replacement))
                start = len(origin.requests)
                run_upload('publish', replacement, second_upload, 409, replace=True)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(pins(), old_pins)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, original))
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    db.execute('UPDATE archive_writes SET previous=? WHERE operation=?', (previous, replacement))

                reading, resume = threading.Event(), threading.Event()

                def pause_first_read():
                    if not reading.is_set():
                        reading.set()
                        resume.wait(20)

                origin.observe = pause_first_read
                with ThreadPoolExecutor(max_workers=1) as executor:
                    old_reader = executor.submit(self.request, port, 'GET', content, timeout=25)
                    try:
                        self.assertTrue(reading.wait(10), 'reader did not reach the old version')
                        run_upload('publish', replacement, second_upload, 200, replace=True)
                        self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                    finally:
                        resume.set()
                        origin.observe = None
                    self.assertEqual(old_reader.result(timeout=25)[::2], (200, original))
                self.assertEqual(pins()[:2], old_pins)
                self.assertEqual(len(pins()), 4)
                start = len(origin.requests)
                run_upload('publish', replacement, second_upload, 200, replace=True)
                run_upload('publish', created, first_upload, 201)
                run_upload('publish', replacement, first_upload, 409, replace=True)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(len(origin.puts), 4)
                self.assertEqual(origin.deletes, [])
            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))

                deletion = 'c' * 32
                self.assertEqual(self.request(port, 'DELETE', content, operation=deletion)[0], 405)
                run_upload('delete', deletion, None, 405, loopback=False)
                run_upload('delete', created, None, 409)
                start = len(origin.requests)
                run_upload('reserve', deletion, None, 404)
                run_upload('reserve', replacement, None, 409)
                run_upload('cleanup-delete', deletion, None, 404)
                run_upload('cleanup-delete', replacement, None, 409)
                self.assertEqual(origin.requests[start:], [])
                overlapping = self.root / 'overlapping-scopes.tsv'
                self.write_scopes(overlapping, (*scope, 'us-west-2', owner, credential_path, 's3-managed'),
                                  (scope[0], 'OtherArchive', scope[2] + 'subprefix/', 'us-west-2', owner,
                                   credential_path, 's3'))
                start = len(origin.requests)
                run_upload('delete', deletion, None, 409, scopes=overlapping)
                self.assertEqual(origin.requests[start:], [])
                active_paths = list(objects.values())[2:]
                all_pins = pins()
                second_active = active_paths[-1]
                good_response = origin.responses[second_active]
                with self.subTest('failed preflight rolls back the first part and keeps the registration visible'):
                    origin.responses[second_active] = (200, good_response[1],
                                                       {**good_response[2], 'x-amz-meta-cdse-upload': 'f' * 64})
                    start = len(origin.requests)
                    run_upload('delete', deletion, None, 503)
                    self.assertEqual(origin.requests[start:], active_paths)
                    origin.responses[second_active] = good_response
                    self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                        self.assertIsNone(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                     (deletion,)).fetchone())
                        self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_s3_delete_parts'")
                                          .fetchone())

                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    published_rows = db.execute('SELECT * FROM documents').fetchall()
                origin.responses[S3_VERSIONING_PATH] = (403, b'', {})
                start = len(origin.requests)
                run_upload('delete', deletion, None, 503)
                self.assertEqual(origin.requests[start:], [])
                bucket_checks = len(origin.versioning_requests)
                run_upload('publish', replacement, second_upload, 200, replace=True)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, updated))
                self.assertEqual(len(origin.versioning_requests), bucket_checks)
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                start = len(origin.requests)
                run_upload('delete', deletion, None, 202)
                self.assertEqual(origin.requests[start:], active_paths)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                self.assertEqual(self.request(port, 'HEAD', content)[0], 404)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))
                    inventory = db.execute(
                        'SELECT p.name,d.source_operation,d.version,d.etag,d.digest,d.tag,p.sealed '
                        'FROM archive_s3_delete_parts d JOIN archive_write_parts p USING(slot,operation,part) '
                        'WHERE d.operation=? ORDER BY part', (deletion,)).fetchall()
                self.assertEqual(inventory, [
                    (path.split('?')[0].rsplit('/', 1)[1], replacement, headers['x-amz-version-id'],
                     headers['ETag'], hashlib.sha256(body).hexdigest(), headers['x-amz-meta-cdse-upload'], body)
                    for path, (_, body, headers) in ((path, origin.responses[path]) for path in active_paths)
                ])
                self.assertEqual(pins(), all_pins)
                self.assertEqual(origin.deletes, [])
                self.assertEqual(len(origin.puts), 4)

            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                start = len(origin.requests)
                run_upload('delete', deletion, None, 202)
                run_upload('delete', 'd' * 32, None, 404)
                run_upload('stage', 'd' * 32, first_upload, 409)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(pins(), all_pins)
                self.assertEqual(len(origin.puts), 4)
                self.assertEqual(origin.deletes, [])

                first_key, second_key = (path.split('?')[0] for path in active_paths)
                data = dict(zip((first_key, second_key), (origin.responses[path] for path in active_paths)))
                superseded = {path: origin.responses[path] for path in first_paths}
                origin.responses.update(data)
                marker_attempts, markers = [], {}

                def reserve(handler, body):
                    path = handler.path
                    tag = handler.headers.get('x-amz-meta-cdse-upload')
                    match = handler.headers.get('If-Match')
                    marker_attempts.append((path, match))
                    if (path not in data or match != data[path][2]['ETag'] or not tag or
                        handler.headers.get('If-None-Match') or not body.startswith(b'CDSE-S3-RESERVATION-1\n') or
                        not verify_s3_signature(handler, hostname, owner, credentials, body)):
                        status, headers = 403, {}
                    elif path == second_key and len(marker_attempts) == 2:
                        status, headers = 412, {}
                    else:
                        status = 200
                        headers = {'x-amz-version-id': f'delete-marker/{len(marker_attempts)}+&',
                                   'x-amz-meta-cdse-upload': tag, 'ETag': '"delete-marker"'}
                        markers[path] = (200, body, headers)
                        origin.responses[path] = markers[path]
                        if path == first_key:
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                    handler.send_response(status)
                    for name, value in headers.items():
                        handler.send_header(name, value)
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                def reservations():
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_s3_reservations'").fetchone():
                            return []
                        return db.execute('SELECT data_version,data_etag,marker_version FROM archive_s3_reservations '
                                          'WHERE operation=? ORDER BY part', (deletion,)).fetchall()

                origin.s3_put = reserve
                run_upload('reserve', deletion, None, 405, loopback=False)
                run_upload('cleanup-delete', deletion, None, 405, loopback=False)
                run_upload('cancel', deletion, None, 409)
                run_upload('cleanup', deletion, None, 409)
                origin.responses[S3_VERSIONING_PATH] = s3_versioning_response('<Status>Suspended</Status>')
                start = len(origin.requests)
                run_upload('reserve', deletion, None, 503)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(marker_attempts, [])
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                run_upload('reserve', deletion, None, 503)
                self.assertEqual(marker_attempts, [(first_key, data[first_key][2]['ETag'])])
                self.assertEqual(reservations(), [])

            with self.engine(**settings) as port:
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                origin.responses[first_key] = markers[first_key]
                status, body, headers = data[second_key]
                origin.responses[second_key] = (status, body, {**headers, 'x-amz-version-id': 'foreign'})
                run_upload('reserve', deletion, None, 503)
                first_receipt = (data[first_key][2]['x-amz-version-id'], data[first_key][2]['ETag'],
                                 markers[first_key][2]['x-amz-version-id'])
                self.assertEqual(reservations(), [first_receipt])
                self.assertEqual(len(marker_attempts), 1)
                self.assertEqual(origin.responses[second_key][2]['x-amz-version-id'], 'foreign')

                del origin.responses[second_key]
                run_upload('reserve', deletion, None, 503)
                self.assertEqual(len(marker_attempts), 1)
                origin.responses[second_key] = data[second_key]
                run_upload('reserve', deletion, None, 202)
                run_upload('reserve', deletion, None, 202)
                self.assertEqual(marker_attempts[1:], [(second_key, headers['ETag'])] * 2)
                both = [first_receipt, (headers['x-amz-version-id'], headers['ETag'],
                                        markers[second_key][2]['x-amz-version-id'])]
                self.assertEqual(reservations(), both)

                status, body, marker_headers = markers[first_key]
                origin.responses[first_key] = (status, body, {**marker_headers, 'x-amz-version-id': 'copied-marker'})
                run_upload('reserve', deletion, None, 503)
                self.assertEqual(len(marker_attempts), 3)
                self.assertEqual(reservations(), both)
                self.assertEqual(pins(), all_pins)
                self.assertEqual(origin.deletes, [])
                self.assertEqual([origin.responses[path] for path in active_paths], list(data.values()))
                self.assertEqual({path: origin.responses[path] for path in first_paths}, superseded)

                # Refuse a missing or replaced marker before sending any DELETE.
                run_upload('cleanup-delete', deletion, None, 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[first_key] = markers[first_key]
                origin.responses[S3_VERSIONING_PATH] = (403, b'', {})
                start = len(origin.requests)
                run_upload('cleanup-delete', deletion, None, 503)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(origin.deletes, [])
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                foreign_path = first_key + '?versionId=foreign-history'
                foreign_data = (200, b'unrelated version', {'x-amz-version-id': 'foreign-history'})
                origin.responses[foreign_path] = foreign_data

                missing = (404, b'<Error><Code>NoSuchVersion</Code></Error>', {})

                def delete_version(handler):
                    path = handler.path
                    origin.deletes.append(path)
                    headers = {}
                    if path not in active_paths or not verify_s3_signature(handler, hostname, owner, credentials):
                        status = 403
                    elif path == active_paths[0]:
                        origin.responses[path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    else:
                        _, _, headers = origin.responses[path]
                        origin.responses[path] = missing
                        status = 204
                    handler.send_response(status)
                    if 'x-amz-version-id' in headers:
                        handler.send_header('x-amz-version-id', headers['x-amz-version-id'])
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete_version
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                    placeholders = ','.join('?' for _ in published_rows[0])
                    db.executemany(f'INSERT INTO documents VALUES ({placeholders})', published_rows)
                start = len(origin.requests)
                run_upload('cleanup-delete', deletion, None, 503)
                self.assertEqual(origin.requests[start:], [])

                # Hold a real GET between parts while its catalog rows disappear.
                reading.clear()
                resume.clear()
                origin.observe = pause_first_read
                with ThreadPoolExecutor(max_workers=1) as executor:
                    reader = executor.submit(self.request, port, 'GET', content, timeout=15)
                    try:
                        self.assertTrue(reading.wait(5), 'reader did not reach the pinned version')
                        with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db, db:
                            db.executemany('DELETE FROM documents WHERE id=?', [(row[0],) for row in published_rows])
                        start = len(origin.requests)
                        run_upload('cleanup-delete', deletion, None, 503)
                        self.assertEqual(origin.requests[start:], [])
                        self.assertEqual(origin.deletes, [])
                    finally:
                        origin.observe = None
                        resume.set()
                    self.assertEqual(reader.result(timeout=15)[::2], (200, updated))

                run_upload('cleanup-delete', deletion, None, 503)
                self.assertEqual(origin.deletes, active_paths[:1])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (2,))

            with self.engine(**settings) as port:
                origin.responses[active_paths[0]] = missing
                run_upload('cleanup-delete', deletion, None, 204)
                self.assertEqual(origin.deletes, active_paths)
                self.assertEqual(reservations(), both)
                self.assertEqual({path: origin.responses[path] for path in markers}, markers)
                self.assertEqual({path: origin.responses[path] for path in first_paths}, superseded)
                self.assertEqual(origin.responses[foreign_path], foreign_data)
                self.assertEqual(pins(), all_pins)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (deletion,)).fetchone(), (3,))
                    self.assertEqual(db.execute('SELECT length(sealed) FROM archive_write_parts WHERE operation=? '
                                                'ORDER BY part', (deletion,)).fetchall(), [(0,), (0,)])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                start = len(origin.requests)
                bucket_checks = len(origin.versioning_requests)
                origin.responses[S3_VERSIONING_PATH] = (403, b'', {})
                run_upload('cleanup-delete', deletion, None, 204)
                self.assertEqual(origin.requests[start:], [])
                self.assertEqual(len(origin.versioning_requests), bucket_checks)
                self.assertEqual(origin.deletes, active_paths)

                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                origin.s3_put = put
                recreated = 'd' * 32
                run_upload('stage', recreated, first_upload, 202)
                run_upload('publish', recreated, first_upload, 201)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, original))
                new_pins = [row for row in pins() if row[0] == recreated]
                self.assertEqual(len(new_pins), 2)
                self.assertTrue({row[1] for row in new_pins}.isdisjoint(row[1] for row in all_pins))
                run_upload('cleanup-delete', deletion, None, 204)
                self.assertEqual(origin.deletes, active_paths)

    def test_s3_cancellation_reservations_survive_lost_response_and_upload_race(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE') == 'disabled':
            self.skipTest('S3 reservations require HTTPS storage support')
        scope = ('EngineOrg', 'ArchiveStorage', 's3://example-archive/protected/cold/')
        hostname, owner = 'example-archive.s3.us-west-2.amazonaws.com', '123456789012'
        credentials = ('ASIARESERVATION', 'fixtureSigningSecret', 'fixtureSession/Reservation=')
        certificate, key = self.cloud_certificate(hostname)
        manifest, credential_path = self.root / 'scopes.tsv', self.root / 'credentials.tsv'
        self.write_scopes(credential_path, credentials)
        self.write_scopes(manifest, (*scope, 'us-west-2', owner, credential_path, 's3-managed'))
        operation = 'e' * 32
        content = DOCUMENTS + '/cancelled/content'
        upload = self.root / 'upload'
        upload.write_bytes(PLAINTEXT * 500)
        upload.chmod(0o600)

        def ledger():
            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                state, = db.execute('SELECT state FROM archive_writes WHERE operation=?', (operation,)).fetchone()
                rows = db.execute('SELECT part,data_version,data_etag,marker_version FROM archive_s3_reservations '
                                  'WHERE operation=? ORDER BY part', (operation,)).fetchall()
                return state, rows

        with self.origin(certificate=certificate, key=key, client_required=False) as (origin, _):
            settings = dict(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(manifest), CDSE_DEBUG_TEST_S3_PORT=str(origin.server_port),
                            CDSE_DEBUG_TEST_S3_CA=str(certificate))
            origin.authenticate = lambda request: verify_s3_signature(request, hostname, owner, credentials)
            origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
            paths, attempts, observed = [], [], []
            delayed = None
            lost = None
            allow_new_uploads = False

            def install(path, body, headers):
                origin.responses[path] = (200, body, headers)
                origin.responses[path + '?versionId=' + quote(headers['x-amz-version-id'], safe='')] = origin.responses[path]

            def put(handler, body):
                nonlocal delayed, lost
                path = handler.path
                tag = handler.headers.get('x-amz-meta-cdse-upload')
                match = handler.headers.get('If-Match')
                absent = handler.headers.get('If-None-Match')
                reservation = body.startswith(b'CDSE-S3-RESERVATION-1\n')
                headers = {}
                if not tag or not verify_s3_signature(handler, hostname, owner, credentials, body):
                    status = 403
                elif not reservation:
                    paths.append(path)
                    version = f'data/{len(paths)}' + ('+&' if len(paths) == 2 else '')
                    headers = {'x-amz-version-id': version, 'ETag': f'"data-{len(paths)}"',
                               'x-amz-meta-cdse-upload': tag}
                    if (len(paths) == 1 or allow_new_uploads) and absent == '*':
                        install(path, body, headers)
                        status = 200
                    else:
                        delayed = (path, body, headers)
                        status, headers = 503, {}
                else:
                    attempts.append((path, absent, match))
                    observed.append(ledger())
                    if delayed and path == delayed[0] and absent == '*':
                        install(*delayed)
                        delayed = None
                    current = origin.responses.get(path)
                    if not ((absent == '*' and not current) or
                            (match and current and current[2].get('ETag') == match)):
                        status = 412
                    else:
                        status = 200
                        headers = {'x-amz-version-id': f'marker/{len(attempts)}+&', 'ETag': '"marker"',
                                   'x-amz-meta-cdse-upload': tag}
                        install(path, body, headers)
                        if lost is None:
                            lost = origin.responses[path]
                            origin.responses[path] = (503, b'', {})
                            handler.close_connection = True
                            return
                handler.send_response(status)
                for name, value in headers.items():
                    handler.send_header(name, value)
                handler.send_header('Content-Length', '0')
                handler.end_headers()

            def run_upload(command, expected, *, op=operation, loopback=True):
                env = {name: value for name, value in os.environ.items()
                       if not name.startswith(('CDSE_HTTPS_STORAGE_', 'CDSE_DEBUG_TEST_S3_'))}
                env.update(CDSE_DEFAULT_ENC_ALG='aes-256-cbc', CDSE_DEBUG_TEST_S3_ORG_KEY=AUTH['orgKey'])
                env.update(settings if loopback else {'CDSE_HTTPS_STORAGE_SCOPES_FILE': str(manifest)})
                args = [SERVER, f'--{command}-s3-upload', self.data, *scope, 'cancelled', op]
                if command in ('stage', 'publish'):
                    args.append(upload)
                result = subprocess.run(args, env=env, capture_output=True, timeout=35)
                label = {'cancel': 'reservation', 'cleanup': 'cleanup', 'stage': 'staging', 'publish': 'publication'}[command]
                self.assertIn(f'S3 {label} status {expected}\n'.encode(), result.stdout, result.stderr.decode())
                self.assertEqual(result.returncode, int(expected >= 300), result.stderr.decode())

            origin.s3_put = put
            with self.engine(**settings) as port:
                self.storage(port, 'POST', 'https-archive', scope[2])
                self.assertEqual(self.archive_write(port, content, 'cancel', operation), 405)
                run_upload('cancel', 405, loopback=False)
                run_upload('cleanup', 405, loopback=False)
                run_upload('cleanup', 404)
                run_upload('cancel', 404)
                self.assertEqual(origin.requests, [])
                run_upload('stage', 503)
                run_upload('cleanup', 409)
                origin.responses[S3_VERSIONING_PATH] = (403, b'', {})
                start = len(origin.requests)
                run_upload('cancel', 503)
                self.assertEqual(origin.requests[start:], [])
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT state FROM archive_writes WHERE operation=?',
                                                (operation,)).fetchone(), (0,))
                    self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='archive_s3_reservations'")
                                      .fetchone())
                origin.responses[S3_VERSIONING_PATH] = S3_VERSIONING_ENABLED
                first, second = paths
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    third_name, = db.execute('SELECT name FROM archive_write_parts WHERE operation=? AND part=3',
                                             (operation,)).fetchone()
                third = first.rsplit('/', 1)[0] + '/' + third_name
                run_upload('cancel', 503)
                self.assertEqual(attempts, [(first, None, '"data-1"')])
                self.assertEqual(ledger(), (2, [(1, 'data/1', '"data-1"', None)]))
                self.assertEqual(ledger(), observed[0])
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [])

                origin.responses[first] = lost
                foreign = (200, b'foreign ciphertext', {'x-amz-version-id': 'foreign', 'ETag': '"foreign"',
                                                       'x-amz-meta-cdse-upload': 'f' * 64})
                origin.responses[third] = foreign
                start = len(origin.requests)
                run_upload('publish', 409)
                run_upload('stage', 409)
                run_upload('stage', 409, op='f' * 32)
                self.assertEqual(len(origin.requests), start)
                run_upload('cancel', 503)
                self.assertEqual(attempts, [(first, None, '"data-1"'), (second, '*', None), (second, None, '"data-2"')])
                self.assertEqual(observed[-1][1][-1], (2, 'data/2+&', '"data-2"', None))
                self.assertEqual(ledger(), (2, [(1, 'data/1', '"data-1"', 'marker/1+&'),
                                                (2, 'data/2+&', '"data-2"', 'marker/3+&')]))
                self.assertEqual(origin.responses[third], foreign)
                del origin.responses[third]
                run_upload('cancel', 202)
                self.assertEqual(attempts[-1], (third, '*', None))
                self.assertEqual(ledger()[1][-1], (3, None, None, 'marker/4+&'))
                run_upload('cancel', 202)
                self.assertEqual(len(attempts), 4)
                self.assertEqual(origin.deletes, [])
                markers = {path: origin.responses[path] for path in (first, second, third)}
                first_version = first + '?versionId=' + quote('data/1', safe='')
                second_version = second + '?versionId=' + quote('data/2+&', safe='')
                first_data = origin.responses[first_version]
                second_data = origin.responses[second_version]
                foreign_version = first + '?versionId=foreign-history'
                origin.responses[foreign_version] = foreign
                missing = (404, b'<?xml version="1.0" encoding="UTF-8"?>\n'
                                b'<Error><Code>NoSuchVersion</Code><Message>Version does not exist</Message></Error>', {})

                def delete(handler):
                    origin.deletes.append(handler.path)
                    if not verify_s3_signature(handler, hostname, owner, credentials) or handler.path not in (
                        first_version, second_version
                    ):
                        handler.send_response(403)
                        handler.send_header('Content-Length', '0')
                        handler.end_headers()
                        return
                    if handler.path == first_version:
                        origin.responses[handler.path] = (503, b'', {})
                        handler.close_connection = True
                        return
                    origin.responses[handler.path] = missing
                    handler.send_response(204)
                    handler.send_header('x-amz-version-id', 'data/2+&')
                    handler.send_header('Content-Length', '0')
                    handler.end_headers()

                origin.s3_delete = delete
                origin.responses[third] = foreign
                run_upload('cancel', 503)
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [])
                self.assertEqual(len(attempts), 4)
                origin.responses[third] = markers[third]
                origin.responses[first_version] = (404, b'<Error><Code>NoSuchKey</Code></Error>', {})
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[first_version] = first_data
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [first_version])
                self.assertEqual(ledger()[0], 2)

                # A lost DELETE response leaves the exact-version GET ambiguous.
                # List only the affected key and preserve any neighboring keys and foreign history.
                key = first.lstrip('/')
                marker = 'cursor/+&'
                listing = '/?max-keys=32&prefix=' + quote(key, safe='') + '&versions='
                next_listing = ('/?key-marker=' + quote(key, safe='') + '&max-keys=32&prefix=' + quote(key, safe='') +
                                '&version-id-marker=' + quote(marker, safe='') + '&versions=')

                def page(*entries, current='', following='', bucket='example-archive'):
                    rows = ''.join(f'<{kind}><Key>{escape(row_key)}</Key><VersionId>{escape(version)}</VersionId>'
                                   f'</{kind}>' for kind, row_key, version in entries)
                    next_cursor = (f'<NextKeyMarker>{key}</NextKeyMarker>'
                                   f'<NextVersionIdMarker>{escape(following)}</NextVersionIdMarker>') if following else ''
                    xml = (f'<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                           f'<Name>{bucket}</Name><Prefix>{key}</Prefix><KeyMarker>{key if current else ""}</KeyMarker>'
                           f'<VersionIdMarker>{escape(current)}</VersionIdMarker>'
                           f'<IsTruncated>{str(bool(following)).lower()}</IsTruncated>{next_cursor}{rows}</ListVersionsResult>')
                    return 200, xml.encode(), {}

                other = ('Version', key + 'neighbor', 'data/1')
                history = ('Version', key, 'foreign-history')
                origin.responses[listing] = page(history, following=marker)
                for unusable in (
                    (403, b'', {}),
                    (200, b'<ListVersionsResult>', {}),
                    (200, b'<!DOCTYPE ListVersionsResult>' + page(other, current=marker)[1], {}),
                    page(other, current=marker, bucket='wrong-bucket'),
                    page(other, current='wrong-cursor'),
                    page(history, current=marker, following=marker),
                    page(('Version', key, 'data/1'), current=marker),
                    page(('DeleteMarker', key, 'data/1'), current=marker),
                ):
                    with self.subTest(version_listing=unusable):
                        origin.responses[next_listing] = unusable
                        start = len(origin.requests)
                        run_upload('cleanup', 503)
                        queries = [path for path in origin.requests[start:] if path.endswith('&versions=')]
                        self.assertEqual(queries, [listing, next_listing])
                        self.assertEqual(origin.deletes, [first_version])
                        self.assertEqual(ledger()[0], 2)

                cursors = ['', marker] + [f'page/{index}+&' for index in range(2, 9)]
                bounded = [listing]
                for cursor in cursors[1:]:
                    bounded.append(next_listing.replace(quote(marker, safe=''), quote(cursor, safe='')))
                for index, (current, following) in enumerate(zip(cursors, cursors[1:])):
                    origin.responses[bounded[index]] = page(history, current=current, following=following)
                origin.responses[bounded[-1]] = page(other, current=cursors[-1])
                start = len(origin.requests)
                run_upload('cleanup', 503)
                self.assertEqual([path for path in origin.requests[start:] if path.endswith('&versions=')], bounded[:-1])
                self.assertEqual(origin.deletes, [first_version])
                self.assertEqual(ledger()[0], 2)

                # Both pages must be accepted, including the escaped cursor and lookalike key.
                origin.responses[next_listing] = page(other, current=marker)
                origin.responses[second_version] = (403, b'', {})
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [first_version])
                origin.responses[second_version] = (200, b'foreign version bytes', second_data[2])
                run_upload('cleanup', 503)
                self.assertEqual(origin.deletes, [first_version])
                origin.responses[second_version] = second_data
                start = len(origin.requests)
                run_upload('cleanup', 204)
                self.assertEqual([path for path in origin.requests[start:] if path.endswith('&versions=')],
                                 [listing, next_listing])
                self.assertEqual(origin.deletes, [first_version, second_version])
                self.assertEqual(ledger()[0], 3)
                with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                    self.assertEqual(db.execute('SELECT name,length(sealed) FROM archive_write_parts '
                                                'WHERE operation=? ORDER BY part', (operation,)).fetchall(),
                                     [(path.rsplit('/', 1)[-1], 0) for path in (first, second, third)])
                self.assertEqual({path: origin.responses[path] for path in markers}, markers)
                self.assertEqual(origin.responses[foreign_version], foreign)
                self.assertEqual(self.request(port, 'GET', content)[0], 404)
                allow_new_uploads = True
                run_upload('stage', 202, op='f' * 32)
                self.assertFalse(set(paths[2:]) & markers.keys())
                start = len(origin.requests)
                run_upload('cleanup', 204)
                self.assertEqual(len(origin.requests), start)
                self.assertEqual(origin.deletes, [first_version, second_version])

    def test_multiple_archive_scopes_isolate_origins_and_credentials(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        alternate = STORAGE.rsplit('/', 1)[0] + '/AlternateArchive'
        alternate_dir = self.root / 'alternate'
        alternate_dir.mkdir(mode=0o700)
        cert = self.root / 'alternate.pem'
        key = self.root / 'alternate.key'
        generated = subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                                    '-keyout', key, '-out', cert], capture_output=True, timeout=30)
        self.assertEqual(generated.returncode, 0, 'alternate TLS fixture generation failed')
        scopes = self.root / 'archive-scopes.tsv'
        alternate_plaintext = b'second archive\0\xfe'
        with self.origin() as (first, first_base), self.origin(certificate=cert, key=key, client_required=False) as (second, second_base):
            unrelated = ('OtherOrg', 'ArchiveStorage', second_base, cert, '', '')
            primary = ('EngineOrg', 'ArchiveStorage', first_base, CERTS / 'ca.pem', self.chain, CERTS / 'engineAdmin.key')
            secondary = ('EngineOrg', 'AlternateArchive', second_base, cert, '', '')
            self.write_scopes(scopes, unrelated, primary, secondary)
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                first_path, first_object, first_payload = self.archive_document(port, STORAGE, self.local, first_base, PLAINTEXT)
                second_path, second_object, second_payload = self.archive_document(port, alternate, alternate_dir,
                                                                                second_base, alternate_plaintext)
                first.responses[first_object] = (200, first_payload, {})
                second.responses[second_object] = (200, second_payload, {})
                if not enabled:
                    for path in (first_path, second_path):
                        self.assertEqual(self.request(port, 'GET', path)[0], 503)
                    self.assertEqual((first.requests, second.requests), ([], []))
                    return
                self.assertEqual(self.request(port, 'GET', first_path)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'GET', second_path)[::2], (200, alternate_plaintext))
                self.assertEqual((first.requests, second.requests), ([first_object], [second_object]))
                self.assertTrue(first.client_certificates[0])
                self.assertEqual(second.client_certificates, [None])

                # The other organization has the same storage ID and this prefix.
                self.storage(port, 'PUT', 'https-archive', second_base)
                self.assertEqual(self.request(port, 'GET', first_path)[0], 503)
                self.assertEqual((first.requests, second.requests), ([first_object], [second_object]))
                self.storage(port, 'PUT', 'https-archive', first_base)

            self.write_scopes(scopes, unrelated, primary, (*secondary[:3], CERTS / 'ca.pem', '', ''))
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                self.assertEqual(self.request(port, 'GET', first_path)[::2], (200, PLAINTEXT))
                self.assertEqual(self.request(port, 'GET', second_path)[0], 503)
            self.assertEqual((first.requests, second.requests), ([first_object, first_object], [second_object]))

    def test_invalid_manifest_disables_all_archive_scopes(self):
        scopes = self.root / 'archive-scopes.tsv'
        with self.origin() as (origin, base):
            with self.engine(base) as port:
                path, object_path, payload = self.archive_document(port, STORAGE, self.local, base, PLAINTEXT)
            origin.responses[object_path] = (200, payload, {})
            valid = ('EngineOrg', 'ArchiveStorage', base, CERTS / 'ca.pem', self.chain, CERTS / 'engineAdmin.key')
            invalid = (
                ('duplicate', (valid, valid), {}),
                ('missing field', (valid, ('EngineOrg', 'Other', base, '', '')), {}),
                ('non-HTTPS prefix', (valid, ('EngineOrg', 'Other', 'http://localhost/', '', '', '')), {}),
                ('unpaired credentials', (valid, ('EngineOrg', 'Other', base, '', self.chain, '')), {}),
                ('invalid S3 prefix', (valid, ('EngineOrg', 'Other', 's3://test-bucket/../escape/', 'us-west-2',
                                               '123456789012', self.root / 'credentials.tsv', 's3')), {}),
                ('invalid S3 owner', (valid, ('EngineOrg', 'Other', 's3://test-bucket/archive/', 'us-west-2',
                                              '12345678901', self.root / 'credentials.tsv', 's3')), {}),
                ('invalid Azure container', (valid, ('EngineOrg', 'Other', 'azblob://account/double--dash/archive/',
                                                      '', '', self.root / 'azure-token', 'azure')), {}),
                ('invalid Azure prefix', (valid, ('EngineOrg', 'Other', 'azblob://account/container/../escape/',
                                                   '', '', self.root / 'azure-token', 'azure')), {}),
                ('invalid GCS bucket', (valid, ('EngineOrg', 'Other', 'gs://bucket%2fother/prefix/',
                                                '', '', self.root / 'gcs-token', 'gcs')), {}),
                ('invalid GCS prefix', (valid, ('EngineOrg', 'Other', 'gs://test-bucket/prefix/../escape/',
                                                '', '', self.root / 'gcs-token', 'gcs')), {}),
                ('mixed settings', (valid,), {'CDSE_HTTPS_STORAGE_BASE_URL': base}),
            )
            for case, rows, overrides in invalid:
                self.write_scopes(scopes, *rows)
                with self.subTest(case=case), self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes), **overrides) as port:
                    self.assertEqual(self.request(port, 'GET', path)[0], 503)
                    self.assertEqual(origin.requests, [])
            self.write_scopes(scopes, valid)
            scopes.chmod(0o644)
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                self.assertEqual(self.request(port, 'GET', path)[0], 503)
            self.assertEqual(origin.requests, [])

    def test_multipart_archive_reads_and_refusal(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        short_tail = b'A\0\x80\xff' * 1000 + b'B\x00\x96\xff' * 1000 + b'short\0\xfe'
        exact_size = b'C\0\x81\xff' * 1000 + b'D\x00\x97\xff' * 1000
        path = DOCUMENTS + '/multipart/content'
        exact_path = DOCUMENTS + '/exact/content'
        scratch = self.data / 'secureTmp'
        with self.origin() as (origin, base), self.engine(base) as port:
            self.storage(port, 'POST', 'local', self.local)
            for document, plaintext in (('/multipart', short_tail), ('/exact', exact_size)):
                status, _, _ = self.request(port, 'POST', DOCUMENTS + document,
                                            {'*resourceInfo': 'archive fixture'}, file=plaintext)
                self.assertEqual(status, 201, 'raw document registration failed')
                self.assertEqual(self.request(port, 'GET', DOCUMENTS + document + '/content')[::2], (200, plaintext))
                if document == '/multipart':
                    with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                        (lookup,), = db.execute('SELECT DISTINCT documentIdLookup FROM documents').fetchall()
            self.assertEqual(len(list(self.local.iterdir())), 5)
            for payload in self.local.iterdir():
                origin.responses['/objects/' + payload.name] = (200, payload.read_bytes(), {})
            self.storage(port, 'PUT', 'https-archive', base)

            with closing(sqlite3.connect(self.data / 'ResourcesDB')) as db:
                # Reverse the catalog order without changing the protected part numbers.
                with db:
                    db.execute('UPDATE documents SET id=-id')
                rows = db.execute('SELECT * FROM documents ORDER BY id DESC').fetchall()
                self.assertEqual(len(rows), 5)
                if not enabled:
                    self.assertEqual(self.request(port, 'GET', path)[0], 503)
                    self.assertEqual(self.request(port, 'HEAD', path)[0], 503)
                    self.assertEqual(origin.requests, [])
                    self.assertEqual(list(scratch.glob('raw.*')), [])
                    return

                self.assertEqual(self.request(port, 'GET', exact_path)[::2], (200, exact_size))
                origin.requests.clear()
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, short_tail))
                requested = origin.requests[:]
                self.assertEqual(len(requested), 3)
                self.assertEqual(len(set(requested)), 3)
                origin.requests.clear()
                cleanup_deadline = time.monotonic() + 2
                while list(scratch.glob('raw.*')) and time.monotonic() < cleanup_deadline:
                    time.sleep(0.01)
                self.assertEqual(list(scratch.glob('raw.*')), [])
                head_files = []
                origin.observe = lambda: head_files.extend(scratch.glob('raw.*'))
                self.assertEqual(self.request(port, 'HEAD', path)[::2], (200, b''))
                self.assertEqual(origin.requests, requested)
                self.assertEqual(head_files, [])
                origin.observe = None

                last = requested[-1]
                valid = origin.responses[last]
                for response in ((404, b'', {}), (200, b'bad final part', {})):
                    origin.responses[last] = response
                    for method in ('GET', 'HEAD'):
                        with self.subTest(method=method, origin_status=response[0]):
                            origin.requests.clear()
                            status, _, body = self.request(port, method, path)
                            self.assertEqual(status, 503)
                            self.assertNotIn(short_tail[:4000], body)
                            self.assertEqual(origin.requests, requested)
                            self.assertEqual(list(scratch.glob('raw.*')), [])
                origin.responses[last] = valid

                # Each response fits the five-second part limit, but together they exceed ten seconds.
                origin.delays = dict.fromkeys(requested, 3.8)
                origin.requests.clear()
                status, _, body = self.request(port, 'GET', path)
                self.assertEqual(status, 503)
                self.assertNotIn(short_tail[:4000], body)
                self.assertEqual(origin.requests, requested)
                self.assertEqual(list(scratch.glob('raw.*')), [])
                origin.delays.clear()

                part_rows = db.execute('SELECT * FROM documents WHERE documentIdLookup=?', (lookup,)).fetchall()
                self.assertEqual(len(part_rows), 3)
                target, removed = part_rows[0][0], part_rows[2][0]
                replace_last = 'DELETE FROM documents WHERE id=?'
                mutations = (
                    ('missing part', replace_last, removed),
                    ('invalid part number', 'UPDATE documents SET partId=resourceInfo WHERE id=?', target),
                    ('out-of-range part number', 'UPDATE documents SET partId=lastModified WHERE id=?', target),
                    ('inconsistent total', 'UPDATE documents SET totalParts=columnId WHERE id=?', target),
                    ('duplicate part', replace_last, removed),
                )
                insert = 'INSERT INTO documents VALUES (' + ','.join('?' for _ in rows[0]) + ')'
                duplicate = (1, *part_rows[0][1:])
                for case, statement, target_id in mutations:
                    with self.subTest(inventory=case):
                        with db:
                            db.execute(statement, (target_id,))
                            if case == 'duplicate part':
                                db.execute(insert, duplicate)
                        try:
                            origin.requests.clear()
                            self.assertEqual(self.request(port, 'GET', path)[0], 503)
                            self.assertEqual(origin.requests, [])
                            self.assertEqual(list(scratch.glob('raw.*')), [])
                        finally:
                            with db:
                                db.execute('DELETE FROM documents')
                                db.executemany(insert, rows)
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, short_tail))

    def test_archive_writes_resume_and_publish_atomically(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        path = DOCUMENTS + '/writable/content'
        created = '1' * 32
        replacement = '2' * 32
        next_plaintext = b'next\0\xfc\x80!' * 520
        local_storage = STORAGE.rsplit('/', 1)[0] + '/LocalDuringArchiveWrite'
        with self.origin() as (origin, base):
            with self.engine(base, CDSE_HTTPS_STORAGE_WRITE='1') as port:
                self.storage(port, 'POST', 'https-archive', base)
                self.assertEqual(self.archive_write(port, path, 'create', None, PLAINTEXT), 400)
                self.assertEqual(self.archive_write(port, path, 'create', created), 400)
                status, _, _ = self.request(port, 'POST', path, {'archiveAction': 'create'}, file=PLAINTEXT,
                                            operation=created, certificate=False)
                self.assertIn(status, (401, 403))
                self.assertEqual(origin.puts, [])
                origin.lost_receipts.add(1)
                expected = 201 if enabled else 503
                self.assertEqual(self.archive_write(port, path, 'create', created, PLAINTEXT), expected)
                if not enabled:
                    self.assertEqual(origin.puts, [])
                    return
                self.assertEqual(len(origin.puts), 1)
                self.assertNotIn(PLAINTEXT, origin.puts[0][1])
                self.assertEqual(self.archive_write(port, path, 'create', created, PLAINTEXT), 201)
                self.assertEqual(self.archive_write(port, path, 'create', created, b'changed'), 409)
                self.assertEqual(self.archive_write(port, path, 'create', '3' * 32, PLAINTEXT), 409)
                self.assertEqual(len(origin.puts), 1)
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, PLAINTEXT))

                origin.fail_puts.add(3)
                self.assertEqual(self.archive_write(port, path, 'replace', replacement, next_plaintext), 503)
                self.assertEqual(len(origin.puts), 3)
                staged = origin.puts[1:]
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, PLAINTEXT))
                self.storage(port, 'POST', 'local', self.local, resource=local_storage)
                local_doc = local_storage + '/documentTypes/file.raw/documents/local'
                self.assertEqual(self.request(port, 'POST', local_doc, {'*resourceInfo': 'fixture'}, file=b'local')[0], 201)

            with self.engine(base, CDSE_HTTPS_STORAGE_WRITE='1') as port:
                self.assertEqual(self.archive_write(port, path, 'replace', replacement, b'changed'), 409)
                entered, resume = threading.Event(), threading.Event()

                def pause_put():
                    entered.set()
                    resume.wait()

                origin.before_put = pause_put
                with ThreadPoolExecutor(max_workers=1) as executor:
                    pending = executor.submit(self.archive_write, port, path, 'replace', replacement,
                                              next_plaintext, timeout=25)
                    try:
                        self.assertTrue(entered.wait(15), 'replacement did not contact the origin')
                        self.assertEqual(self.request(port, 'GET', path)[::2], (200, PLAINTEXT))
                    finally:
                        resume.set()
                    self.assertEqual(pending.result(timeout=25), 200)
                self.assertEqual(origin.puts[3:], staged)
                self.assertEqual(self.archive_write(port, path, 'replace', replacement, next_plaintext), 200)
                self.assertEqual(len(origin.puts), 5)
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, next_plaintext))
                self.assertEqual(self.request(port, 'HEAD', path)[::2], (200, b''))
                self.assertEqual(self.request(port, 'GET', local_doc + '/content')[::2], (200, b'local'))
                self.assertEqual(self.archive_write(port, path, 'cancel', replacement), 409)
                self.assertEqual(origin.deletes, [])

    def test_archive_cancellation_cleans_only_unpublished_objects(self):
        if os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') != 'enabled':
            self.skipTest('conditional origin cleanup requires the HTTPS provider')
        path = DOCUMENTS + '/abandoned/content'
        operation = '4' * 32
        plaintext = b'private\0\xfe' * 470
        unrelated = '/objects/' + 'a' * 64
        scopes = self.root / 'write-scopes.tsv'
        with self.origin() as (origin, base):
            origin.responses[unrelated] = (200, b'unrelated', {})
            self.write_scopes(scopes, ('EngineOrg', 'ArchiveStorage', base, CERTS / 'ca.pem',
                                       self.chain, CERTS / 'engineAdmin.key', 'write'))
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                self.storage(port, 'POST', 'https-archive', base)
                origin.fail_puts.add(2)
                self.assertEqual(self.archive_write(port, path, 'create', operation, plaintext), 503)
                self.assertEqual(self.request(port, 'GET', path)[0], 404)
                first, second = (entry[0] for entry in origin.puts)
                origin.responses[second] = (200, b'foreign', {})
                self.assertEqual(self.archive_write(port, path, 'cancel', operation), 503)
                self.assertNotIn(first, origin.responses)
                self.assertEqual(origin.responses[second][1], b'foreign')
                self.assertEqual(origin.responses[unrelated][1], b'unrelated')
                self.assertEqual(self.archive_write(port, path, 'create', operation, plaintext), 409)
                self.assertEqual(len(origin.puts), 2)

            del origin.responses[second]
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                self.assertEqual(self.archive_write(port, path, 'cancel', operation), 204)
                self.assertEqual(set(origin.tombstones), {first, second})
                self.assertEqual(self.archive_write(port, path, 'cancel', operation), 204)
                self.assertEqual(origin.deletes, [first, second, first, second])
                self.assertEqual(list(origin.responses), [unrelated])
                self.assertEqual(self.request(port, 'GET', path)[0], 404)

    def test_published_archive_deletion_recovers_after_restart(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        doc = DOCUMENTS + '/delete-me'
        path = doc + '/content'
        operation = '6' * 32
        plaintext = b'published\0\xfe' * 400
        unrelated = '/objects/' + 'b' * 64
        with self.origin() as (origin, base):
            with self.engine(base, CDSE_HTTPS_STORAGE_WRITE='1') as port:
                self.storage(port, 'POST', 'local', self.local)
                self.assertEqual(self.request(port, 'POST', doc,
                                              {'*resourceInfo': 'fixture'}, file=plaintext)[0], 201)
                objects = {'/objects/' + p.name: (200, p.read_bytes(), {}) for p in self.local.iterdir()}
                self.assertEqual(len(objects), 2)
                origin.responses.update(objects)
                origin.responses[unrelated] = (200, b'unrelated', {})
                self.storage(port, 'PUT', 'https-archive', base)
                self.assertEqual(self.request(port, 'DELETE', path)[0], 400)
                self.assertIn(self.request(port, 'DELETE', path, operation=operation, certificate=False)[0], (401, 403))
                if not enabled:
                    self.assertEqual(self.request(port, 'DELETE', path, operation=operation)[0], 503)
                    self.assertEqual(origin.requests, [])
                    self.assertEqual(origin.deletes, [])
                    return
                damaged = next(iter(objects))
                origin.responses[damaged] = (200, b'foreign', {})
                self.assertEqual(self.request(port, 'DELETE', path, operation=operation)[0], 503)
                self.assertEqual(origin.deletes, [])
                origin.responses[damaged] = objects[damaged]
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, plaintext))

                origin.lost_deletes.add(1)
                origin.fail_deletes.add(2)
                self.assertEqual(self.request(port, 'DELETE', path, operation=operation)[0], 503)
                self.assertEqual(set(origin.deletes), set(objects))
                first, second = origin.deletes
                self.assertNotIn(first, origin.responses)
                self.assertEqual(origin.responses[second], objects[second])
                for method in ('GET', 'HEAD'):
                    self.assertEqual(self.request(port, method, path)[0], 404)
                self.assertEqual(self.archive_write(port, path, 'create', '7' * 32, PLAINTEXT), 409)
                self.assertEqual(self.archive_write(port, path, 'cancel', operation), 409)

            with self.engine(base, CDSE_HTTPS_STORAGE_WRITE='1') as port:
                self.assertEqual(self.request(port, 'DELETE', path, operation=operation)[0], 204)
                self.assertEqual(set(origin.tombstones), set(objects))
                self.assertEqual(list(origin.responses), [unrelated])
                self.assertEqual(len(origin.deletes), 4)
                self.assertEqual(self.archive_write(port, path, 'create', '7' * 32, PLAINTEXT), 201)
                self.assertEqual(self.request(port, 'DELETE', path, operation=operation)[0], 204)
                self.assertEqual(len(origin.deletes), 4)
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, PLAINTEXT))

    def test_archive_reads_columnfiles_and_raw_compatible_types(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        csv_doc = STORAGE + '/documentTypes/file.csv/documents/table'
        text_doc = STORAGE + '/documentTypes/file.txt/documents/text'
        count = 501 if enabled else 10
        source = [('first', 'second')] + [(f'first-{i}', f'second,{i}') for i in range(1, count + 1)]
        stream = io.StringIO()
        csv.writer(stream).writerows(source)
        with self.origin() as (origin, base), self.engine(base, CDSE_HTTPS_STORAGE_WRITE='1') as port:
            self.storage(port, 'POST', 'local', self.local)
            self.assertEqual(self.request(port, 'POST', csv_doc, {'*resourceInfo': 'fixture'},
                                          file=stream.getvalue().encode(), timeout=120)[0], 201)
            csv_parts = list(self.local.iterdir())
            self.assertEqual(len(csv_parts), 4 if enabled else 2)
            status, _, local = self.request(port, 'GET', csv_doc + '/content', {'outputType': 'csv'}, timeout=120)
            self.assertEqual(status, 200)
            self.assertEqual([tuple(row[1:]) for row in csv.reader(io.StringIO(local.decode()))], source)
            self.assertEqual(self.request(port, 'POST', text_doc, {'*resourceInfo': 'fixture'}, file=PLAINTEXT)[0], 201)
            for payload in self.local.iterdir():
                origin.responses['/objects/' + payload.name] = (200, payload.read_bytes(), {})
            self.storage(port, 'PUT', 'https-archive', base)
            path = csv_doc + '/content'
            self.assertEqual(self.request(port, 'DELETE', path)[0], 405)
            parser = STORAGE + '/documentTypes/script.python/documents/unsupported/content'
            self.assertEqual(self.request(port, 'GET', parser)[0], 415)
            status, headers, body = self.request(port, 'GET', path, {'outputType': 'csv'}, timeout=120)
            if not enabled:
                self.assertEqual(status, 503)
                self.assertEqual(origin.requests, [])
                return
            self.assertEqual(status, 200)
            self.assertIn('text/csv', headers['Content-Type'])
            self.assertEqual([tuple(row[1:]) for row in csv.reader(io.StringIO(body.decode()))], source)
            self.assertEqual(self.request(port, 'HEAD', path, timeout=120)[::2], (200, b''))
            self.assertEqual(self.request(port, 'GET', text_doc + '/content')[::2], (200, PLAINTEXT))
            part = '/objects/' + csv_parts[-1].name
            valid = origin.responses.pop(part)
            self.assertEqual(self.request(port, 'GET', path)[0], 503)
            origin.responses[part] = (200, valid[1][:-1] + bytes([valid[1][-1] ^ 1]), {})
            self.assertEqual(self.request(port, 'HEAD', path)[0], 503)

    def test_read_only_deployment_cutover_and_rollback(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        document = DOCUMENTS + '/deployment-canary'
        content = document + '/content'
        with self.origin() as (origin, base):
            with self.engine() as port:
                self.storage(port, 'POST', 'local', self.local)
                status, _, _ = self.request(port, 'POST', document,
                                            {'*resourceInfo': 'deployment canary'}, file=PLAINTEXT)
                self.assertEqual(status, 201)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
            payload, = self.local.iterdir()
            sealed = payload.read_bytes()
            key = '/objects/' + payload.name
            origin.responses[key] = (200, sealed, {})

            config = self.root / 'archive-config'
            config.mkdir(mode=0o700)
            scopes = config / 'scopes.tsv'
            self.write_scopes(scopes, ('EngineOrg', 'ArchiveStorage', base, CERTS / 'ca.pem',
                                      self.chain, CERTS / 'engineAdmin.key'))
            with self.engine(CDSE_HTTPS_STORAGE_SCOPES_FILE=str(scopes)) as port:
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(origin.requests, [])
                self.storage(port, 'PUT', 'https-archive', base)
                if enabled:
                    self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                    self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                    self.assertEqual(origin.requests, [key, key])
                    self.assertTrue(all(origin.client_certificates))
                else:
                    self.assertEqual(self.request(port, 'GET', content)[0], 503)
                    self.assertEqual(origin.requests, [])

                del origin.responses[key]
                status, _, body = self.request(port, 'GET', content)
                self.assertEqual(status, 503)
                self.assertNotIn(PLAINTEXT, body)
                self.assertEqual(payload.read_bytes(), sealed)
                requests = origin.requests[:]
                self.storage(port, 'PUT', 'local', self.local)
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(origin.requests, requests)

            with self.engine() as port:
                self.assertEqual(self.request(port, 'HEAD', content)[::2], (200, b''))
                self.assertEqual(self.request(port, 'GET', content)[::2], (200, PLAINTEXT))
                self.assertEqual(origin.requests, requests)

    def test_archive_read_and_refusal(self):
        enabled = os.environ.get('CDSE_TEST_HTTPS_ARCHIVE', 'enabled') == 'enabled'
        path = DOCUMENTS + '/archived/content'
        with self.origin() as (origin, base):
            with self.engine(base) as port:
                self.storage(port, 'POST', 'local', self.local)
                status, _, _ = self.request(port, 'POST', DOCUMENTS + '/archived',
                                            {'*resourceInfo': 'archive fixture'}, file=PLAINTEXT)
                self.assertEqual(status, 201, 'raw document registration failed')
                payload, = self.local.iterdir()
                sealed = payload.read_bytes()
                key = '/objects/' + payload.name
                self.assertEqual(self.request(port, 'GET', path)[::2], (200, PLAINTEXT))
                self.storage(port, 'PUT', 'https-archive', base)
                self.assertEqual(self.archive_write(port, path, 'create', '5' * 32, PLAINTEXT), 405)
                self.assertEqual(origin.puts, [])
                self.assertEqual(self.request(port, 'GET', DOCUMENTS + '/absent/content')[0], 404)
                self.assertEqual(self.request(port, 'DELETE', DOCUMENTS + '/archived')[0], 404)
                self.assertEqual(self.request(port, 'DELETE', path)[0], 405)
                self.assertIn(self.request(port, 'GET', path, certificate=False)[0], (401, 403))
                self.assertEqual(origin.requests, [])

                origin.responses[key] = (200, sealed, {})
                status, headers, body = self.request(port, 'GET', path)
                if not enabled:
                    self.assertEqual(status, 503)
                    self.assertNotIn(PLAINTEXT, body)
                    self.assertEqual(origin.requests, [])
                    return
                self.assertEqual((status, body), (200, PLAINTEXT))
                self.assertEqual(headers.get('Cache-Control'), 'no-store')
                self.assertEqual(self.request(port, 'HEAD', path)[::2], (200, b''))
                self.assertEqual(origin.requests, [key, key])
                for response in ((404, b'', {}), (200, b'wrong', {}), (200, b'x' * 16385, {}),
                                 (200, sealed[:-1], {'Content-Length': str(len(sealed))}),
                                 (302, b'', {'Location': base + 'other'})):
                    with self.subTest(status=response[0], size=len(response[1])):
                        origin.responses[key] = response
                        status, _, body = self.request(port, 'GET', path)
                        self.assertEqual(status, 503)
                        self.assertNotIn(PLAINTEXT, body)
                        self.assertEqual(origin.requests[-1], key)
                origin.responses[key] = (200, sealed, {})
                self.storage(port, 'PUT', 'https-archive', base + 'different/')
                requests = origin.requests[:]
                self.assertEqual(self.request(port, 'GET', path)[0], 503)
                self.assertEqual(origin.requests, requests)
                self.storage(port, 'PUT', 'https-archive', base)
            with self.engine(base, CDSE_HTTPS_STORAGE_CA_FILE=None) as port:
                self.assertEqual(self.request(port, 'GET', path)[0], 503)
            self.assertEqual(origin.requests, requests)
            self.assertEqual(payload.read_bytes(), sealed)


if __name__ == '__main__':
    unittest.main()
