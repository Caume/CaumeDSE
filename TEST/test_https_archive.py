#!/usr/bin/env python3
"""Exercise the optional archive through the DEBUG engine and a local TLS origin."""
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode


CERTS = Path(__file__).resolve().parent / 'testCertAuth'
SERVER = Path('./CaumeDSE-debug-tests').resolve()
FIXTURE = Path('./reprotect-fixture').resolve()
STORAGE = '/organizations/EngineOrg/storage/ArchiveStorage'
DOCUMENTS = STORAGE + '/documentTypes/file.raw/documents'
AUTH = dict(userId='EngineAdmin', orgId='EngineOrg', orgKey='fixture-source-key')
PLAINTEXT = b'archive fixture\0\x93\n'


class ArchiveOrigin(BaseHTTPRequestHandler):
    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            self.close_connection = True

    def do_GET(self):
        self.server.requests.append(self.path)
        self.server.client_certificates.append(self.connection.getpeercert(binary_form=True))
        if self.server.observe:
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
        result = subprocess.run([FIXTURE, self.data, 'init-test-engine'],
                                env=dict(os.environ, CDSE_DEFAULT_ENC_ALG='aes-256-cbc'),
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
            server.client_certificates = []
            server.observe = None
            server.delays = {}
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

    def request(self, port, method, path, fields=None, *, file=None, certificate=True):
        query = urlencode(dict(AUTH, **(fields or {})))
        headers = {}
        if file is not None:
            boundary = b'caumedse-archive-fixture'
            body = b''.join(b'--' + boundary + b'\r\nContent-Disposition: form-data; name="' + name.encode() +
                           b'"\r\n\r\n' + value.encode() + b'\r\n'
                           for name, value in dict(AUTH, newOrgKey=AUTH['orgKey'], **(fields or {})).items())
            body += (b'--' + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="fixture.raw"\r\n'
                     b'Content-Type: application/octet-stream\r\n\r\n' + file + b'\r\n--' + boundary + b'--\r\n')
            headers['Content-Type'] = 'multipart/form-data; boundary=' + boundary.decode()
        else:
            body = None
            path = f'{path}?{query}'
        client = http.client.HTTPSConnection('localhost', port, timeout=12, context=self.client if certificate else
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
