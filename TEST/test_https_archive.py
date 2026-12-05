#!/usr/bin/env python3
"""Exercise the optional archive through the DEBUG engine and a local TLS origin."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import socket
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
    def origin(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERTS / 'server.pem', CERTS / 'server.key')
        context.load_verify_locations(CERTS / 'ca.pem')
        context.verify_mode = ssl.CERT_REQUIRED
        with ThreadingHTTPServer(('127.0.0.1', 0), ArchiveOrigin) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.responses = {}
            server.requests = []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield server, f'https://localhost:{server.server_port}/objects/'
            finally:
                server.shutdown()
                thread.join(timeout=5)

    @contextmanager
    def engine(self, base, **overrides):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        env = dict(os.environ, **self.environment, CDSE_HTTPS_STORAGE_BASE_URL=base,
                   CDSE_DEBUG_TEST_HTTPS_PORT=str(port))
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

    def storage(self, port, method, kind, path):
        status, _, _ = self.request(port, method, STORAGE, {
            'newOrgKey': AUTH['orgKey'], '*resourceInfo': 'archive fixture', '*location': 'fixture',
            '*type': kind, '*accessPath': str(path), '*accessUser': 'undefined', '*accessPassword': 'undefined',
        })
        self.assertEqual(status, 201 if method == 'POST' else 200, 'storage registration failed')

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
                status, _, _ = self.request(port, 'POST', DOCUMENTS + '/multipart',
                                            {'*resourceInfo': 'archive fixture'}, file=b'x' * 4501)
                self.assertEqual(status, 201, 'multipart fixture registration failed')
                self.storage(port, 'PUT', 'https-archive', base)
                self.assertEqual(self.request(port, 'GET', DOCUMENTS + '/multipart/content')[0], 503)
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
