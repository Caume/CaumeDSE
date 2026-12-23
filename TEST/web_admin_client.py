"""Loopback client for installed-CLI web sample tests."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import select
import subprocess
import sys


@contextmanager
def serve_web_admin(test, root, admin, catalog):
    token = secrets.token_urlsafe(32)
    for name, contents in {"operator.token": token + "\n", "catalog.json": json.dumps(catalog)}.items():
        path = root / name
        path.write_text(contents)
        path.chmod(0o600)
    script = Path(__file__).resolve().parents[1] / "samples/web-admin/server.py"
    with subprocess.Popen([sys.executable, str(script), "--workspace", str(root),
                           "--admin", admin, "--port", "0"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as server:
        try:
            test.assertTrue(select.select([server.stdout], [], [], 5)[0], "web sample did not start")
            origin = server.stdout.readline().strip()
            test.assertRegex(origin, r"^http://127\.0\.0\.1:[0-9]+$")
            port = int(origin.rsplit(":", 1)[1])
            authorization = {"Authorization": f"Bearer {token}"}

            def request(method, path, payload=None, *, download=False, **headers):
                conn = HTTPConnection("127.0.0.1", port, timeout=60)
                try:
                    conn.request(method, path, payload, headers)
                    response = conn.getresponse()
                    data = response.read()
                    test.assertEqual(response.getheader("Cache-Control"), "no-store")
                    test.assertEqual(response.getheader("Referrer-Policy"), "same-origin")
                    if download and response.status == 200:
                        test.assertEqual(response.getheader("Content-Type"), "application/octet-stream")
                        test.assertEqual(response.getheader("Content-Disposition"), 'attachment; filename="cell.bin"')
                        test.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
                        return response.status, data
                    for value in (token, str(root), "fixture-source-key", "fixture-target-key", "fixture-alpha"):
                        test.assertNotIn(value.encode(), data)
                    return response.status, data
                finally:
                    conn.close()

            def post(path, payload, expected=200, *, download=False, **headers):
                context = {"Origin": origin, "Content-Type": "application/json"} | authorization | headers
                status, data = request("POST", path, json.dumps(payload), download=download, **context)
                test.assertEqual(status, expected, None if download else data)
                return data if download else json.loads(data)

            yield request, authorization, post
        finally:
            server.terminate()
            try:
                server.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.communicate()
