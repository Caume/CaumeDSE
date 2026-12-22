#!/usr/bin/env python3
"""Single-operator loopback sample for offline ColumnFile verification."""
import argparse
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from threading import Lock


HERE = Path(__file__).resolve().parent
PROFILES = ("aes-256-gcm", "aes-256-cbc")
MAX_REQUEST = 4096
MAX_DATABASE = 16 * 1024 * 1024
CLI_TIMEOUT = 45
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
FIELDS = {"database", "sourceKey", "targetKey", "profile", "confirmedOffline"}
SUMMARY = re.compile(
    rb"dry-run verified: dataRows=([0-9]{1,10}) metaRows=([0-9]{1,10}) "
    rb"protectedValueRows=([0-9]{1,10}); source unchanged\n"
)


class Workspace:
    def __init__(self, root, admin):
        self.root = Path(root).absolute()
        info = self.root.lstat()
        if (self.root != self.root.resolve() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("workspace must be a canonical, owner-only directory (0700)")
        self.identity = (info.st_dev, info.st_ino)
        self.admin = Path(admin).resolve(strict=True)
        if not self.admin.is_file() or not os.access(self.admin, os.X_OK):
            raise ValueError("provide the installed caumedse-admin executable")
        token = self.private_file("operator.token", 128).read_bytes().removesuffix(b"\n")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}", token):
            raise ValueError("operator.token must contain a 32-byte URL-safe token")
        self.authorization = b"Bearer " + token
        self.catalog = json.loads(self.private_file("catalog.json", 65536).read_bytes())
        if not isinstance(self.catalog, dict) or self.catalog.keys() != {"databases", "keys"}:
            raise ValueError("catalog must define databases and keys")
        for entries in self.catalog.values():
            if not isinstance(entries, dict) or not entries or len(entries) > 100:
                raise ValueError("each catalog section must contain 1 to 100 entries")
            for alias, filename in entries.items():
                if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", alias):
                    raise ValueError("invalid catalog alias")
                if (not isinstance(filename, str)
                        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}", filename)
                        or filename in {"catalog.json", "operator.token"}):
                    raise ValueError("catalog entries must name files in the workspace")
        if set(self.catalog["databases"].values()) & set(self.catalog["keys"].values()):
            raise ValueError("database and key entries must reference distinct files")
        self.worker = Lock()

    def private_file(self, name, limit):
        path = self.root / name
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or not 0 < info.st_size <= limit):
            raise ValueError("unsafe workspace file")
        return path

    def arguments(self, request):
        if (not isinstance(request, dict) or request.keys() != FIELDS
                or request["confirmedOffline"] is not True
                or any(not isinstance(request[field], str) for field in FIELDS - {"confirmedOffline"})):
            raise ValueError("choose a database, both keys, and a profile, then confirm offline scope")
        databases, keys = self.catalog["databases"], self.catalog["keys"]
        if (request["database"] not in databases or request["sourceKey"] not in keys
                or request["targetKey"] not in keys or request["profile"] not in PROFILES):
            raise ValueError("choose only the listed database, keys, and target profile")
        info = self.root.lstat()
        if (self.root != self.root.resolve() or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700
                or (info.st_dev, info.st_ino) != self.identity):
            raise ValueError("workspace directory changed")
        database = self.private_file(databases[request["database"]], MAX_DATABASE)
        source = self.private_file(keys[request["sourceKey"]], 256)
        target = self.private_file(keys[request["targetKey"]], 256)
        for suffix in ("-wal", "-shm", "-journal"):
            if os.path.lexists(str(database) + suffix):
                raise ValueError("database must be a standalone SQLite export without sidecars")
        with database.open("rb") as stream:
            header = stream.read(20)
        if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
            raise ValueError("database must be a standalone SQLite export in rollback-journal mode")
        return [
            str(self.admin), "reprotect-columnfile", "--dry-run", "--database", str(database),
            "--confirmed-scope", str(database), "--source-key-file", str(source),
            "--target-key-file", str(target), "--target-profile", request["profile"],
        ]


class AdminHandler(BaseHTTPRequestHandler):
    # The sample never logs request paths, headers, or CLI diagnostics.
    def log_message(self, format, *args):
        pass

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def send_body(self, status, content_type, data):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        # Keep the origin on same-origin fetch POSTs.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def reply(self, status, **body):
        self.send_body(status, "application/json", json.dumps(body).encode("utf-8"))

    def verify_host(self):
        if self.headers.get_all("Host") == [self.server.authority]:
            return True
        self.reply(403, error="Use the local address printed by the server.")
        return False

    def authorize(self):
        headers = self.headers.get_all("Authorization", [])
        if len(headers) == 1 and compare_digest(headers[0].encode("latin-1"), self.server.workspace.authorization):
            return True
        self.reply(401, error="Enter the operator token.")
        return False

    def do_GET(self):
        if not self.verify_host():
            return
        if self.path in ASSETS:
            name, content_type = ASSETS[self.path]
            self.send_body(200, content_type, (HERE / name).read_bytes())
        elif self.path == "/api/catalog":
            if self.authorize():
                catalog = self.server.workspace.catalog
                self.reply(200, databases=sorted(catalog["databases"]), keys=sorted(catalog["keys"]),
                           profiles=PROFILES)
        else:
            self.reply(404, error="Page unavailable.")

    def do_POST(self):
        if not self.verify_host():
            return
        if self.path != "/api/columnfile/dry-run":
            self.reply(404, error="Operation unavailable.")
            return
        if self.headers.get_all("Origin") != [f"http://{self.server.authority}"]:
            self.reply(403, error="Submit the dry run from the local admin page.")
            return
        if not self.authorize():
            return
        if self.headers.get_all("Content-Type") != ["application/json"] or self.headers.get_all("Transfer-Encoding"):
            self.reply(415, error="Send a JSON request body.")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,4}", lengths[0]) or not 0 < int(lengths[0]) <= MAX_REQUEST:
            self.reply(400, error="Invalid request length.")
            return
        try:
            request = json.loads(self.rfile.read(int(lengths[0])))
        except (UnicodeError, ValueError, RecursionError):
            self.reply(400, error="Invalid JSON request.")
            return
        workspace = self.server.workspace
        if not workspace.worker.acquire(blocking=False):
            self.reply(409, error="A dry run is already in progress.")
            return
        try:
            self.dry_run(workspace, request)
        finally:
            workspace.worker.release()

    def dry_run(self, workspace, request):
        try:
            argv = workspace.arguments(request)
        except OSError:
            self.reply(400, error="A selected workspace file is unavailable or unsafe.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        try:
            result = subprocess.run(argv, cwd=workspace.root, env={"PATH": os.defpath, "LANG": "C"},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=CLI_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            self.reply(504, error="The dry run exceeded the time limit.")
            return
        except OSError:
            self.reply(502, error="Could not start the installed CLI.")
            return

        if result.returncode != 0:
            self.reply(422, error="The CLI refused the dry run. Verify the export, keys, and profile on the host.",
                       exitCode=result.returncode)
            return
        match = SUMMARY.fullmatch(result.stdout)
        if not match:
            self.reply(502, error="The CLI returned an unexpected result.")
            return
        data, metadata, protected = (int(value) for value in match.groups())
        self.reply(200, exitCode=0, dataRows=data, metaRows=metadata, protectedValueRows=protected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, help="private directory containing the catalog and exports")
    parser.add_argument("--admin", required=True, help="path to the installed caumedse-admin")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        workspace = Workspace(args.workspace, args.admin)
        server = ThreadingHTTPServer(("127.0.0.1", args.port), AdminHandler)
    except (OSError, ValueError, OverflowError):
        parser.error("check the private workspace, catalog, operator token, CLI executable, and port")
    with server:
        server.workspace = workspace
        server.authority = f"127.0.0.1:{server.server_port}"
        print(f"http://{server.authority}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
