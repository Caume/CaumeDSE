# CaumeDSE web admin sample

The sample runs one offline operation through the installed CLI,
`reprotect-columnfile --dry-run`. Use it to verify a private exported
ColumnFile with a selected source key, target key, and target AES profile.
It displays the verified row counts. See the [CLI inventory](CLI_INVENTORY.md)
for the remaining workflows tracked in TODO #156.

## Set up an offline workspace

Use one trusted local operator account on Linux, Python 3.10 or newer, and a
current CaumeDSE installation. Stop writers and use a standalone SQLite
export in rollback-journal mode. The sample accepts exports up to 16 MiB and
runs one verification at a time, with a 45-second limit.

Create a private workspace in a directory controlled by your account. Keep
the workspace and its ancestors under trusted local administration and leave
the registered files in place while the sample runs. Key files, exports, and
the token stay in this directory. Prepare the workspace on the host.

```sh
umask 077
workspace="$(mktemp -d)"
install -m 0600 /path/to/exported-column.sqlite "$workspace/column.sqlite"
install -m 0600 /path/to/current-key-file "$workspace/source.key"
install -m 0600 /path/to/intended-key-file "$workspace/target.key"
python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$workspace/operator.token"
cat > "$workspace/catalog.json" <<'JSON'
{
  "databases": {"offline-export": "column.sqlite"},
  "keys": {"current": "source.key", "intended": "target.key"}
}
JSON

python3 samples/web-admin/server.py \
  --workspace "$workspace" \
  --admin /path/to/install/cdse/bin/caumedse-admin
```

Open the loopback URL printed by the server in a browser on the same host.
Paste the contents of `operator.token` to unlock. Select the export and
key aliases, choose the profile, confirm that writers are stopped, and run
verification. Use **Lock workspace** to clear the UI’s token and results.
Stop the server when finished. The sample serves a single local operator
over loopback on `127.0.0.1`. Use it directly on that host.

The browser sends aliases and an offline confirmation. The worker validates
them against the private catalog and invokes fixed CLI arguments with the
host-resolved path as the confirmed scope. Every API operation requires the
token, and dry-run requests also require the exact local browser origin.
Only verified counts, exit status, and short error messages are returned.
If a run is refused, inspect the export, key references, and profile on
the host before retrying. For CLI diagnostics, use the equivalent dry run
from the [re-protection runbook](../../README.md#explicit-key-rotation-and-re-protect-workflow).

To exercise the sample with synthetic ColumnFiles, run the installed-command
suite after building the CLI and fixture.

```sh
make caumedse-admin reprotect-fixture
python3 TEST/test_reprotect_cli.py --admin ./caumedse-admin --fixture ./reprotect-fixture
```
