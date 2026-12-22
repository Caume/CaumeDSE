# CaumeDSE web admin sample

The sample runs `reprotect-columnfile --dry-run` and stages a verified
checkpoint with `reprotect-columnfile --commit`. Both operations use a
private exported ColumnFile, a source key, a target key, and a target AES
profile. It displays the verified row counts. See the [CLI inventory](CLI_INVENTORY.md)
for the remaining workflows tracked in TODO #156.

## Set up an offline workspace

Use one trusted local operator account on Linux, Python 3.10 or newer, and a
current CaumeDSE installation. Stop writers and use a standalone SQLite
export in rollback-journal mode. The sample accepts exports up to 16 MiB and
runs one operation at a time, with a 45-second limit per invocation.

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

## Stage and check a checkpoint

1. Run verification and review the inputs and returned row counts. Save
   the checkpoint ID shown in the status form. The review expires five
   minutes after the dry run and allows one staging attempt with separate
   operator confirmation. A new dry run replaces that review. Restarting
   the server also clears an unconsumed review.
2. Confirm staging while writers are still stopped. The server checks
   that the export and both key files match the reviewed bytes. It
   reserves a private host directory, then passes an unused output path
   to the installed CLI. The source stays unchanged.
3. Check the result by ID if the response is lost or after restarting the
   web sample. A verified checkpoint contains `before.sqlite`,
   `after.sqlite`, and the CLI status in the host directory
   `checkpoint-<id>/files/` within the workspace. Status lookup checks the
   staged files against the saved verification receipt. Treat an incomplete
   checkpoint as unavailable for use. Preserve its files, inspect the
   failure on the host, and start a new review for a new staging attempt.
   A repeated submission of an approved ID cannot overwrite its files.

The browser sends aliases and an offline confirmation. The worker validates
them against the private catalog and invokes fixed CLI arguments with the
host-resolved path as the confirmed scope. Every API operation requires the
token, and POST requests also require the exact local browser origin.
The API returns counts, status, and short error messages. Checkpoint
artifacts stay on the host.
If a run is refused, inspect the export, key references, and profile on
the host before retrying. For CLI diagnostics, use the equivalent dry run
from the [re-protection runbook](../../README.md#explicit-key-rotation-and-re-protect-workflow).

To exercise the sample with synthetic ColumnFiles, run the installed-command
suite after building the CLI and fixture.

```sh
make caumedse-admin reprotect-fixture
python3 TEST/test_reprotect_cli.py --admin ./caumedse-admin --fixture ./reprotect-fixture
```
