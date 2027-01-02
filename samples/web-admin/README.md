# CaumeDSE web admin sample

The sample verifies offline exports with `reprotect-columnfile --dry-run`
and `reprotect-storage --dry-run`. It can stage verified checkpoints
with the corresponding `--commit` commands and resume interrupted
whole-storage checkpoints with `reprotect-storage --resume`. It also
verifies scoped witness checkpoints with `context-checkpoint-verify`. See the
[CLI inventory](CLI_INVENTORY.md) for the remaining workflows in TODO #156.

## Set up an offline workspace

Use one trusted local operator account on Linux, Python 3.10 or newer, and a
current CaumeDSE installation. For re-protection, stop writers and use
standalone SQLite exports in rollback-journal mode. The sample accepts
ColumnFiles up to 16 MiB and runs one operation at a time, with a 45-second
limit per invocation.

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

## Stage and check a ColumnFile checkpoint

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

## Verify and stage a whole-storage export

Prepare a complete, offline flat export as described in the
[re-protection runbook](../../README.md#explicit-key-rotation-and-re-protect-workflow).
Place it in a private directory directly under the workspace. Include
`ResourcesDB`, `RolesDB`, `LogsDB`, and every registered payload. Use an
owned `0700` directory with private, single-link regular files and no
SQLite sidecars. The sample accepts up to 256 files and 64 MiB total.
The installed CLI must support SQLite serialization.

Add a `storageExports` object alongside `keys` and any `databases` in
`catalog.json`, for example `"storageExports": {"offline-storage": "export"}`
for a workspace subdirectory named `export`. Restart the server to read
the new catalog. A workspace can contain just whole-storage exports and keys.

In **Whole-storage dry run**, select the storage alias, both keys, and the
source and target AES profiles. Confirm that writers are stopped and run
verification. The result shows the number of internal databases and payload
parts, plus the CLI's source profile counts. Save the checkpoint ID and
confirm staging while writers remain stopped. The review expires after
five minutes, and staging requires the same export inventory and key bytes.

The server allocates `storage-checkpoint-<id>/files/` under the workspace.
The installed CLI stages the `before/` and `after/` trees, binding, and status
there. For status lookup, choose **Whole storage** and enter the checkpoint ID.
The sample checks the staged trees and binding against the receipt before
reporting verification.

## Resume an interrupted whole-storage checkpoint

Keep the original export, key files, and checkpoint on the host. In the
whole-storage form, select the same export, keys, and profiles used for
staging. In **Checkpoint status**, choose **Whole storage**, enter the
original ID, and check its status. For an incomplete checkpoint, explicitly
confirm that writers are stopped and choose **Resume storage checkpoint**.

The server uses the original host-allocated output path. Before invoking
the CLI, it checks for a complete before snapshot matching the selected
export, a binding, and safe staged paths. The CLI checks the binding
against the supplied inputs. The sample refuses to resume checkpoints
that already have a web verification receipt. After a successful resume,
status lookup verifies the refreshed receipt. An interruption before the
binding and before snapshot are available requires a fresh staging attempt
under a new ID. Preserve the incomplete directory for inspection.

## Verify a witness checkpoint

Stop registry and witness writers. Prepare consistent private authority
directories and retrieve the current scoped record from independent custody
using the [custody runbook](../../HERRADURAKEX_AT_REST_PLAN.md#use-a-scoped-witness-custody-record-159).
Keep that record outside both restored authority directories. A workspace
can be dedicated to witness verification or combine it with the export
workflows.

Add an entry in `catalog.json` and restart the sample. Replace the scope
placeholders with the 32-character lowercase hexadecimal identifiers.
Directory and file values are names directly under the private workspace,
except `custodyFile`, which is a file inside `custodyDirectory`.
Use private, separate authority and custody directories and private key
and record files.

```json
{
  "witnessCheckpoints": {
    "restored-authorities": {
      "registryDirectory": "restored-registry",
      "witnessDirectory": "restored-witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "custodyDirectory": "custody",
      "custodyFile": "current",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>"
    }
  }
}
```

Select the alias in **Witness checkpoint verification**, confirm that the
authority writers are stopped and that the custody record is current,
and run verification. The sample reports the CLI result and keeps the
registry, catalog, and witness tokens on the host. A stale checkpoint is
reported as a mismatch. Check the retained record and restored pair on
the host before retrying.

### Preview witness key rotation

To enable a preview for an alias, add `"newWitnessKey": "proposed-witness.key"`
to its `witnessCheckpoints` entry and restart the sample. Store the fresh
proposed key in that private workspace file. Select the alias, confirm
that authority writers are stopped and custody is current, then choose
**Preview key rotation**.

The sample calls the read-only `context-witness-key-preview` command and
displays the current key ID, proposed key ID, and rotation digest for review.
The raw keys and witness tokens stay on the host. The preview leaves the
checkpoint and custody files unchanged.

### Stage an approved witness key rotation

Add `"stagingDirectory": "staged-witness"` to the same checkpoint alias as
`newWitnessKey` and restart the sample. Choose an unused directory name
directly under the workspace. Give each configured rotation its own
destination, separate from configured authorities, custody, keys, and exports.

Review and independently retain the preview digest. Select the same alias,
enter the approved digest, and confirm that authority writers are stopped and
custody is current. **Stage replacement witness** invokes
`context-witness-key-stage` and shows the verified rotation receipt.
The CLI publishes the replacement under the configured name. Keep serving
readers from the current witness until the separate cutover is approved.

After an interrupted or lost response, submit the same alias and independently
retained digest. The CLI confirms an existing exact staged copy and refuses a
conflicting destination. For recovery and cutover on the host, follow the
[staging runbook](../../HERRADURAKEX_AT_REST_PLAN.md#stage-an-approved-witness-key-rotation-147-phase-71).

### Retain the staged witness key ID

On the custody host, add `"allowKeyRetention": true` to the staged alias
and restart the sample. Keep the original authority and key references,
the staged destination, and the independently retained rotation digest
available until the cutover receipt is confirmed.

Stop readers, authority writers, and other custody writers. Select the alias,
enter the same approved digest, and separately confirm **Retain staged key ID**.
The CLI authenticates the staged witness and updates the key ID in the scoped
custody record. If the response is lost, retry with the same alias and digest.

Verify the staged witness with the proposed key and updated custody record
before configuring readers to use the new pair. Follow the
[custody publication procedure](../../HERRADURAKEX_AT_REST_PLAN.md#publish-an-approved-change-to-the-scoped-custody-record-159)
for service configuration and restart.

### Retain a witness checkpoint advance

Add `"checkpointApproval": "advance.approval"` to the checkpoint alias on
the custody host and restart the sample. Create that private file directly
under the workspace. Use this two-line format with a final newline.

```text
previous=<independently retained predecessor token>
approved=<reviewed successor token>
```

Use the exact 80-character lowercase hexadecimal tokens and a successor
one revision ahead. Prepare the approval from the independently retained
predecessor and the reviewed authority advance. See the
[custody publication procedure](../../HERRADURAKEX_AT_REST_PLAN.md#publish-an-approved-change-to-the-scoped-custody-record-159).

Stop readers, authority writers, and other custody writers. Select the
configured alias and choose **Load checkpoint approval**. Review the
revisions and approval fingerprint, then separately confirm **Retain
checkpoint advance**. The browser sends the fingerprint of the reviewed
approval. The CLI checks the exact transition, including current custody,
before changing the scoped record. Both tokens stay on the host.

If the response is lost, use the same alias and approval file to retry.
The CLI confirms the exact retained successor. If the approval file or
catalog entry changes, load it again and review the new fingerprint.

## Initialize copy installation tracking

Follow the [installation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
before preparing an allocation. Complete the shuffle and pair upgrades and
advance the witness after each. Configure the schema 1 entry as for copy
plan preparation below, using `copyInstallInitializations` with no
`planDigestFile`. Use the current v3 catalog pin in the approval and the
independently retained current witness token. Restart the server.

Stop readers and writers. Choose **Review initialization** and compare the
approved catalog pin, scope, approval digest, witness file and unused plan
path with your records. Confirm the upgrade and offline scope, then choose
**Initialize tracking**. The worker runs `context-copy-plan --init-install`
once and verifies the successor revision. Retain the new v4 catalog pin
independently. If the response is lost, inspect the manager pins and
reconcile the witness before proceeding.

Use the separate schema 2 `context-witness --advance PREVIOUS_TOKEN`
procedure and retain the new token. Reapprove the new catalog in the
allocation manifest and update the retained approval digest before preparing
a plan.

## Prepare a copy plan

Follow the [copy-plan handoff](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-plan-handoff-147-phase-18)
to create a schema 1 approval. Use the catalog example below under
`copyPlanPreparations` instead of `copyPlans` and omit `planDigestFile`.
Use a new plan filename in the private custody directory. Keep the original
approval, its independently retained SHA-256 and the original witness token.

Select the alias and choose **Review copy plan**. Compare the deployment,
organization, approval digest, witness file and destination with your records.
Stop all authority and storage readers and writers, confirm both checkboxes
and choose **Prepare plan**. The worker runs `context-copy-plan --prepare`
and checks the saved plan against the CLI receipt. Retain the displayed
digest independently. To check status, configure the entry below with that
digest and restart the server. If the response is lost, preserve the file
and follow the handoff procedure to review it before retaining a digest.

## Check a retained copy plan

Use the original schema 1 approval and signed allocation plan from the
[copy-plan handoff](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-plan-handoff-147-phase-18).
Keep the original witness token and independently retained SHA-256 digests
of the approval and plan in private files. Use lowercase hexadecimal and
an optional final newline. The approval must identify the same deployment,
organization and absolute paths as the configured workspace. Only the plan
file goes inside the private custody directory in this example.

```json
{
  "copyPlans": {
    "allocation": {
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "registryDirectory": "authority",
      "registryKey": "registry.key",
      "witnessDirectory": "witness",
      "witnessKey": "witness.key",
      "exportDirectory": "export",
      "custodyDirectory": "custody",
      "planFile": "allocation.plan",
      "approvalFile": "copy-approval.json",
      "approvalDigestFile": "approval.digest",
      "planDigestFile": "plan.digest",
      "witnessTokenFile": "w0.token"
    }
  }
}
```

Stop authority and storage readers and writers, select the alias, confirm
the offline state and choose **Check status**. The worker checks the pins
and runs `context-copy-plan --status`. **Ready to commit** means allocation
is pending. **Committed** means the registry change occurred. The witness
can still require a separate advance. The registry token shown is the
planned successor even when the allocation is pending. Use the original
evidence for any subsequent CLI action.

## Commit a copy plan

To authorize allocation, add the same retained plan entry shown above under
`copyPlanCommits` and restart the server. Stop authority and storage readers
and writers. Select the alias and choose **Review copy plan**. Compare the
original approval, witness file, retained plan digest, planned registry
token and catalog token with your records. Confirm the allocation and offline
state, then choose **Commit allocation**.

The worker checks status again before running `context-copy-plan --commit`.
If the evidence or allocation state changes, review it again. After an
interruption, check status with the original evidence. An exact retry
requires a fresh review. Keep the reported registry token for the separate
witness advance when the witness shows **advance required**.

## Advance the copy plan witness

For a committed schema 1 plan, copy the retained plan entry into
`copyPlanAdvances` and add `"approvedRegistryFile": "registry.token"`.
After independent approval, store the exact next registry token in that
private file as 146 lowercase hexadecimal characters with an optional
newline. Preserve the original witness file and restart the server.

Stop authority and storage readers and writers. Choose **Review copy plan**
and compare the committed state, plan digest, approved registry token,
catalog and witness state with your records. Confirm the advance and offline
state, then choose **Advance witness**. The worker rechecks status and
runs `context-copy-plan --advance-witness` with the approved token.
Retain the returned witness token independently. After a lost response,
review the same evidence again and repeat the advance to recover the
same token. The CLI reports **already advanced** on an exact retry.

## Check a legacy ColumnFile candidate

Use the [schema 2 approval](../../HERRADURAKEX_AT_REST_PLAN.md#legacy-copy-candidate-preflight-147-phase-19)
and retain its digest separately from the original allocation plan digest.
Copy the retained plan entry into `copyCandidates`, point the approval
fields to the schema 2 evidence and add `"candidateDirectory": "candidates"`
and `"organizationKey": "org.key"`. Keep the source directly inside the
configured export and the candidate in its own private directory. Restart
the server after changing the catalog.

Stop all readers and writers, select the approved alias, confirm the offline
state and choose **Verify candidate**. The worker runs `context-copy-plan
--check-candidate` and checks the receipt against the retained plan digest.
The result covers the complete legacy cell inventory at the time of review.
Publication remains disabled and context authentication is absent.

## Check a source ColumnFile registration

Use the [schema 3 approval](../../HERRADURAKEX_AT_REST_PLAN.md#source-registration-preflight-147-phase-20)
with the original plan and witness evidence. Copy the candidate entry into
`copyRegistrations` and point `approvalFile` and `approvalDigestFile` to the
schema 3 approval and its independently retained digest. Keep ResourcesDB
directly inside the configured export. Restart the server after changing
the catalog.

Stop readers and writers, select the registration, confirm the offline
state and choose **Verify registration**. The worker runs
`context-copy-plan --check-registration` and verifies the returned plan
and ResourcesDB digests. The result covers the selected source registration
and legacy candidate cells. Publication remains disabled and context
authentication is absent.

## Check a full source export

Use the [schema 4 approval](../../HERRADURAKEX_AT_REST_PLAN.md#source-export-inventory-147-phase-21).
Copy the source registration entry into `copyExports` and point the approval
fields to the schema 4 file and its independently retained digest. Keep the
original allocation plan, witness evidence and organization key. Restart
the server after changing the catalog.

Stop readers and writers, select the export, confirm the offline state and
choose **Verify export**. The worker runs `context-copy-plan --check-export`
and verifies the plan and ResourcesDB digests. Success confirms the selected
source registration, candidate cells, complete registered payload inventory
and registered file MACs. Publication remains disabled and context
authentication is absent.

## Check a staged destination registration

Use the [schema 5 approval](../../HERRADURAKEX_AT_REST_PLAN.md#destination-registration-preflight-147-phase-22).
Copy the source export entry into `copyDestinations` and point the approval
fields to the schema 5 file and its independently retained digest. Keep
the original plan and witness evidence. Place the staged `ResourcesDB`
beside the candidate ColumnFile in its private directory. Restart the
server after changing the catalog.

Stop readers and writers, select the destination, confirm the offline
state and choose **Verify destination**. The worker runs
`context-copy-plan --check-destination` and checks the returned plan,
source and staged database digests. Success confirms the full source
inventory and that the staged database adds only the approved registration.
Publication remains disabled and context authentication is absent.

## Prepare a copy publication plan

Follow the [schema 6 handoff](../../HERRADURAKEX_AT_REST_PLAN.md#durable-publication-intent-147-phase-23).
Commit the allocation and advance its witness first. Copy the destination
entry into `copyPublicationPreparations` and point the approval fields to
the schema 6 file and its independently retained digest. Keep the original
allocation plan and digest. Set `witnessTokenFile` to the private file
containing the current token returned by the advance. Add
`"publicationFile": "publication.plan"` for the unused filename in the
same custody directory as the allocation plan. Restart the server.

Stop readers and writers and choose **Review copy plan**. Check the approval,
allocation and database digests, destination map, witness file and output
path. Confirm both checkboxes and choose **Prepare publication plan**.
The worker runs `context-copy-plan --prepare-publication` and verifies the
saved plan against its receipt. Retain the publication plan digest
independently for status checks. If the response is lost, preserve
the file and follow the handoff procedure before retaining a digest.

## Check copy publication status

Copy the preparation entry into `copyPublications` and add
`"publicationDigestFile": "publication.digest"`. Store the independently
retained SHA-256 as 64 lowercase hex characters in that private workspace
file. Restart the server. Keep the original approval, allocation digest,
current witness token and signed plan in their configured locations.

Stop readers and writers, select the prepared plan, confirm offline access
and choose **Check status**. The worker verifies both plan digests and runs
`context-copy-plan --publication-status`. A current receipt displays the
allocation, publication and request digests. Publication remains disabled
and context authentication remains absent. Preserve the original evidence
if the check fails.

## Prepare a copy installation

Use the [installation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
after initializing tracking, committing the allocation, advancing its
witness and retaining the signed publication plan. Copy the complete
`copyPublications` entry into `copyInstallPreparations` and restart the
server. Keep the original schema 6 approval and both retained plan digests.

Stop readers and writers. Choose **Review installation** to run the
read-only publication check. Compare the catalog pin, plan and request
digests, destination map, database digests and witness file with your
records. Confirm the block and offline scope, then choose **Prepare
installation**. The worker runs `context-copy-plan --prepare-install`
and verifies that the catalog revision advanced once. This blocks catalog
access until completion or abort. The files stay in place.

Retain the new catalog pin independently. Use the runbook's CLI status
procedure with the separately approved current registry and catalog pins
if the response is lost. Advance the witness explicitly before completing
or aborting. Keep the original evidence for recovery.

## Check copy installation status

Use the [installation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
to independently review the current registry and catalog pins. Copy the
`copyInstallPreparations` entry into `copyInstallStatuses`, remove
`organizationKey` and add `"currentRegistryFile": "current.registry"`
and `"currentCatalogFile": "current.catalog"`. Store the approved pins
in separate private files as 146 and 80 lowercase hex characters,
respectively. Keep the original schema 6 approval, both plans and their
retained digests. Update the current pins and witness token file after
approved transitions. Restart the server after changing the configuration.

Stop readers and writers, select the installation, confirm offline access
and choose **Check status**. The worker runs `context-copy-plan --install-status`
and checks the returned catalog against the approved current pin. The
view reports the authenticated journal state and witness reconciliation.
It checks the journal even after the staged files have moved. A prepared
state confirms the journal entry only. Use the runbook for any witness
advance, completion or abort.

## Advance the installation witness

Copy the complete `copyInstallStatuses` entry into `copyInstallAdvances`
and restart the server. Use the independently approved current registry
and catalog pins and the retained witness token. Stop readers and writers.
Choose **Review installation** and compare the journal and witness states,
both plan digests, scope and pins with your records. Confirm both pins and
the offline scope, then choose **Advance witness**.

The worker rechecks installation status before running
`context-copy-plan --advance-install-witness`. Retain the returned token
independently and update the private witness token file before completing
or aborting the installation. Repeat the procedure with the approved
successor pins after completion or abort. If the response was lost, review
again with the original evidence and previous token. An already advanced
witness returns the same token on explicit retry.

## Complete a copy installation

After advancing the prepared witness, copy the `copyInstallStatuses`
entry into `copyInstallCompletions` and restart the server. Keep the
original plans and approval, the independently approved prepared pins
and the current retained witness token. Keep readers and writers stopped.

Choose **Review installation**. Compare the scope, plan digests and pins
with your records. The worker requires a prepared journal and current
witness at review and execution. Confirm the file changes and offline
scope, then choose **Complete installation**. The CLI installs the staged
column and replaces ResourcesDB. Retain the new catalog pin independently,
review the successor pins and advance the witness separately.

After interruption, inspect the journal with the approved current pins.
For a prepared job, repeat the review and completion with the original
evidence. For a completed job, verify the finished state and proceed to
witness advancement. Follow the [installation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
for recovery.

## Abort a copy installation

Use `copyInstallAborts` with the same entry as `copyInstallStatuses`.
Restart the server, keep readers and writers stopped and retain the
original evidence, approved prepared pins and current witness token.

Choose **Review installation** and compare the scope, digests and pins.
Confirm the abort and offline scope, then choose **Abort installation**.
The worker requires a prepared journal and current witness. The CLI
checks that the source files are original and the new target is absent.
A successful abort preserves the staged files and releases the catalog
block. Retain the successor catalog pin and advance the witness separately.

If interrupted, check the journal with independently approved current
pins. Follow the [installation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-publication-147-phase-25)
for recovery. Once files have moved, continue forward with completion.

## Preview a V2 copy allocation

Follow the [floor-2 preview runbook](../../HERRADURAKEX_AT_REST_PLAN.md#floor-2-v2-columnfile-copy-preview-147-phase-51).
Use the copy plan preparation fields under `copyV2Previews` with a private
schema 7 approval and its independently retained digest. Add
`"passwordFile": "source.password"` for the host-side source password.
Use the current witness token and an unused plan name in the separate
custody directory. Restart the server.

Stop readers and writers. Choose **Review copy plan** and check the scope,
source map, image digest, current pins, witness file and output path.
Confirm the preview and offline scope, then choose **Save preview**.
The worker runs `--preview-v2`, verifies the saved digest and checks
`--status-v2` for the proposed registry pin and current catalog and witness.
Retain the digest and review the proposed allocation independently. The
preview leaves authority and witness state unchanged. If the response is
lost, preserve the file and follow the runbook before retaining its digest.

## Check V2 copy allocation status

Use the [allocation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-allocation-147-phase-52).
Copy the preview entry into `copyV2Statuses`, remove `passwordFile` and
add `"planDigestFile": "retained.preview"`. Store the independently
retained preview digest as 64 lowercase hex characters in that private
file. Keep the original approval and witness token used for the preview.
Restart the server.

Stop readers and writers, select the preview, confirm offline access and
choose **Check status**. The worker verifies the saved digest and runs
`--status-v2`. It reports the allocation and witness states, registry
pin and catalog pin. A ready allocation has a current witness. A committed
allocation reports whether the witness needs advancing or has already
advanced. The check uses the signed preview even if the source image has
moved. Keep the original evidence for recovery.

## Commit a V2 copy allocation

Use the [allocation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-allocation-147-phase-52)
and copy the complete `copyV2Statuses` entry into `copyV2Commits`.
Restart the server and stop the engine and all readers and writers.
Keep the original approval, signed preview, independently retained digest
and original witness token.

Choose **Review copy plan**. Compare the scope, source image and digest,
preview digest, catalog and proposed registry pin with your records.
Confirm the allocation and offline scope, then choose **Commit allocation**.
The worker requires a ready allocation and current witness at review and
execution. The CLI rechecks the source before publishing the registry.
The worker verifies the returned pins and reports that witness advancement
is required. Retain and independently approve the new registry pin before
the separate witness advance. If the response is lost, check V2 status
with the original evidence before proceeding.

## Advance the V2 allocation witness

Copy the `copyV2Statuses` entry into `copyV2Advances` and add
`"approvedRegistryFile": "approved.registry"`. Store the independently
reviewed committed registry pin as 146 lowercase hex characters in that
private file. Keep the original preview, approval, digest and witness token.
Restart the server and stop the engine and all readers and writers.

Choose **Review allocation** and compare the committed state, preview
digest, registry and catalog pins with your records. Confirm the advance
and offline scope, then choose **Advance witness**. The worker checks the
approved pin against the committed allocation before running
`--advance-v2-witness`. Retain the returned token independently for binding
and staging. Keep the original token for the signed preview.

If the response is lost, review again with the same evidence. An already
advanced witness returns the same token on explicit retry. See the
[allocation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-allocation-147-phase-52).

## Verify a V2 copy target binding

Follow the [binding runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-copy-target-binding-147-phase-53).
Copy the `copyV2Statuses` entry into `copyV2Bindings` and add
`"currentWitnessTokenFile": "current.token"`. Store the independently
retained token from the witness advance as 80 lowercase hex characters in
that private file. Keep the original preview token in `witnessTokenFile`.
Restart the server and stop the engine and all readers and writers.

Select the committed preview, confirm offline access and choose **Verify
binding**. The worker checks the retained preview digest and calls
`--bind-v2` with both tokens. The CLI verifies the committed registry,
catalog and witnessed source map, then releases the in-memory binding.
The view reports the verified pins and current witness state. Keep both
tokens for staging.

## Stage a V2 copy image

Follow the [staging runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-v2-image-staging-147-phase-54).
Copy the `copyV2Bindings` entry into `copyV2Stages` and add
`"passwordFile": "source.password"`, `"targetPasswordFile": "target.password"`
and `"outputImage": "staged.sqlite"`. Use separate private password files
of 1–256 raw bytes in the workspace root. The output name must be unused
in the preview's private custody directory. Restart the server.

Stop the engine and all readers and writers. Choose **Review copy plan**.
Check the source, preview digest, registry and catalog pins, witness files,
password filenames and output path. Confirm staging and offline scope,
then choose **Stage image**. The worker verifies the binding again, runs
`--stage-v2` and compares the saved image digest with the CLI receipt.
Retain the digest independently for approval. If the response is lost,
preserve the image for inspection and use a new path for any restaging.

## Approve a staged V2 image

Follow the [receipt runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-v2-image-receipts-147-phase-55).
Copy the `copyV2Stages` entry into `copyV2Approvals` and replace
`outputImage` with `"stagedImage": "staged.sqlite"`. Add
`"imageDigestFile": "image.digest"` and `"imageReceipt": "copy.receipt"`.
Store the independently retained image SHA-256 as 64 lowercase hex
characters in the private digest file. Keep the image and receipt in the
preview's custody directory. Restart the server.

Stop the engine and all readers and writers. Choose **Review staged image**.
Compare the source, staged image and preview digests, pins, witness and
password files, and receipt path with your records. Confirm approval and
offline scope, then choose **Approve image**. The worker runs
`--approve-staged-v2` and checks the saved receipt against the CLI digest.
Retain the receipt digest independently for verification.

After a lost response, review the existing receipt digest and retry with
the original evidence. The CLI rechecks both images and preserves an
exact receipt. Use a new path for a different approval.

## Verify a staged V2 image

Follow the [receipt runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-floor-2-v2-image-receipts-147-phase-55).
Copy the `copyV2Approvals` entry into `copyV2Verifications` and add
`"receiptDigestFile": "receipt.digest"`. Store the independently
retained receipt SHA-256 as 64 lowercase hex characters in that private
file. Keep both password files, both witness tokens and the original
approval, preview, staged image and receipt. Restart the server.

Stop the engine and all readers and writers. Select the approved image,
confirm offline access and choose **Verify image and receipt**. The worker
checks the retained digests and runs `--verify-staged-v2`. The CLI
authenticates the receipt and compares the source and staged images.
The view reports both digests. Verification leaves the files in place.

## Prepare V2 image promotion

Follow the [promotion runbook](../../HERRADURAKEX_AT_REST_PLAN.md#guarded-floor-2-v2-image-promotion-147-phase-56).
Copy the `copyV2Verifications` entry into `copyV2PromotionPreparations`
and remove both password fields. Add `"destinationDirectory": "promotion-custody"`,
`"destinationImage": "copy.sqlite"` and `"promotionIntent": "promotion.intent"`.
Create the private destination directory in the workspace root on the same
filesystem as the preview custody directory. Keep the image, receipt and intent
in preview custody. Leave the destination and its SQLite sidecars absent.
Restart the server.

Stop the engine and all readers and writers. Choose **Review promotion**
and compare the retained digests, pins, staged image, destination and
intent path. Confirm the intent and offline scope, then choose **Prepare
intent**. The worker runs `--prepare-promotion-v2` and verifies the saved
intent digest. The image stays staged. Retain the digest independently
before promotion. After a lost response, review the existing intent and
retry with the same evidence while the image is still staged.

## Prepare a column publication

Follow the [publication runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v2-publication-command-147-phase-44).
Use the original approval before adding any publication digest. Keep the
approval, keys, password, retained approval SHA-256 and W0 token in private
host files. Store the pins as lowercase hexadecimal with an optional newline.

The approval must name a private staging directory in the workspace in
`staging`, an absolute path to a separate private workspace directory in
`publicationDirectory`, and an unused filename in `publicationJob`.
Leave the configured destination absent.

```json
{
  "columnPublicationPreparations": {
    "staged-export": {
      "registryDirectory": "registry",
      "witnessDirectory": "witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "sourceExport": "source-export",
      "publishedExport": "published-export",
      "approvalFile": "admission.json",
      "approvalDigestFile": "approval.digest",
      "witnessTokenFile": "w0.token",
      "sourceKey": "source.key",
      "registrationKey": "registration.key",
      "passwordFile": "target.password"
    }
  }
}
```

Select the alias and choose **Review publication target**. Compare the stage,
destination, intent path, approval digest and W0 file against your records.
Stop export and authority writers, confirm the review and choose **Prepare
intent**. The worker runs `context-column-publication prepare` and checks
the saved intent against the CLI receipt. Retain the displayed digest
independently for publication or recovery with the original evidence.
If the response is lost, preserve the intent and use the CLI with the
same approval and W0 to retrieve the digest.

## Publish or recover a column export

Copy the preparation entry into a separate `columnPublications` section
of `catalog.json` and add `"publicationDigestFile": "publication.digest"`
to that entry. Store the independently retained intent digest in that
private file as 64 lowercase hexadecimal characters with an optional newline.
Keep the original approval, W0, credentials and intent. Restart the sample
server after changing its catalog.

In **Publish or recover an export**, select the alias and action. Choose
**Publish staged export** for the first promotion. After an interruption or
lost response, choose **Recover or verify a publication** with the same
evidence. Recovery can resume from the stage or verify the destination after
a rename. Preserve both the intent and any completion marker.

Choose **Review publication target** and compare the current location,
destination, intent path, retained digests and W0 file with your records.
Stop export and authority writers and confirm the selected action. Changing
the action or alias requires another review. The worker checks the private
intent against the retained digest at review and execution. It reports
success only after `context-column-publication publish` or
`context-column-publication recover` returns `publication-complete`.
Use the original approval and retained digest for admission.

## Prepare a column admission

Use the published export and the original approval and publication evidence
from the [admission runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v2-admission-command-147-phase-43).
Keep the approval, keys, password and retained pins in private host files.
Use the independently retained SHA-256 of the exact approval bytes and the
retained W0 token. Each pin file contains lowercase hexadecimal with an
optional final newline. Use an unused journal filename.

```json
{
  "columnAdmissionPreparations": {
    "published-export": {
      "registryDirectory": "registry",
      "witnessDirectory": "witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "sourceExport": "source-export",
      "publishedExport": "published-export",
      "approvalFile": "admission.json",
      "approvalDigestFile": "approval.digest",
      "witnessTokenFile": "w0.token",
      "sourceKey": "source.key",
      "registrationKey": "registration.key",
      "passwordFile": "target.password",
      "admissionJournal": "admission.journal"
    }
  }
}
```

If the approval omits `publicationDigest`, add `"publicationDigestFile":
"publication.digest"` to the entry and store the independently retained
publication digest there. Supply the digest in exactly one place.

Stop export and authority writers and restart the sample. Choose **Review
admission target** and compare the published export, approval, digest, W0
filename and journal destination with your records. Confirm offline scope
and approve **Prepare admission**. The worker runs `context-column-admission
prepare` and verifies the saved journal against the CLI receipt. Retain
the displayed digest independently. Preparation leaves the catalog and
witness unchanged. If the response is lost, preserve the journal for host
inspection and use a fresh filename for any new preparation.

## Complete a column admission

Replace the preparation entry with a completion entry for the same journal.
Retain the digest independently. In the private workspace, save the retained
64-character lowercase digest in a mode `0600` file with an optional final
newline. Configure the original journal and the same authority, key, scope
and export references used for preparation.

```json
{
  "columnAdmissionCompletions": {
    "published-export": {
      "registryDirectory": "registry",
      "witnessDirectory": "witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "sourceExport": "source-export",
      "publishedExport": "published-export",
      "admissionJournal": "admission.journal",
      "admissionDigestFile": "admission.digest"
    }
  }
}
```

Stop export and authority writers and restart the sample. Select the
published export and choose **Review completion target**. Compare the
journal, export and digest with your records. Confirm offline scope and
approve **Complete admission**. The worker checks the journal against
the retained digest twice and runs `context-column-admission complete`.

Retain the blocked catalog pin and W1 witness token independently before
locking the page. If interrupted or the response is lost, review and
approve the same admission using the original journal and digest. The CLI
finishes the pending witness update or returns the existing result. Use
W1 for release preparation.

## Prepare a column release

Use a published export with completed admission. Keep the original admission
journal and separately retained admission digest and W1 witness token. Create
a `columnReleasePreparations` section in the private workspace catalog. All
paths are names of entries directly under the workspace. Keep the evidence and
keys private, and use an unused filename for the release envelope. Store the
digest and token as 64 and 80 lowercase hexadecimal digits, respectively,
with an optional final newline.

```json
{
  "columnReleasePreparations": {
    "admitted-export": {
      "registryDirectory": "registry",
      "witnessDirectory": "witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "sourceExport": "source-export",
      "publishedExport": "published-export",
      "admissionJournal": "admission.journal",
      "admissionDigestFile": "admission.digest",
      "witnessTokenFile": "admission.token",
      "releaseEnvelope": "release.envelope"
    }
  }
}
```

Restart the sample and stop export and authority writers. Choose **Review
release target**, verify the published export, journal, and output filename,
then confirm **Prepare release**. The CLI saves a private envelope, and the
web app verifies and shows its digest. Retain it independently. If the
response is lost, preserve any saved envelope for inspection on the host.
Use a fresh output name if you need to prepare again.

Preparation leaves the catalog and witness unchanged. Follow the
[release runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v5-release-command-147-phase-42).

## Complete a column release

Stop the sample and replace the preparation entry with a
`columnReleaseCompletions` entry for the same export and envelope. Keep
the authority directories, keys, deployment, organization and exports.
Remove `admissionJournal`, `admissionDigestFile` and `witnessTokenFile`.
Set `releaseDigestFile` to a private file in the workspace containing the
independently retained 64-character lowercase release digest, optionally
followed by a newline.

Restart the sample with export and authority writers stopped. Select the
prepared release and choose **Review completion target**. Compare the
published export, envelope and digest with your records. Confirm offline
scope and approve **Complete release**. The worker checks the envelope
against the retained digest at review and execution and runs
`context-column-release complete`. Retain the returned catalog pin and
W2 witness token independently before locking the page.

If the operation is interrupted or the response is lost, preserve the
original evidence and review and approve the same completion again. The
CLI recovers the committed result or finishes the pending witness update.
Use the retained W2 token for subsequent `columnReleases` operations.

## Download a verified cell

Configure a `columnReleases` entry for a completed release. Use private
files and canonical directories directly under the workspace. Keep the
release digest and W2 token in the independently retained, host-side files.
Each file holds the corresponding lowercase hexadecimal value, with an
optional final newline. See the
[released cell runbook](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v2-file-read-command-147-phase-41)
for the evidence and file permissions.

```json
{
  "columnReleases": {
    "released-export": {
      "registryDirectory": "registry",
      "witnessDirectory": "witness",
      "registryKey": "registry.key",
      "witnessKey": "witness.key",
      "deployment": "<deployment-hex>",
      "organization": "<organization-hex>",
      "sourceExport": "source-export",
      "publishedExport": "published-export",
      "releaseEnvelope": "release.envelope",
      "releaseDigestFile": "release.digest",
      "witnessTokenFile": "release.token",
      "passwordFile": "target.password"
    }
  }
}
```

After restarting the sample, select the released export and enter the table,
positive row number, and field. Confirm that export writers are stopped and
choose **Download cell**. Save `cell.bin` to a private location. It contains
the verified plaintext bytes from `context-column-read`. Only a successful
CLI read produces a download. Paths, approvals, and credentials stay on the
host. A release-only workspace can omit the other catalog sections.

## Register a released column

Add a `registration` object to a completed `columnReleases` entry. Keep
the active `ResourcesDB` in its own private directory directly under the
workspace. Use the exact organization, storage, and document identifiers
from the released registration. The registration key file holds the
existing organization key and stays on the host.

```json
{
  "catalogDirectory": "engine",
  "registrationKey": "catalog.key",
  "metadataProfile": "aes-256-gcm",
  "orgResourceId": "EngineOrg",
  "storageId": "EngineStorage",
  "documentId": "released"
}
```

Restart the sample. A registration-only release can omit `passwordFile`.
Stop the engine and the catalog, release, and authority writers. In
**Manage a released column registration**, load and review the target, then confirm
**Install registration**. The server pins the reviewed catalog file and
retained release evidence. Reload the target if the catalog file is replaced
or the retained evidence changes.

After a lost response, confirm the same target again. The installed CLI
reports an exact existing registration as present and refuses conflicting
rows. Follow the
[offline registration procedure](../../HERRADURAKEX_AT_REST_PLAN.md#offline-v2-registration-installation-147-phase-47)
for catalog maintenance and engine startup.

## Remove a released column registration

To enable removal, add `"allowUnregister": true` inside the release's
`registration` object and restart the sample. Keep the same catalog
target, keys, and independently retained release evidence. Stop the
engine and the catalog, release, and authority writers.

Choose **Review removal target**, check the exact target, then separately
confirm **Remove registration**. The removal approval is specific to
`context-column-unregister`. The CLI verifies the protected row and
reports it absent after removing it. An exact retry reports the same
result. Unrelated registrations and release artifacts are preserved.
See the [offline retirement procedure](../../HERRADURAKEX_AT_REST_PLAN.md#offline-v2-registration-retirement-147-phase-49).

## Prepare a released column revocation

Add `"revocationDirectory": "revocation"` to a completed `columnReleases`
entry. Create that directory directly under the workspace with mode
`0700` and leave `revocation.envelope` unused. Assign a separate directory
to each configured release and restart the sample. A release configured
only for preparation can omit `passwordFile` and `registration`.

Stop the engine and the release and authority writers. Choose **Review
revocation target** and confirm the release envelope and the output
location. **Prepare revocation** invokes `context-column-revoke prepare`
with the retained release evidence. Save the displayed digest independently
of the private envelope on the host. If the browser loses the response,
preserve the existing envelope and inspect it on the host before proceeding.

The release remains readable after preparation.

## Complete a released column revocation

Keep the engine and the export and authority writers stopped. Retire any
active registration that requires removal while the release is still readable.
Copy the independently retained revocation digest into a private file
directly under the workspace. Use 64 lowercase hexadecimal digits with
an optional final newline and set mode `0600`. Add
`"revocationDigestFile": "retained-revocation.digest"` to the same release
entry and restart the sample. This enables completion for that release.

Choose **Review completion target**, verify the envelope paths, then
separately approve **Complete revocation**. The worker checks the envelope
against the retained digest and calls `context-column-revoke complete`.
Retain the returned catalog pin and witness token independently before
restarting readers. Update independent witness custody and rebind other
maps as required by your deployment.

If completion is interrupted or the response is lost, review and repeat
completion with the same release, envelope, and retained digest. The CLI
can finish an interrupted witness advance or recover the same successor
pins. Follow the
[witnessed release revocation runbook](../../HERRADURAKEX_AT_REST_PLAN.md#witnessed-v2-release-revocation-147-phase-50).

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
python3 TEST/test_storage_migration.py --admin ./caumedse-admin --fixture ./reprotect-fixture
```
