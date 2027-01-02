# CaumeDSE admin CLI inventory

This inventory covers the installed `caumedse-admin` entry points for TODO #156.
Use it to plan the [sample web app's](README.md) offline operations.
The sample implements dry runs and checkpoint staging for both ColumnFile
and whole-storage exports, plus whole-storage checkpoint resume.
It also verifies witness checkpoints and supports witness key rotation
preview, staging, and key ID retention against scoped custody records.
It can retain an approved checkpoint advance from a private host-side file.
It prepares a publication intent from the pinned approval and verifies the saved digest.
It publishes or recovers the export with the original evidence and retained intent digest.
It prepares an admission journal from a reviewed approval and reports its digest.
It completes or recovers a reviewed admission and reports the blocked catalog and W1 pins.
It prepares a column release from a reviewed admission and reports the envelope digest.
It completes or recovers a reviewed release and reports the catalog and W2 pins.
It also downloads verified cell bytes from configured completed releases.
It installs and removes a released column registration in a reviewed host catalog.
It prepares a released column revocation and reports the digest of the saved envelope.
It completes or recovers the approved revocation and reports the successor pins.
It prepares a signed schema 1 copy plan and verifies the saved digest.
It checks retained schema 1 copy plan status and reports the allocation and witness states.
It commits a reviewed schema 1 allocation and reports the resulting witness state.
It advances the copy plan witness with a separate registry approval and reports the successor token.
It checks the legacy ColumnFile candidate against a schema 2 approval and retained plan.
It verifies the source ResourcesDB registration under a schema 3 approval.
It verifies the complete source export inventory and registered file MACs under schema 4.
It verifies the staged add-only destination registration under schema 5.
It prepares a schema 6 copy publication plan and verifies the saved digest.
It checks the retained schema 6 publication plan against the current witness.
It initializes copy installation tracking and reports the new catalog pin.
It prepares a reviewed installation and reports the blocking catalog pin.
It checks installation journal and witness status against independently approved current pins.
It advances the installation witness against the reviewed registry and catalog pins.
It completes a reviewed copy installation and reports the successor catalog pin.
It aborts a prepared installation while preserving the staged files.
It saves a schema 7 allocation preview and checks its status for the proposed registry pin.
It checks retained V2 previews and reports allocation and witness states.
It commits a reviewed V2 allocation and reports the registry pin for witness advancement.
It advances the V2 allocation witness against a separately approved registry pin.
It verifies the V2 target binding using the original and current witness tokens.
It stages a protected V2 image and verifies its saved digest.
It approves a staged V2 image and verifies the saved receipt digest.
It verifies the staged image and receipt against independently retained digests.
It prepares a signed V2 promotion intent and verifies its saved digest.
Other command mappings remain open under TODO #156.

Run `caumedse-admin --help` for `reprotect-columnfile` and the command list.
Each other command has its own `--help`. The help invocations are for discovery.
The table lists action selectors. A dash means the command takes options
directly. See the linked runbooks for full syntax, evidence formats, and
checkout sequencing. The sources of truth for accepted arguments are
[admin.c](../../admin.c), [storage_migration.c](../../storage_migration.c), and
[context_owner.c](../../context_owner.c).

## Operator controls and results

- Use host-owned workspaces and canonical paths where required. Select key
  and password files on the host. Keep raw keys, passwords, plaintext, and
  retained approval evidence out of browser storage, URLs, and logs.
- Make the operator review the offline scope before writes. Keep the engine
  and other writers stopped as required by the selected workflow. For an
  approved transition, supply the original retained digest or token from
  independent custody. Reading a latest value from restored authority files
  cannot substitute for that approval.
- Record the process exit status separately from its output. Exit `0` means
  the requested action succeeded. It may report a pending next stage, such
  as `witness-state=advance-required`. Capture raw cell reads as bytes, even
  for empty or non-text values. Read outputs and approval receipts belong
  in authorized result views, with diagnostic text kept separate.
- For the context commands, exit `1` generally covers invalid inputs, I/O,
  or unavailable state, and `2` covers stale or conflicting approval or
  authority. V2 copy and column workflows can return `3` for unavailable
  provider or image support. Display unexpected nonzero exits as failures.
  For `reprotect-columnfile`, `2` means argument or scope/key validation
  failed and `1` means migration failed. That command and
  `reprotect-storage` can report some failure diagnostics on stdout.
- An interrupted process or lost acknowledgment leaves the result uncertain.
  Keep the original artifacts and pins. Use status or the documented exact
  recovery action before starting another write. A preview can create a
  durable approval artifact even when it leaves authority data unchanged.

## Offline re-protection

Both commands need the offline source path and its exact canonical path
as `--confirmed-scope`, private source and target key files, and the
target profile. Storage also needs the source profile and a complete flat
export. It requires SQLite serialization support. Keep writers stopped.
See the [re-protection runbook](../../README.md#explicit-key-rotation-and-re-protect-workflow).

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `reprotect-columnfile` | `--dry-run` | Existing exported ColumnFile and common inputs. | Verified inventory and readback summary. No output directory. |
| `reprotect-columnfile` | `--commit` | Dry-run inputs and a new private output directory. | `before.sqlite`, `after.sqlite`, and verified status. If incomplete, keep the source and rerun in a fresh directory. |
| `reprotect-storage` | `--dry-run` | Complete export and common inputs. | Verifies scope, protected values, and target readback. Exit `1` covers refusal or unsupported build. |
| `reprotect-storage` | `--commit` | Dry-run inputs and an unused output directory outside source. | Protected `before/` and `after/`, binding, and verified status. Publish only verified output. |
| `reprotect-storage` | `--resume` | Original scope, profiles, key references, and bound output directory. | Restarts from verified before snapshots and refreshes the status after readback. Preserve an incomplete checkpoint. |

## Shuffle and witness operations

The shuffle and witness families require a private `--approval` file with
deployment, organization, and exact registry/catalog pins, the registry key
file, and `--confirmed-offline` matching the approval file's canonical path.
Schema 2 and 3 operations also require the independent witness directory
and key. Registered shuffle additionally takes the organization key file
and independently retained witness token and is limited to floor 1.
See the [shuffle runbook](../../HERRADURAKEX_AT_REST_PLAN.md#offline-shuffle-recovery-147-phase-9).

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `context-shuffle` | `--init` | Schema 1 or 2 approval. | Initializes shuffle state and reports catalog pin. |
| `context-shuffle` | `--prepare` | Approved source, target and byte-preserving permutation. | Prepares a job and prints job and catalog pins. |
| `context-shuffle` | `--status` | Approval matching the current catalog and exact receipt. | Reports job, state, and catalog. Inspect this output before recovery. |
| `context-shuffle` | `--complete`, `--abort` | Exact job ID and matching receipt and pins. | Completes or aborts the job. Inspect status if interrupted. |
| `context-registered-shuffle` | `--check` | Schema 3 approval, paired ColumnFile and ResourcesDB, and additional registered inputs. | Verifies both artifacts without publishing. |
| `context-registered-shuffle` | `--init`, `--prepare` | Same paired evidence and current pins. | Init upgrades the shuffle catalog for paired jobs. Prepare returns a job and pins. |
| `context-registered-shuffle` | `--status`, `--complete`, `--abort` | Current approval and authenticated paired receipt. Complete and abort also take the exact job ID. | Status reports the job and pins. Recovery applies or aborts the paired operation, subject to those pins. |
| `context-witness` | `--init`, `--status` | Schema 2 approval and independent witness path/key. | Initialize once or inspect existing state. Reports witness state and token. |
| `context-witness` | `--advance`, `--reconcile` | Independently retained predecessor token and reviewed authority pins. | Advance writes the approved successor. Reconcile reports whether advancement is required or already done. |

## Checkpoint and witness key custody

Each command takes registry and witness directories, deployment and
organization identifiers, and separate private key files. Choose either
`--retained-witness-custody-file` or `--retained-witness-token-file` with
an optional `--retained-witness-key-id-file`. Key retention requires the
key ID file in split-file mode. Stop authority writers, and stop readers
for retention and cutover. See the [scoped custody runbook](../../HERRADURAKEX_AT_REST_PLAN.md#use-a-scoped-witness-custody-record-159).

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `context-checkpoint-verify` | — | Authority and independent pins as above. | Verified registry, catalog, and witness tokens. A mismatch exits `2` without checkpoint output. |
| `context-checkpoint-retain` | — | Exact previous and approved successor witness tokens. | Persists the token and reports a receipt. Repeat the exact approval if acknowledgment is lost. |
| `context-witness-key-preview` | — | Also supply a fresh private witness key file. | Prints the rotation digest and key IDs for approval. |
| `context-witness-key-stage` | — | New key file, approved rotation digest, and separate staging directory. | Stages the verified replacement authority and reports the transition. Review the staged receipt before retaining the key ID. |
| `context-witness-key-retain` | — | Stage inputs, staged witness, and current custody key ID. | Retains the approved key ID. Retry the exact operation after interruption, then verify the new pair before enabling reads. |

## Released ColumnFile operations

All take registry and witness directories, deployment and organization,
separate private registry and witness keys, and canonical source and
published export paths. Stop export/authority writers. Registration and
revocation require a stopped engine. Phase tokens W0, W1, and W2 are the
independently retained witness acknowledgments before admission, after
admission, and after release. See the [admission](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v2-admission-command-147-phase-43),
[publication](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v2-publication-command-147-phase-44),
and [release](../../HERRADURAKEX_AT_REST_PLAN.md#installed-v5-release-command-147-phase-42)
runbooks.

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `context-column-publication` | `prepare` | Approval file and retained digest, W0, source/registration keys and password files. | The web app verifies the saved intent against the CLI receipt. Retain the digest independently. |
| `context-column-publication` | `publish`, `recover` | Prepare inputs plus retained publication digest. | The web app reviews each action separately and reports verified completion. Use `recover` with the original pins. |
| `context-column-admission` | `prepare` | Approval and digest, W0, source and registration key files, password file, and unused journal path. Supply the publication digest if absent from the approval. | Writes the journal and reports the digest for independent retention. The web app verifies the saved journal against the CLI receipt. |
| `context-column-admission` | `complete` | Original admission journal and independently retained digest. | Prints blocked catalog and witness pins (W1). Repeat with the same evidence after interruption. The web app supports completion and exact retry. |
| `context-column-release` | `prepare` | Admission journal/digest, W1, and unused release envelope path. | Writes the release envelope and reports its digest. The web app prepares a configured admission after review. |
| `context-column-release` | `complete` | Original release envelope and independently retained digest. | Prints released catalog and witness pins (W2). Repeat with the same evidence after interruption. The web app supports both completion and exact retry. |
| `context-column-read` | — | Release envelope/digest, W2, password file, table, positive row, and field. | Verified cell bytes on stdout. Reconcile failed reads against retained evidence. |
| `context-column-register` | — | Release envelope/digest, W2, private active ResourcesDB and key, metadata profile, and exact org/storage/document IDs. | `registration=present`. Repeat the exact request if interrupted. |
| `context-column-unregister` | — | Same registration inputs and original evidence. | `registration=absent`. Repeat the exact request if interrupted. |
| `context-column-revoke` | `prepare` | Release envelope/digest, W2, and unused revocation envelope path. | Writes the approval envelope and reports its digest. The sample web app supports preparation after review of the configured release and destination. |
| `context-column-revoke` | `complete` | Original release and revocation envelopes and independently retained digests. The sample web app requires a separate review with a configured private digest file. | Prints revoked catalog and witness pins. Repeat the same approval after interruption. |

## Retained copy plans

All actions use the private approval and matching `--confirmed-offline`,
registry/witness key files, witness directory, and original retained witness
token. All except `--prepare`, `--init-install`, and `--preview-v2` also
require `--plan-digest`. Keep readers and writers stopped, and keep the
original plan and predecessor evidence for status and exact retries.
The [copy-plan handoff](../../HERRADURAKEX_AT_REST_PLAN.md#installed-copy-plan-handoff-147-phase-18)
and [V2 copy workflow](../../HERRADURAKEX_AT_REST_PLAN.md#floor-2-v2-columnfile-copy-preview-147-phase-51)
give command examples. The first table covers schemas 1–6.

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `context-copy-plan` | `--prepare`, `--status`, `--commit`, `--advance-witness` | Schema 1. Advance additionally requires the approved next registry token. | The web app prepares the signed plan after review and verifies its digest. It supports status and displays the planned registry token, catalog and witness state. The web app commits the exact plan after a separate review and status recheck. The web app advances the witness with a separate registry approval and reports the token for independent retention. |
| `context-copy-plan` | `--check-candidate`, `--check-registration`, `--check-export`, `--check-destination` | Use approval schema 2, 3, 4, or 5 respectively and an organization key file. | The web app verifies candidate cells, source registration, full export inventory and add-only destinations. No authority changes. |
| `context-copy-plan` | `--prepare-publication`, `--publication-status` | Schema 6 and organization key. Status additionally takes publication digest. | The web app prepares the signed intent and verifies its digest. The web status check verifies the retained intent and reports all three digests. |
| `context-copy-plan` | `--init-install` | Schema 1, catalog v3, before preparing installation plans. | The web app initializes install tracking and reports the new catalog pin. Retain it and advance the witness separately. |
| `context-copy-plan` | `--prepare-install` | Schema 6, organization key, and publication digest. | The web app checks publication status before review, then persists a prepared installation and reports the new catalog anchor. Advance witness separately. |
| `context-copy-plan` | `--install-status`, `--complete-install`, `--abort-install`, `--advance-install-witness` | Schema 6, publication digest, current registry and catalog pins. | The web status view reports the journal and witness states. The web app also acknowledges the approved catalog step and returns the witness token. The web app completes or aborts a prepared installation with a current witness and reports the successor catalog pin. Use installed evidence and the current retained pins for recovery. |

Schema 7 extends the copy plan with the following evidence shared across actions.

- Staging/binding uses the current allocation witness token. Staging and
  receipt validation take source and target password files. Promotion takes
  the staged image and digest, image receipt and digest, destination image,
  and promotion intent path. Later actions use the retained promotion
  intent digest.
- Catalog preview adds the destination map and preview path. Commit, status,
  and downstream actions require its retained digest and approved catalog
  anchor. Reads, registration, and revocation also require the acknowledged
  catalog witness token.
- Registration operations take the retained protected ResourcesDB snapshot
  and its digest, active ResourcesDB, registration key file, metadata
  profile, and org/storage/document identifiers. Rename and deletion use
  workflow-specific approvals in place of the registration preview digest.
  See [rename](../../HERRADURAKEX_AT_REST_PLAN.md#guarded-floor-2-document-rename-design-160)
  and [delete](../../HERRADURAKEX_AT_REST_PLAN.md#guarded-floor-2-delete-design-160)
  for the exact evidence paths and predecessor/successor sequencing.

| Command | Action | Inputs and approval | Output and recovery |
| --- | --- | --- | --- |
| `context-copy-plan` | `--preview-v2` | Source password file and current witnessed floor-2 source. | The web app saves the signed allocation preview, verifies the digest and uses status to report the proposed registry and current catalog pins. |
| `context-copy-plan` | `--status-v2`, `--commit-v2`, `--advance-v2-witness` | Allocation preview digest, and approved next registry token for advance. | The web status view verifies the retained preview and reports allocation and witness states. The web commit publishes the reviewed registry once. The web advance verifies the independently approved registry pin and reports the current witness token, including on retry. |
| `context-copy-plan` | `--bind-v2`, `--stage-v2` | Current allocation witness. Stage also takes password files and unused output image path. | The web app verifies the binding and reports the registry and catalog pins. The web app stages the protected image after review and verifies its digest. Preserve the staged file and its digest before approval. |
| `context-copy-plan` | `--approve-staged-v2`, `--verify-staged-v2` | Staged image and digest, both password files, receipt path, and digest for verify. | The web app approves the image and checks the saved receipt digest. The web verification checks both retained digests and revalidates the receipt and staged image. |
| `context-copy-plan` | `--prepare-promotion-v2`, `--promote-v2` | Promotion evidence above. Promote additionally takes the retained intent digest. | The web app prepares the intent and verifies its digest. The CLI promotes the exact image and supports recovery with unchanged intent. |
| `context-copy-plan` | `--preview-v2-catalog`, `--status-v2-catalog`, `--commit-v2-catalog`, `--advance-v2-catalog-witness` | Promotion and catalog evidence above, including the original allocation acknowledgment. | Preview saves a signed catalog request. Status reports progress. Commit adds map, and advance reports witness acknowledgment. |
| `context-copy-plan` | `--read-v2-copy` | Committed catalog pins, catalog witness token, target password, table, positive row, and field. | Verified cell bytes. |
| `context-copy-plan` | `--preview-v2-registration`, `--apply-v2-registration`, `--prepare-v2-live-read`, `--retire-v2-registration` | Registration evidence above. After preview, use the reviewed registration digest for the intended step. Live preparation and retirement require the present-row approval. | Preview reports the digest. Apply/retire report exact registration effect. Live preparation reports an HTTPS reader digest. |
| `context-copy-plan` | `--preview-v2-rename` | Original registration/catalog proof, new document ID, unused preflight path. Subsequent calls add the approved preflight digest and selector path, then selector digest and intent path. | Preflight, protected selector, and exact replacement intent are saved in order. Retain the reported digests separately. |
| `context-copy-plan` | `--apply-v2-rename`, `--advance-v2-rename-witness` | Original registration proofs, new ID, reviewed intent and digest, and approved next catalog. | Apply renames the exact row. Repeat identical approval to recover, then explicitly acknowledge the new witness state. |
| `context-copy-plan` | `--read-v2-renamed`, `--prepare-v2-renamed-live-read` | Rename proofs and renamed witness token. Read requires target password and cell selectors. HTTPS preparation requires a registration output path. | Verified cell bytes or approved HTTPS registration evidence. |
| `context-copy-plan` | `--preview-v2-delete`, `--preview-v2-renamed-delete` | Registration and catalog proof, plus rename proof/witness for renamed deletion. Supply an unused intent and quarantine path. | Saves delete intent and prints digest and next catalog pin for review. |
| `context-copy-plan` | `--apply-v2-delete`, `--apply-v2-renamed-delete` | Delete preview proof plus retained intent digest and approved delete catalog anchor. | Retires the registration and applies witnessed revocation. Retry with the exact approval after interruption. |
| `context-copy-plan` | `--quarantine-v2-delete`, `--quarantine-v2-renamed-delete` | Approved delete proof and retained tombstone witness token. | Moves the exact image into quarantine. Preserve evidence for finalization. |
| `context-copy-plan` | `--finalize-v2-delete`, `--finalize-v2-renamed-delete` | Quarantine proof, signed deletion authorization file, and completion file path. | Finalizes authorized removal and produces durable completion evidence. Recover using the same evidence paths. |
| `context-copy-plan` | `--preview-v2-catalog-revocation`, `--revoke-v2-catalog` | Original catalog proofs and witness acknowledgment. Revoke additionally takes the reviewed revocation token and approved next catalog anchor. | Preview reports revocation approval material. Revoke tombstones the map and advances the witness to the approved state. |

## Keeping the inventory current

Run `python3 TEST/validate_admin_cli_inventory.py` from the repository
root. The check compares the command/action columns with the C dispatch
and selector lists. It detects missing, obsolete, or repeated entries.
Review options, approvals, output, and recovery details against the
implementation and fixture tests whenever a command changes.
