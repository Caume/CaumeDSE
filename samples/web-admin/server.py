#!/usr/bin/env python3
"""Single-operator loopback sample for offline CaumeDSE administration."""
import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
from threading import Lock
from time import monotonic


HERE = Path(__file__).resolve().parent
PROFILES = ("aes-256-gcm", "aes-256-cbc")
MAX_REQUEST = 4096
MAX_DATABASE = 16 * 1024 * 1024
MAX_CELL_BYTES = 256 * 1024
MAX_PUBLICATION_INTENT = 256
MAX_ADMISSION_APPROVAL = 4 * 1024 * 1024
MAX_ADMISSION_JOURNAL = 6 * 1024 * 1024
MAX_RELEASE_ENVELOPE = MAX_ADMISSION_JOURNAL + 512
MAX_CATALOG_BYTES = 256 * 1024 * 1024
MAX_EXPORT_BYTES = 64 * 1024 * 1024
MAX_EXPORT_FILES = 256
CLI_TIMEOUT = 45
REVIEW_TIMEOUT = 300
OPERATIONS = {
    "/api/columnfile/dry-run": ("columnfile", "--dry-run"),
    "/api/columnfile/commit": ("columnfile", "--commit"),
    "/api/storage/dry-run": ("storage", "--dry-run"),
    "/api/storage/commit": ("storage", "--commit"),
    "/api/storage/resume": ("storage", "--resume"),
}
CHECKPOINT_ROUTES = re.compile(r"/api/(columnfile|storage)/checkpoints/([0-9a-f]{32})")
CHECKPOINT_PREFIX = {"columnfile": "checkpoint", "storage": "storage-checkpoint"}
CHECKPOINT_ADVANCE_ROUTES = {"/api/witness/checkpoint-approval", "/api/witness/checkpoint-retain"}
COPY_ROUTES = {
    "/api/copy-plan/install-preparation-target": "prepare-install-review",
    "/api/copy-plan/install-abort-target": "abort-install-review",
    "/api/copy-plan/abort-install": "abort-install",
    "/api/copy-plan/install-completion-target": "complete-install-review",
    "/api/copy-plan/complete-install": "complete-install",
    "/api/copy-plan/install-witness-target": "advance-install-witness-review",
    "/api/copy-plan/advance-install-witness": "advance-install-witness",
    "/api/copy-plan/install-status": "install-status",
    "/api/copy-plan/prepare-install": "prepare-install",
    "/api/copy-plan/publication-status": "publication-status",
    "/api/copy-plan/publication-target": "publication-review",
    "/api/copy-plan/prepare-publication": "publication",
    "/api/copy-plan/check-destination": "destination",
    "/api/copy-plan/check-export": "export",
    "/api/copy-plan/check-registration": "registration",
    "/api/copy-plan/check-candidate": "candidate",
    "/api/copy-plan/status": "status",
    "/api/copy-plan/init-install-target": "init-install-review",
    "/api/copy-plan/init-install": "init-install",
    "/api/copy-plan/advance-v2-witness-target": "advance-v2-witness-review",
    "/api/copy-plan/advance-v2-witness": "advance-v2-witness",
    "/api/copy-plan/commit-v2-target": "commit-v2-review",
    "/api/copy-plan/commit-v2": "commit-v2",
    "/api/copy-plan/prepare-promotion-v2-target": "prepare-promotion-v2-review",
    "/api/copy-plan/prepare-promotion-v2": "prepare-promotion-v2",
    "/api/copy-plan/verify-staged-v2": "verify-staged-v2",
    "/api/copy-plan/approve-staged-v2-target": "approve-staged-v2-review",
    "/api/copy-plan/approve-staged-v2": "approve-staged-v2",
    "/api/copy-plan/stage-v2-target": "stage-v2-review",
    "/api/copy-plan/stage-v2": "stage-v2",
    "/api/copy-plan/bind-v2": "bind-v2",
    "/api/copy-plan/status-v2": "status-v2",
    "/api/copy-plan/preview-v2-target": "preview-v2-review",
    "/api/copy-plan/preview-v2": "preview-v2",
    "/api/copy-plan/preparation-target": "review",
    "/api/copy-plan/prepare": "prepare",
    "/api/copy-plan/advance-target": "advance-review",
    "/api/copy-plan/advance": "advance",
    "/api/copy-plan/commit-target": "commit-review",
    "/api/copy-plan/commit": "commit",
}
MAX_V2_INTENT = 128
MAX_V2_RECEIPT = 384
MAX_V2_IMAGE = 32 * 1024 * 1024
MAX_COPY_PLAN = 2 * 1024 * 1024 + 32
COPY_CHECK_SCHEMAS = {"candidate": 2, "registration": 3, "export": 4, "destination": 5}
COPY_READ_ONLY = ("verify-staged-v2", "bind-v2", "status", "status-v2", "install-status", "publication-status", *COPY_CHECK_SCHEMAS)
COPY_INSTALL_JOURNALS = ("copyInstallStatuses", "copyInstallAdvances", "copyInstallCompletions", "copyInstallAborts")
INSTALL_OUTCOMES = {"complete-install": b"install-completed", "abort-install": b"install-aborted"}
COPY_SCHEMA_SIX = ("copyPublicationPreparations", "copyPublications", "copyInstallPreparations", *COPY_INSTALL_JOURNALS)
COPY_INSTALL_ADVANCE = re.compile(
    rb"state=witness-advanced\ncontext-authentication=absent\ncatalog=([0-9a-f]{80})\n"
    rb"witness-state=current\nwitness-token=([0-9a-f]{80})\n"
)
COPY_INSTALL_STATUS = re.compile(
    rb"state=(install-prepared|install-completed|install-aborted)\ncontext-authentication=absent\n"
    rb"catalog=([0-9a-f]{80})\nwitness-state=(current|advance-required|already-advanced)\n"
)
COPY_INSTALL_RECEIPT = re.compile(
    rb"state=install-prepared\ncontext-authentication=absent\ncatalog=([0-9a-f]{80})\nwitness-state=advance-required\n"
)
COPY_INIT_RECEIPT = re.compile(
    rb"state=install-initialized\ncatalog=([0-9a-f]{80})\nwitness-state=advance-required\n"
)
COPY_PUBLICATION_RECEIPT = re.compile(
    rb"state=(publication-prepared|publication-current)\npublication=disabled\ncontext-authentication=absent\n"
    rb"plan-digest=([0-9a-f]{64})\npublication-plan-digest=([0-9a-f]{64})\nrequest-digest=([0-9a-f]{64})\n"
)
COPY_CHECK_RECEIPT = re.compile(
    rb"state=verified-legacy-(candidate|registration|export|destination)\npublication=disabled\ninventory=complete-columnfile-cells\n"
    rb"context-authentication=absent\nplan-digest=([0-9a-f]{64})\n"
    rb"(?:registration=selected-source-columnfile\nresources-digest=([0-9a-f]{64})\n)?"
    rb"(export-inventory=complete-registered-payloads\npayload-authentication=registered-file-macs\n)?"
    rb"(?:destination-registration=verified-add-only-copy\ndestination-resources-digest=([0-9a-f]{64})\n)?"
)
COPY_V2_PROMOTION = re.compile(rb"state=promotion-prepared-v2\nintent-digest=([0-9a-f]{64})\n")
COPY_V2_VERIFY = re.compile(rb"state=verified-v2-image\nreceipt-digest=([0-9a-f]{64})\n")
COPY_V2_APPROVAL = re.compile(rb"state=approved-v2-image\nreceipt-digest=([0-9a-f]{64})\n")
COPY_V2_STAGE = re.compile(rb"state=staged-v2\nimage-digest=([0-9a-f]{64})\n")
COPY_V2_PREVIEW = re.compile(rb"state=previewed-v2\npreview-digest=([0-9a-f]{64})\n")
COPY_V2_STATUS = re.compile(
    rb"state=(ready|committed|witness-advanced|bound-v2)\npreview-digest=([0-9a-f]{64})\nregistry=([0-9a-f]{146})\n"
    rb"catalog=([0-9a-f]{80})\nwitness-state=(current|advance-required|already-advanced)\n"
    rb"(?:witness-token=([0-9a-f]{80})\n)?"
)
COPY_RECEIPT = re.compile(
    rb"state=(prepared|ready|committed|witness-advanced)\nplan-digest=([0-9a-f]{64})\nregistry=([0-9a-f]{146})\n"
    rb"catalog=([0-9a-f]{80})\nwitness-state=(current|advance-required|already-advanced)\n"
    rb"(?:witness-token=([0-9a-f]{80})\n)?"
)
COLUMN_READ_ROUTE = "/api/columnfile/read"
COLUMN_COMPLETION_ROUTES = {
    "/api/columnfile/release-completion-target": ("release", False),
    "/api/columnfile/release-complete": ("release", True),
    "/api/columnfile/admission-completion-target": ("admission", False),
    "/api/columnfile/admission-complete": ("admission", True),
}
COLUMN_STEP_ROUTES = {
    "/api/columnfile/release-preparation-target": ("release", False),
    "/api/columnfile/release-prepare": ("release", True),
    "/api/columnfile/publication-preparation-target": ("publication", False),
    "/api/columnfile/publication-prepare": ("publication", True),
    "/api/columnfile/publication-publish-target": ("publish", False),
    "/api/columnfile/publication-publish": ("publish", True),
    "/api/columnfile/publication-recover-target": ("recover", False),
    "/api/columnfile/publication-recover": ("recover", True),
    "/api/columnfile/admission-preparation-target": ("admission", False),
    "/api/columnfile/admission-prepare": ("admission", True),
}
PUBLICATION_RECEIPT = re.compile(rb"publication-digest=([0-9a-f]{64})\n")
ADMISSION_RECEIPT = re.compile(rb"admission-digest=([0-9a-f]{64})\n")
RELEASE_RECEIPT = re.compile(rb"release-digest=([0-9a-f]{64})\n")
COLUMN_REVOCATION_ROUTES = {
    "/api/columnfile/revocation-target": ("prepare", False),
    "/api/columnfile/revocation-prepare": ("prepare", True),
    "/api/columnfile/revocation-completion-target": ("complete", False),
    "/api/columnfile/revocation-complete": ("complete", True),
}
REVOCATION_ENVELOPE = "revocation.envelope"
REVOCATION_ENVELOPE_MAX_BYTES = 160
REVOCATION_RECEIPT = re.compile(rb"revocation-digest=([0-9a-f]{64})\n")
COLUMN_COMPLETION_RECEIPT = re.compile(rb"catalog=([0-9a-f]{80})\nwitness-token=([0-9a-f]{80})\n")
COLUMN_REGISTRATION_ROUTES = {
    "/api/columnfile/registration-target": ("register", False),
    "/api/columnfile/register": ("register", True),
    "/api/columnfile/unregistration-target": ("unregister", False),
    "/api/columnfile/unregister": ("unregister", True),
}
WITNESS_ROUTES = {
    "/api/witness/checkpoint-verify": "context-checkpoint-verify",
    "/api/witness/key-preview": "context-witness-key-preview",
    "/api/witness/key-stage": "context-witness-key-stage",
    "/api/witness/key-retain": "context-witness-key-retain",
}
WITNESS_PATHS = {
    "registryDirectory": "--registry-directory",
    "witnessDirectory": "--witness-directory",
    "registryKey": "--registry-key-file",
    "witnessKey": "--witness-key-file",
}
COPY_PLAN_FIELDS = WITNESS_PATHS.keys() | {
    "deployment", "organization", "exportDirectory", "custodyDirectory", "planFile", "approvalFile", "approvalDigestFile",
    "planDigestFile", "witnessTokenFile",
}
WITNESS_FIELDS = WITNESS_PATHS.keys() | {"deployment", "organization", "custodyDirectory", "custodyFile"}
COLUMN_EXPORT_PATHS = WITNESS_PATHS | {
    "sourceExport": "--source-export",
    "publishedExport": "--published-export",
}
COLUMN_RELEASE_DIRECTORIES = {"registryDirectory", "witnessDirectory", "sourceExport", "publishedExport"}
COLUMN_SCOPE_FIELDS = COLUMN_EXPORT_PATHS.keys() | {"deployment", "organization", "witnessTokenFile"}
COLUMN_RELEASE_FIELDS = COLUMN_SCOPE_FIELDS | {"releaseEnvelope", "releaseDigestFile"}
COLUMN_ADMISSION_FIELDS = (COLUMN_SCOPE_FIELDS - {"witnessTokenFile"}) | {"admissionJournal", "admissionDigestFile"}
COLUMN_PUBLICATION_FIELDS = COLUMN_SCOPE_FIELDS | {
    "approvalFile", "approvalDigestFile", "sourceKey", "registrationKey", "passwordFile",
}
COLUMN_ADMISSION_PREPARATION_FIELDS = COLUMN_PUBLICATION_FIELDS | {"admissionJournal"}
COLUMN_RELEASE_PREPARATION_FIELDS = COLUMN_SCOPE_FIELDS | {
    "admissionJournal", "admissionDigestFile", "releaseEnvelope",
}
COLUMN_REGISTRATION_OPTIONS = {
    "metadataProfile": "--metadata-profile",
    "orgResourceId": "--org-resource-id",
    "storageId": "--storage-id",
    "documentId": "--document-id",
}
WITNESS_ANCHORS = rb"registry=[0-9a-f]{146}\ncatalog=[0-9a-f]{80}\nwitness-token=[0-9a-f]{80}\n"
CHECKPOINT_APPROVAL = re.compile(rb"previous=([0-9a-f]{80})\napproved=([0-9a-f]{80})\n")
CHECKPOINT_RETAINED = re.compile(rb"state=checkpoint-retained\n" + WITNESS_ANCHORS)
ROTATION_FIELDS = rb"current-key-id=([0-9a-f]{64})\nnew-key-id=([0-9a-f]{64})\nrotation-digest=([0-9a-f]{64})\n"
WITNESS_RECEIPTS = {
    "context-checkpoint-verify": re.compile(rb"state=checkpoint-verified\n" + WITNESS_ANCHORS),
    "context-witness-key-preview": re.compile(rb"state=witness-key-rotation-preview\n" + WITNESS_ANCHORS + ROTATION_FIELDS),
    "context-witness-key-stage": re.compile(rb"state=witness-key-rotation-staged\n" + WITNESS_ANCHORS + ROTATION_FIELDS),
    "context-witness-key-retain": re.compile(rb"state=witness-key-id-retained\n" + WITNESS_ANCHORS + ROTATION_FIELDS),
}
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
FIELDS = {"database", "sourceKey", "targetKey", "profile", "confirmedOffline"}
STORAGE_FIELDS = {"storageExport", "sourceKey", "targetKey", "sourceProfile", "targetProfile", "confirmedOffline"}
SUMMARY = re.compile(
    rb"(dry-run|staged commit) verified: dataRows=([0-9]{1,10}) metaRows=([0-9]{1,10}) "
    rb"protectedValueRows=([0-9]{1,10}); source unchanged\n"
)
STORAGE_PROFILES = (*PROFILES, "herradura-hske-nla1-aead-256", "herradura-hske-duplex-256")
STORAGE_SUMMARY = re.compile(
    rb"(dry-run|staged storage) verified: internalDBs=3 payloadParts=([0-9]{1,3}); source unchanged; "
    rb"runtime default=([a-z0-9-]+)\nSource profiles: "
    + b" ".join(profile.encode("ascii") + rb"=([0-9]{1,20})" for profile in STORAGE_PROFILES)
    + rb"\n"
)
INTERNAL_DATABASES = {"ResourcesDB", "RolesDB", "LogsDB"}
CLI_STATUS = b"verified\nsource-unchanged\noffline-staging-only\n"
STORAGE_STATUS = b"verified\nsource-unchanged\nwhole-export-verified\n"


@dataclass
class Review:
    id: str
    request: dict
    fingerprints: tuple
    expires: float


def private_directory(path):
    info = path.lstat()
    if (path != path.resolve() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("expected a canonical, owner-only directory (0700)")
    return info.st_dev, info.st_ino


def private_file(path, limit, *, minimum=1):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or not minimum <= info.st_size <= limit):
        raise ValueError("unsafe workspace file")
    return path


def validate_catalog_name(name):
    if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,119}", name)
            or name in {"catalog.json", "operator.token"}):
        raise ValueError("catalog entries must name files or directories in the workspace")


def validate_scope(entry):
    for field in ("deployment", "organization"):
        if not isinstance(entry[field], str) or not re.fullmatch(r"[0-9a-f]{32}", entry[field]):
            raise ValueError("checkpoint scope requires lowercase hex identifiers")


def private_hex_pin(path, digits):
    value = private_file(path, digits + 1).read_bytes().removesuffix(b"\n")
    if len(value) != digits or not re.fullmatch(rb"[0-9a-f]+", value):
        raise ValueError("Invalid retained digest or witness token file.")
    return value.decode("ascii")


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def lock_checkpoint(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # The CLI keeps the lock even if the web server is interrupted.
        yield fd
    finally:
        os.close(fd)


def fingerprint(path):
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def storage_inventory(directory, limit):
    private_directory(directory)
    files = {}
    total = 0
    for path in directory.iterdir():
        if len(files) >= MAX_EXPORT_FILES or path.name.endswith(("-wal", "-shm", "-journal")):
            raise ValueError("use a flat export with at most 256 files and no SQLite sidecars")
        total += private_file(path, MAX_EXPORT_BYTES).stat().st_size
        if total > limit:
            raise ValueError("storage files exceed the workspace size limit")
        files[path.name] = fingerprint(path)
    if not INTERNAL_DATABASES <= files.keys():
        raise ValueError("the export must contain ResourcesDB, RolesDB, and LogsDB")
    return sha256(json.dumps(files, sort_keys=True).encode("ascii")).hexdigest()


class Workspace:
    def __init__(self, root, admin):
        self.root = Path(root).absolute()
        self.identity = private_directory(self.root)
        self.admin = Path(admin).resolve(strict=True)
        if not self.admin.is_file() or not os.access(self.admin, os.X_OK):
            raise ValueError("provide the installed caumedse-admin executable")
        token = private_file(self.root / "operator.token", 128).read_bytes().removesuffix(b"\n")
        if not re.fullmatch(rb"[A-Za-z0-9_-]{43}", token):
            raise ValueError("operator.token must contain a 32-byte URL-safe token")
        self.authorization = b"Bearer " + token
        self.catalog = json.loads(private_file(self.root / "catalog.json", 65536).read_bytes())
        if (not isinstance(self.catalog, dict)
                or self.catalog.keys() - {"databases", "keys", "storageExports", "witnessCheckpoints",
                                          "columnReleases", "columnReleasePreparations", "columnReleaseCompletions",
                                          "columnAdmissionCompletions", "columnAdmissionPreparations",
                                          "columnPublicationPreparations", "columnPublications", "copyPlans",
                                          "copyV2PromotionPreparations", "copyV2Verifications", "copyV2Approvals", "copyV2Stages", "copyV2Bindings", "copyV2Advances", "copyV2Commits", "copyV2Statuses", "copyV2Previews", "copyInstallInitializations", "copyPlanPreparations", "copyPlanCommits", "copyPlanAdvances",
                                          "copyCandidates", "copyRegistrations", "copyExports", "copyDestinations",
                                          *COPY_SCHEMA_SIX}):
            raise ValueError("invalid catalog sections")
        for section, entries in self.catalog.items():
            if not isinstance(entries, dict) or len(entries) > 100 or (section == "keys" and not entries):
                raise ValueError("invalid catalog section size or type")
            for alias, filename in entries.items():
                if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", alias):
                    raise ValueError("invalid catalog alias")
                if section == "copyV2Previews":
                    self.validate_column_step(filename, (COPY_PLAN_FIELDS - {"planDigestFile"}) | {"passwordFile"})
                elif section in ("copyPlanPreparations", "copyInstallInitializations"):
                    self.validate_column_step(filename, COPY_PLAN_FIELDS - {"planDigestFile"})
                elif section in COPY_SCHEMA_SIX:
                    fields = COPY_PLAN_FIELDS | {"candidateDirectory", "publicationFile"}
                    if section in COPY_INSTALL_JOURNALS:
                        fields.update({"currentRegistryFile", "currentCatalogFile"})
                    else:
                        fields.add("organizationKey")
                    if section != "copyPublicationPreparations":
                        fields.add("publicationDigestFile")
                    self.validate_column_step(filename, fields)
                elif section in ("copyCandidates", "copyRegistrations", "copyExports", "copyDestinations"):
                    self.validate_column_step(filename, COPY_PLAN_FIELDS | {"candidateDirectory", "organizationKey"})
                elif section == "copyV2PromotionPreparations":
                    self.validate_column_step(filename, COPY_PLAN_FIELDS | {
                        "currentWitnessTokenFile", "stagedImage", "imageDigestFile", "imageReceipt",
                        "receiptDigestFile", "destinationDirectory", "destinationImage", "promotionIntent"})
                elif section in ("copyV2Approvals", "copyV2Verifications"):
                    fields = COPY_PLAN_FIELDS | {"currentWitnessTokenFile", "passwordFile", "targetPasswordFile",
                                                 "stagedImage", "imageDigestFile", "imageReceipt"}
                    if section == "copyV2Verifications":
                        fields.add("receiptDigestFile")
                    self.validate_column_step(filename, fields)
                elif section == "copyV2Stages":
                    self.validate_column_step(filename, COPY_PLAN_FIELDS | {
                        "currentWitnessTokenFile", "passwordFile", "targetPasswordFile", "outputImage"})
                elif section == "copyV2Bindings":
                    self.validate_column_step(filename, COPY_PLAN_FIELDS | {"currentWitnessTokenFile"})
                elif section in ("copyPlanAdvances", "copyV2Advances"):
                    self.validate_column_step(filename, COPY_PLAN_FIELDS | {"approvedRegistryFile"})
                elif section in ("copyPlans", "copyPlanCommits", "copyV2Statuses", "copyV2Commits"):
                    self.validate_column_step(filename, COPY_PLAN_FIELDS)
                elif section == "witnessCheckpoints":
                    self.validate_witness_entry(filename)
                elif section == "columnReleases":
                    self.validate_column_release(filename)
                elif section == "columnReleasePreparations":
                    self.validate_column_step(filename, COLUMN_RELEASE_PREPARATION_FIELDS)
                elif section == "columnPublications":
                    self.validate_column_step(filename, COLUMN_PUBLICATION_FIELDS | {"publicationDigestFile"})
                elif section == "columnPublicationPreparations":
                    self.validate_column_step(filename, COLUMN_PUBLICATION_FIELDS)
                elif section == "columnAdmissionPreparations":
                    self.validate_column_step(filename, COLUMN_ADMISSION_PREPARATION_FIELDS, {"publicationDigestFile"})
                elif section == "columnAdmissionCompletions":
                    self.validate_column_step(filename, COLUMN_ADMISSION_FIELDS)
                elif section == "columnReleaseCompletions":
                    self.validate_column_step(filename, COLUMN_RELEASE_FIELDS - {"witnessTokenFile"})
                else:
                    validate_catalog_name(filename)
        databases = set(self.catalog.get("databases", {}).values())
        exports = set(self.catalog.get("storageExports", {}).values())
        keys = set(self.catalog.get("keys", {}).values())
        releases = self.catalog.get("columnReleases", {}).values()
        publications = [*self.catalog.get("columnPublicationPreparations", {}).values(),
                        *self.catalog.get("columnPublications", {}).values()]
        admissions = self.catalog.get("columnAdmissionPreparations", {}).values()
        preparations = self.catalog.get("columnReleasePreparations", {}).values()
        completions = [*self.catalog.get("columnReleaseCompletions", {}).values(),
                       *self.catalog.get("columnAdmissionCompletions", {}).values()]
        plans = [*self.catalog.get("copyPlans", {}).values(),
                 *(entry for section in COPY_SCHEMA_SIX for entry in self.catalog.get(section, {}).values()),
                 *self.catalog.get("copyDestinations", {}).values(),
                 *self.catalog.get("copyExports", {}).values(),
                 *self.catalog.get("copyRegistrations", {}).values(),
                 *self.catalog.get("copyCandidates", {}).values(),
                 *self.catalog.get("copyPlanAdvances", {}).values(),
                 *self.catalog.get("copyPlanCommits", {}).values(),
                 *self.catalog.get("copyInstallInitializations", {}).values(),
                 *self.catalog.get("copyV2PromotionPreparations", {}).values(),
                 *self.catalog.get("copyV2Verifications", {}).values(),
                 *self.catalog.get("copyV2Approvals", {}).values(),
                 *self.catalog.get("copyV2Stages", {}).values(),
                 *self.catalog.get("copyV2Bindings", {}).values(),
                 *self.catalog.get("copyV2Advances", {}).values(),
                 *self.catalog.get("copyV2Commits", {}).values(),
                 *self.catalog.get("copyV2Statuses", {}).values(),
                 *self.catalog.get("copyV2Previews", {}).values(),
                 *self.catalog.get("copyPlanPreparations", {}).values()]
        if not (databases or exports or plans or self.catalog.get("witnessCheckpoints") or releases
                or publications or admissions or preparations or completions):
            raise ValueError("configure an export, witness checkpoint, column release, or column operation")
        if (databases or exports) and (not keys or databases & exports or keys & (databases | exports)):
            raise ValueError("configure distinct database, storage and key entries")
        entries = self.catalog.get("witnessCheckpoints", {}).values()
        destinations = [entry["stagingDirectory"] for entry in entries if "stagingDirectory" in entry]
        destinations.extend(entry["revocationDirectory"] for entry in releases if "revocationDirectory" in entry)
        destinations.extend(entry["admissionJournal"] for entry in admissions)
        destinations.extend(entry["releaseEnvelope"] for entry in preparations)
        inputs = databases | exports | keys | {
            entry[field] for entry in entries
            for field in WITNESS_PATHS.keys() | {"custodyDirectory", "newWitnessKey", "checkpointApproval"}
            if field in entry
        }
        for entry in plans:
            inputs.update(entry[field] for field in entry.keys() - {"planFile", "deployment", "organization"})
        for entry in releases:
            inputs.update(entry[field] for field in
                          entry.keys() - {"deployment", "organization", "registration", "revocationDirectory"})
            if "registration" in entry:
                inputs.update(entry["registration"][field] for field in ("catalogDirectory", "registrationKey"))
        for entry in admissions:
            inputs.update(entry[field] for field in entry.keys() - {"deployment", "organization", "admissionJournal"})
        for entry in preparations:
            inputs.update(entry[field] for field in entry.keys() - {"deployment", "organization", "releaseEnvelope"})
        for entry in (*publications, *completions):
            inputs.update(entry[field] for field in entry.keys() - {"deployment", "organization"})
        authority_roots = exports | {entry[field] for entry in (*releases, *publications, *admissions, *preparations, *completions)
                                     for field in COLUMN_RELEASE_DIRECTORIES}
        authority_roots.update(entry[field] for entry in entries
                               for field in ("registryDirectory", "witnessDirectory", "custodyDirectory"))
        authority_roots.update(entry[field] for entry in plans
                               for field in ("registryDirectory", "witnessDirectory", "custodyDirectory", "exportDirectory"))
        if any(entry["registration"]["catalogDirectory"] in authority_roots
               for entry in releases if "registration" in entry):
            raise ValueError("registration catalogs must be separate from configured authorities and exports")
        if len(set(destinations)) != len(destinations) or inputs.intersection(destinations):
            raise ValueError("use distinct output paths for witness staging, revocation, admission and release preparation")
        self.worker = Lock()
        self.reviews = {}
        self.active_checkpoint = None

    def check_root(self):
        if private_directory(self.root) != self.identity:
            raise ValueError("workspace directory changed")

    @staticmethod
    def validate_witness_entry(entry):
        if (not isinstance(entry, dict) or not WITNESS_FIELDS <= entry.keys()
                or entry.keys() - WITNESS_FIELDS - {"newWitnessKey", "stagingDirectory", "allowKeyRetention",
                                                    "checkpointApproval"}):
            raise ValueError("invalid witness checkpoint catalog entry")
        validate_scope(entry)
        for field in entry.keys() - {"deployment", "organization", "allowKeyRetention"}:
            validate_catalog_name(entry[field])
        if len({entry[field] for field in ("registryDirectory", "witnessDirectory", "custodyDirectory")}) != 3:
            raise ValueError("registry, witness, and custody directories must be separate")
        if "stagingDirectory" in entry and "newWitnessKey" not in entry:
            raise ValueError("witness staging requires a proposed key")
        retention = entry.get("allowKeyRetention", False)
        if not isinstance(retention, bool) or (retention and "stagingDirectory" not in entry):
            raise ValueError("witness key retention requires explicit opt-in and a staging destination")

    def copy_arguments(self, request, action):
        fields = {"copyPlan"}
        confirmation = {"prepare-promotion-v2": "confirmedV2PromotionPreparation",
                        "approve-staged-v2": "confirmedV2Approval",
                        "stage-v2": "confirmedV2Stage",
                        "advance-v2-witness": "confirmedV2Advance",
                        "commit-v2": "confirmedV2Commit",
                        "preview-v2": "confirmedPreview",
                        "abort-install": "confirmedInstallAbort",
                        "complete-install": "confirmedInstallCompletion",
                        "advance-install-witness": "confirmedInstallAdvance",
                        "prepare-install": "confirmedInstallPreparation",
                        "init-install": "confirmedInitialization",
                        "prepare": "confirmedPreparation", "commit": "confirmedCommit",
                        "publication": "confirmedPublication", "advance": "confirmedAdvance"}.get(action)
        if action in COPY_READ_ONLY or confirmation:
            fields.add("confirmedOffline")
        if confirmation:
            fields.update({"approvalId", confirmation})
        if (not isinstance(request, dict) or request.keys() != fields
                or not isinstance(request["copyPlan"], str)
                or ("confirmedOffline" in fields and request["confirmedOffline"] is not True)
                or (confirmation and (request[confirmation] is not True
                                      or not isinstance(request["approvalId"], str)))):
            raise ValueError("Select a copy plan and confirm the requested offline action.")
        sections = {"destination": "copyDestinations", "export": "copyExports",
                    "registration": "copyRegistrations", "candidate": "copyCandidates",
                    "init-install": "copyInstallInitializations", "init-install-review": "copyInstallInitializations",
                    "advance-v2-witness": "copyV2Advances", "advance-v2-witness-review": "copyV2Advances",
                    "commit-v2": "copyV2Commits", "commit-v2-review": "copyV2Commits",
                    "prepare-promotion-v2": "copyV2PromotionPreparations",
                    "prepare-promotion-v2-review": "copyV2PromotionPreparations",
                    "verify-staged-v2": "copyV2Verifications",
                    "approve-staged-v2": "copyV2Approvals", "approve-staged-v2-review": "copyV2Approvals",
                    "stage-v2": "copyV2Stages", "stage-v2-review": "copyV2Stages",
                    "bind-v2": "copyV2Bindings",
                    "status-v2": "copyV2Statuses",
                    "preview-v2": "copyV2Previews", "preview-v2-review": "copyV2Previews",
                    "status": "copyPlans", "prepare": "copyPlanPreparations", "review": "copyPlanPreparations",
                    "commit": "copyPlanCommits", "commit-review": "copyPlanCommits",
                    "advance": "copyPlanAdvances", "advance-review": "copyPlanAdvances",
                    "prepare-install": "copyInstallPreparations", "prepare-install-review": "copyInstallPreparations",
                    "abort-install": "copyInstallAborts", "abort-install-review": "copyInstallAborts",
                    "complete-install": "copyInstallCompletions", "complete-install-review": "copyInstallCompletions",
                    "advance-install-witness": "copyInstallAdvances",
                    "advance-install-witness-review": "copyInstallAdvances",
                    "install-status": "copyInstallStatuses",
                    "publication-status": "copyPublications",
                    "publication": "copyPublicationPreparations", "publication-review": "copyPublicationPreparations"}
        section = sections[action]
        publishing = section in COPY_SCHEMA_SIX
        entry = self.catalog.get(section, {}).get(request["copyPlan"])
        if entry is None:
            raise ValueError("Select a configured copy plan.")
        self.check_root()
        for field in ("registryDirectory", "witnessDirectory", "exportDirectory", "custodyDirectory"):
            private_directory(self.root / entry[field])
        approval = private_file(self.root / entry["approvalFile"], 1024 * 1024)
        approval_digest = private_hex_pin(self.root / entry["approvalDigestFile"], 64)
        if fingerprint(approval) != approval_digest:
            raise ValueError("The approval does not match its retained digest.")
        plan = self.root / entry["custodyDirectory"] / entry["planFile"]
        try:
            manifest = json.loads(approval.read_bytes())
        except (ValueError, RecursionError):
            raise ValueError("Invalid copy approval.") from None
        paths = {"manager": self.root / entry["registryDirectory"], "witness": self.root / entry["witnessDirectory"],
                 "export": self.root / entry["exportDirectory"], "plan": plan}
        schema = 6 if publishing else COPY_CHECK_SCHEMAS.get(action, 1)
        if section in ("copyV2Previews", "copyV2Statuses", "copyV2Commits", "copyV2Advances",
                       "copyV2Bindings", "copyV2Stages", "copyV2Approvals", "copyV2Verifications",
                       "copyV2PromotionPreparations"):
            schema = 7
        if (not isinstance(manifest, dict) or manifest.get("schema") != schema
                or any(manifest.get(field) != entry[field] for field in ("deployment", "organization"))
                or any(manifest.get(field) != str(path) for field, path in paths.items())):
            raise ValueError("The approval must describe the configured copy plan and schema.")
        registry_key = private_file(self.root / entry["registryKey"], 65)
        witness_key = private_file(self.root / entry["witnessKey"], 65)
        token = private_hex_pin(self.root / entry["witnessTokenFile"], 80)
        args = [str(self.admin), "context-copy-plan", "--approval", str(approval),
                "--confirmed-offline", str(approval), "--registry-key-file", str(registry_key),
                "--witness-directory", str(paths["witness"]), "--witness-key-file", str(witness_key),
                "--retained-witness-token", token]
        if section not in ("copyPlanPreparations", "copyInstallInitializations", "copyV2Previews"):
            digest = private_hex_pin(self.root / entry["planDigestFile"], 64)
            if fingerprint(private_file(plan, MAX_COPY_PLAN)) != digest:
                raise ValueError("The plan does not match its retained digest.")
            args.extend(("--plan-digest", digest, "--status"))
        if action in COPY_CHECK_SCHEMAS or publishing:
            directory = self.root / entry["candidateDirectory"]
            private_directory(directory)
            files = {"source": paths["export"], "candidate": directory}
            if action != "candidate":
                files["resources"] = paths["export"]
            if schema >= 5 and manifest.get("destinationResources") != str(directory / "ResourcesDB"):
                raise ValueError("The destination ResourcesDB must be beside the staged candidate.")
            for field, parent in files.items():
                value = manifest.get(field)
                if not isinstance(value, str) or Path(value).parent != parent or value != str(Path(value)):
                    raise ValueError("The approved file must be a direct child of its configured directory.")
                validate_catalog_name(Path(value).name)
            if section in COPY_INSTALL_JOURNALS:
                args[-1] = "--install-status"
                registry = private_hex_pin(self.root / entry["currentRegistryFile"], 146)
                catalog = private_hex_pin(self.root / entry["currentCatalogFile"], 80)
                args.extend(("--current-registry", registry, "--current-catalog", catalog))
            else:
                key = private_file(self.root / entry["organizationKey"], 257)
                if section == "copyInstallPreparations":
                    args[-1] = "--prepare-install"
                elif action == "publication-status":
                    args[-1] = "--publication-status"
                else:
                    args[-1] = "--prepare-publication" if publishing else f"--check-{action}"
                args.extend(("--org-key-file", str(key)))
        details = dict(approvalFile=approval.name, approvalDigest=approval_digest,
                       witnessTokenFile=entry["witnessTokenFile"], planFile=str(plan.relative_to(self.root)),
                       deployment=entry["deployment"], organization=entry["organization"])
        if action in ("registration", "export", "destination"):
            details["resourcesDigest"] = manifest.get("resourcesDigest")
        if action == "destination":
            details["destinationResourcesDigest"] = manifest.get("destinationResourcesDigest")
        if publishing:
            output = plan.parent / entry["publicationFile"]
            if manifest.get("publicationPlan") != str(output) or not isinstance(manifest.get("destinationMap"), str):
                raise ValueError("The approval must name the configured publication plan and destination map.")
            if section != "copyPublicationPreparations":
                pin = private_hex_pin(self.root / entry["publicationDigestFile"], 64)
                if fingerprint(private_file(output, 512)) != pin:
                    raise ValueError("The publication plan does not match its retained digest.")
                args.extend(("--publication-digest", pin))
            details.update(publicationFile=str(output.relative_to(self.root)), destinationMap=manifest["destinationMap"],
                           planDigest=digest, resourcesDigest=manifest.get("resourcesDigest"),
                           destinationResourcesDigest=manifest.get("destinationResourcesDigest"))
            if section in COPY_INSTALL_JOURNALS:
                details.update(registry=registry, publicationPlanDigest=pin)
            if section != "copyInstallPreparations":
                return args, output, details
            details["publicationPlanDigest"] = pin
        if section in ("copyInstallInitializations", "copyInstallPreparations"):
            catalog = manifest.get("catalog")
            if not isinstance(catalog, str) or not re.fullmatch(r"[0-9a-f]{80}", catalog):
                raise ValueError("The approval must contain a catalog pin.")
            details["catalog"] = catalog
            if section == "copyInstallInitializations":
                args.append("--init-install")
        if section in ("copyPlanAdvances", "copyV2Advances"):
            details["approvedRegistryFile"] = entry["approvedRegistryFile"]
            details["approvedRegistry"] = private_hex_pin(self.root / entry["approvedRegistryFile"], 146)
        if schema == 7:
            source = manifest.get("source")
            if not isinstance(source, str) or Path(source).parent != paths["export"] or str(Path(source)) != source:
                raise ValueError("The source must be a direct child of the configured export.")
            validate_catalog_name(Path(source).name)
            details["catalog"] = manifest.get("catalog")
            if section != "copyV2Previews":
                details.update(source=Path(source).name, sourceDigest=manifest.get("sourceDigest"),
                               sourceMap=manifest.get("map"))
                args[-1] = "--status-v2"
                if "currentWitnessTokenFile" in entry:
                    current = private_hex_pin(self.root / entry["currentWitnessTokenFile"], 80)
                    args[-1] = "--bind-v2"
                    args.extend(("--current-witness-token", current))
                if section == "copyV2PromotionPreparations":
                    image = plan.parent / entry["stagedImage"]
                    receipt = plan.parent / entry["imageReceipt"]
                    intent = plan.parent / entry["promotionIntent"]
                    destination = self.root / entry["destinationDirectory"] / entry["destinationImage"]
                    identity = private_directory(destination.parent)
                    if identity[0] != plan.parent.stat().st_dev:
                        raise ValueError("The destination must be on the staging filesystem.")
                    for suffix in ("", "-wal", "-shm", "-journal"):
                        if os.path.lexists(str(destination) + suffix):
                            raise ValueError("The destination and its SQLite sidecars must be absent.")
                    details["imageDigest"] = private_hex_pin(self.root / entry["imageDigestFile"], 64)
                    details["receiptDigest"] = private_hex_pin(self.root / entry["receiptDigestFile"], 64)
                    for path, field, limit in ((Path(source), "sourceDigest", MAX_V2_IMAGE),
                                               (image, "imageDigest", MAX_V2_IMAGE),
                                               (receipt, "receiptDigest", MAX_V2_RECEIPT)):
                        if fingerprint(private_file(path, limit)) != details[field]:
                            raise ValueError("The promotion evidence does not match its approved digest.")
                    details.update(currentWitnessTokenFile=entry["currentWitnessTokenFile"],
                                   stagedImage=str(image.relative_to(self.root)),
                                   imageReceipt=str(receipt.relative_to(self.root)),
                                   destinationImage=str(destination.relative_to(self.root)),
                                   promotionIntent=str(intent.relative_to(self.root)))
                    if os.path.lexists(intent):
                        details["existingIntentDigest"] = fingerprint(private_file(intent, MAX_V2_INTENT))
                    return args, intent, details
                if section in ("copyV2Stages", "copyV2Approvals", "copyV2Verifications"):
                    password = private_file(self.root / entry["passwordFile"], 256)
                    target = private_file(self.root / entry["targetPasswordFile"], 256)
                    if fingerprint(private_file(Path(source), MAX_V2_IMAGE)) != details["sourceDigest"]:
                        raise ValueError("The source image does not match the approved digest.")
                    details.update(passwordFile=password.name, targetPasswordFile=target.name,
                                   currentWitnessTokenFile=entry["currentWitnessTokenFile"])
                    if section == "copyV2Stages":
                        output = plan.parent / entry["outputImage"]
                        details["outputImage"] = str(output.relative_to(self.root))
                    else:
                        image = plan.parent / entry["stagedImage"]
                        digest = private_hex_pin(self.root / entry["imageDigestFile"], 64)
                        if fingerprint(private_file(image, MAX_V2_IMAGE)) != digest:
                            raise ValueError("The staged image does not match its retained digest.")
                        output = plan.parent / entry["imageReceipt"]
                        details.update(stagedImage=str(image.relative_to(self.root)), imageDigest=digest,
                                       imageReceipt=str(output.relative_to(self.root)))
                        if section == "copyV2Verifications":
                            pin = private_hex_pin(self.root / entry["receiptDigestFile"], 64)
                            if fingerprint(private_file(output, MAX_V2_RECEIPT)) != pin:
                                raise ValueError("The receipt does not match its retained digest.")
                            args[args.index("--bind-v2")] = "--verify-staged-v2"
                            args.extend(("--password-file", str(password), "--target-password-file", str(target),
                                         "--staged-image", str(image), "--image-digest", digest,
                                         "--image-receipt", str(output), "--receipt-digest", pin))
                        elif os.path.lexists(output):
                            details["existingReceiptDigest"] = fingerprint(private_file(output, MAX_V2_RECEIPT))
                    return args, output, details
                return args, plan, details
            password = private_file(self.root / entry["passwordFile"], 256)
            source_digest = manifest.get("sourceDigest")
            if fingerprint(private_file(Path(source), MAX_V2_IMAGE)) != source_digest:
                raise ValueError("The source image does not match the approved digest.")
            details.update(source=Path(source).name, sourceDigest=source_digest, passwordFile=password.name,
                           sourceMap=manifest.get("map"),
                           registry=manifest.get("registry"))
            args.extend(("--preview-v2", "--password-file", str(password)))
        if section == "copyPlanPreparations":
            args.append("--prepare")
        return args, plan, details

    def witness_arguments(self, request, command):
        approval = {"context-witness-key-stage": "confirmedStage",
                    "context-witness-key-retain": "confirmedCutover"}.get(command)
        fields = {"witnessCheckpoint", "confirmedOffline"}
        if approval:
            fields.update({approval, "rotationDigest"})
        if (not isinstance(request, dict) or request.keys() != fields
                or request["confirmedOffline"] is not True or not isinstance(request["witnessCheckpoint"], str)):
            raise ValueError("select a checkpoint and confirm authority writers are stopped")
        if approval and (request[approval] is not True or not isinstance(request["rotationDigest"], str)
                         or not re.fullmatch(r"[0-9a-f]{64}", request["rotationDigest"])):
            raise ValueError("supply the approved rotation digest and explicitly confirm the operation")
        entry = self.witness_entry(request["witnessCheckpoint"])
        if approval == "confirmedCutover" and not entry.get("allowKeyRetention"):
            raise ValueError("This checkpoint has no configured permission to update custody.")
        args = self.witness_authority_arguments(entry, command)
        if command != "context-checkpoint-verify":
            if "newWitnessKey" not in entry:
                raise ValueError("This checkpoint has no configured proposed witness key.")
            key = private_file(self.root / entry["newWitnessKey"], 65)
            args.extend(("--new-witness-key-file", str(key)))
        if approval:
            if "stagingDirectory" not in entry:
                raise ValueError("This checkpoint has no configured staging destination.")
            args.extend(("--approved-rotation-digest", request["rotationDigest"],
                         "--staging-directory", str(self.root / entry["stagingDirectory"])))
        return args

    def witness_entry(self, alias):
        entry = self.catalog.get("witnessCheckpoints", {}).get(alias)
        if entry is None:
            raise ValueError("select a configured witness checkpoint")
        return entry

    def witness_authority_arguments(self, entry, command):
        self.check_root()
        args = [str(self.admin), command,
                "--deployment", entry["deployment"], "--organization", entry["organization"]]
        for field, option in WITNESS_PATHS.items():
            path = self.root / entry[field]
            if field.endswith("Directory"):
                private_directory(path)
            else:
                private_file(path, 65)
            args.extend((option, str(path)))
        custody = self.root / entry["custodyDirectory"]
        private_directory(custody)
        record = private_file(custody / entry["custodyFile"], 512)
        return [*args, "--retained-witness-custody-file", str(record)]

    def checkpoint_approval(self, alias, entry):
        self.check_root()
        if "checkpointApproval" not in entry:
            raise ValueError("This checkpoint has no configured advance approval.")
        record = private_file(self.root / entry["checkpointApproval"], 256).read_bytes()
        pair = CHECKPOINT_APPROVAL.fullmatch(record)
        if not pair:
            raise ValueError("The checkpoint approval file has an invalid format.")
        previous, approved = (value.decode("ascii") for value in pair.groups())
        predecessor, successor = int(previous[:16], 16), int(approved[:16], 16)
        if successor != predecessor + 1:
            raise ValueError("The checkpoint approval must advance exactly one revision.")
        scope = json.dumps([str(self.root), alias, entry], sort_keys=True).encode("utf-8")
        approval_id = sha256(scope + b"\n" + record).hexdigest()
        return previous, approved, dict(approvalId=approval_id, previousRevision=str(predecessor),
                                        approvedRevision=str(successor))

    @staticmethod
    def validate_column_step(entry, fields, optional=frozenset()):
        if not isinstance(entry, dict) or not fields <= entry.keys() or entry.keys() - fields - optional:
            raise ValueError("invalid column operation catalog entry")
        validate_scope(entry)
        names = [entry[field] for field in entry.keys() - {"deployment", "organization"}]
        for name in names:
            validate_catalog_name(name)
        if len(set(names)) != len(names):
            raise ValueError("configure separate column operation files and directories")

    @staticmethod
    def validate_column_release(entry):
        optional = {"passwordFile", "registration", "revocationDirectory"}
        if (not isinstance(entry, dict) or not COLUMN_RELEASE_FIELDS <= entry.keys()
                or entry.keys() - COLUMN_RELEASE_FIELDS - optional - {"revocationDigestFile"}
                or not entry.keys() & optional
                or ("revocationDigestFile" in entry and "revocationDirectory" not in entry)):
            raise ValueError("invalid released column catalog entry")
        validate_scope(entry)
        names = [entry[field] for field in entry.keys() - {"deployment", "organization", "registration"}]
        if "registration" in entry:
            target = entry["registration"]
            required = COLUMN_REGISTRATION_OPTIONS.keys() | {"catalogDirectory", "registrationKey"}
            if (not isinstance(target, dict)
                    or not required <= target.keys() or target.keys() - required - {"allowUnregister"}
                    or target["metadataProfile"] not in PROFILES
                    or not isinstance(target.get("allowUnregister", False), bool)):
                raise ValueError("invalid column registration target")
            for field in ("orgResourceId", "storageId", "documentId"):
                value = target[field]
                if not isinstance(value, str) or not re.fullmatch(r"[^\x00-\x1f\x7f]{1,256}", value):
                    raise ValueError("invalid registration identifier")
            names.extend((target["catalogDirectory"], target["registrationKey"]))
        for name in names:
            validate_catalog_name(name)
        if len(set(names)) != len(names):
            raise ValueError("configure separate released column files and directories")

    def column_read_arguments(self, request):
        if (not isinstance(request, dict) or request.keys() != {"release", "table", "row", "field", "confirmedOffline"}
                or request["confirmedOffline"] is not True or not isinstance(request["release"], str)):
            raise ValueError("Select a release and confirm that export writers are stopped.")
        for field in ("table", "field"):
            value = request[field]
            if not isinstance(value, str) or "\x00" in value or not 1 <= len(value.encode("utf-8")) <= 256:
                raise ValueError("Table and field must be nonempty names of at most 256 UTF-8 bytes.")
        row = request["row"]
        if not isinstance(row, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", row) or int(row) > 2**63 - 1:
            raise ValueError("Row must be a positive 64-bit integer.")
        entry = self.column_release(request["release"])
        if "passwordFile" not in entry:
            raise ValueError("This release has no configured download access.")
        args = self.column_release_arguments(entry, "context-column-read")
        password = private_file(self.root / entry["passwordFile"], 256)
        return [*args, "--password-file", str(password), "--table", request["table"], "--row", row,
                "--field", request["field"]]

    def column_release(self, alias):
        entry = self.catalog.get("columnReleases", {}).get(alias)
        if entry is None:
            raise ValueError("Select a configured column release.")
        return entry

    def column_export_arguments(self, entry, command, *, recovery=False):
        self.check_root()
        args = [str(self.admin), command,
                "--deployment", entry["deployment"], "--organization", entry["organization"]]
        for field, option in COLUMN_EXPORT_PATHS.items():
            path = self.root / entry[field]
            if field == "publishedExport" and command == "context-column-publication":
                if os.path.lexists(path):
                    if not recovery:
                        raise ValueError("The publication destination must be absent.")
                    private_directory(path)
            elif field in COLUMN_RELEASE_DIRECTORIES:
                private_directory(path)
            else:
                private_file(path, 65)
            args.extend((option, str(path)))
        return args

    def column_release_arguments(self, entry, command, *, require_witness=True):
        args = self.column_export_arguments(entry, command)
        envelope = private_file(self.root / entry["releaseEnvelope"], MAX_RELEASE_ENVELOPE)
        args.extend(("--release-envelope", str(envelope)))
        args.extend(("--release-digest", private_hex_pin(self.root / entry["releaseDigestFile"], 64)))
        if require_witness:
            args.extend(("--retained-witness-token", private_hex_pin(self.root / entry["witnessTokenFile"], 80)))
        return args

    def column_approval_step(self, alias, operation):
        sections = {"publication": "columnPublicationPreparations", "admission": "columnAdmissionPreparations",
                    "publish": "columnPublications", "recover": "columnPublications"}
        section = sections[operation]
        entry = self.catalog.get(section, {}).get(alias)
        if entry is None:
            raise ValueError("Select a configured export.")
        command = "context-column-admission" if operation == "admission" else "context-column-publication"
        args = self.column_export_arguments(entry, command, recovery=operation == "recover")
        args.insert(2, operation if operation in ("publish", "recover") else "prepare")
        approval = private_file(self.root / entry["approvalFile"], MAX_ADMISSION_APPROVAL)
        digest = private_hex_pin(self.root / entry["approvalDigestFile"], 64)
        if fingerprint(approval) != digest:
            raise ValueError("The approval does not match the independently retained digest.")
        args.extend(("--approval", str(approval), "--approval-digest", digest,
                     "--retained-witness-token", private_hex_pin(self.root / entry["witnessTokenFile"], 80)))
        details = dict(publishedExport=entry["publishedExport"], approvalFile=approval.name, approvalDigest=digest,
                       witnessTokenFile=entry["witnessTokenFile"])
        if operation == "admission":
            output = self.root / entry["admissionJournal"]
            args.extend(("--admission-journal", str(output)))
            details["admissionJournal"] = output.name
        else:
            output = self.publication_intent(approval, entry, details, recovery=operation == "recover")
        if "publicationDigestFile" in entry:
            pin = private_hex_pin(self.root / entry["publicationDigestFile"], 64)
            args.extend(("--publication-digest", pin))
            details["publicationDigest"] = pin
            if operation in ("publish", "recover") and fingerprint(private_file(output, MAX_PUBLICATION_INTENT)) != pin:
                raise ValueError("The intent does not match the independently retained publication digest.")
        for field, option in (("sourceKey", "--source-key-file"), ("registrationKey", "--registration-key-file"),
                              ("passwordFile", "--password-file")):
            args.extend((option, str(private_file(self.root / entry[field], 256))))
        details["approvalId"] = sha256(json.dumps([alias, args, details, self.identity]).encode()).hexdigest()
        return args, output, details

    def publication_intent(self, approval, entry, details, *, recovery):
        try:
            manifest = json.loads(approval.read_bytes())
            directory = Path(manifest["publicationDirectory"])
            job = manifest["publicationJob"]
            stage = manifest["staging"]
        except (KeyError, TypeError, ValueError, RecursionError):
            raise ValueError("Invalid publication approval.") from None
        for name in (directory.name, job, stage):
            validate_catalog_name(name)
        if (manifest["publicationDirectory"] != str(self.root / directory.name)
                or directory.name == stage or {directory.name, stage} & set(entry.values())
                or "publicationDigest" in manifest):
            raise ValueError("Configure a separate workspace stage and publication directory for a new intent.")
        private_directory(directory)
        staged = self.root / stage
        published = self.root / entry["publishedExport"]
        if recovery and os.path.lexists(published):
            if os.path.lexists(staged):
                raise ValueError("Both stage and destination exist. Inspect the export on the host.")
            details["location"] = published.name
        else:
            private_directory(staged)
            if "publicationDigestFile" in entry:
                details["location"] = stage
        details.update(staging=stage, publicationIntent=f"{directory.name}/{job}")
        return directory / job

    def column_release_preparation(self, alias):
        entry = self.catalog.get("columnReleasePreparations", {}).get(alias)
        if entry is None:
            raise ValueError("Select a configured admitted export.")
        args = self.column_export_arguments(entry, "context-column-release")
        args.insert(2, "prepare")
        journal = private_file(self.root / entry["admissionJournal"], MAX_ADMISSION_JOURNAL)
        envelope = self.root / entry["releaseEnvelope"]
        args.extend(("--release-envelope", str(envelope), "--admission-journal", str(journal),
                     "--admission-digest", private_hex_pin(self.root / entry["admissionDigestFile"], 64),
                     "--retained-witness-token", private_hex_pin(self.root / entry["witnessTokenFile"], 80)))
        approval = sha256(json.dumps([alias, args, self.identity]).encode()).hexdigest()
        return args, envelope, dict(admissionJournal=journal.name, publishedExport=entry["publishedExport"],
                                    envelope=envelope.name, approvalId=approval)

    def column_completion(self, alias, operation):
        admission = operation == "admission"
        section = "columnAdmissionCompletions" if admission else "columnReleaseCompletions"
        entry = self.catalog.get(section, {}).get(alias)
        if entry is None:
            raise ValueError(f"Select a configured {operation} completion.")
        args = self.column_export_arguments(entry, "context-column-" + operation)
        args.insert(2, "complete")
        field = "admissionJournal" if admission else "releaseEnvelope"
        limit = MAX_ADMISSION_JOURNAL if admission else MAX_RELEASE_ENVELOPE
        artifact = private_file(self.root / entry[field], limit)
        digest = private_hex_pin(self.root / entry[operation + "DigestFile"], 64)
        if fingerprint(artifact) != digest:
            raise ValueError(f"The {operation} evidence does not match the independently retained digest.")
        option = "--admission-journal" if admission else "--release-envelope"
        args.extend((option, str(artifact), "--" + operation + "-digest", digest))
        approval = sha256(json.dumps([alias, args, self.identity]).encode()).hexdigest()
        details = dict(publishedExport=entry["publishedExport"], approvalId=approval)
        if admission:
            details.update(admissionJournal=artifact.name, admissionDigest=digest)
        else:
            details.update(envelope=artifact.name, releaseDigest=digest)
        return args, artifact, details

    def column_registration(self, alias, action):
        entry = self.column_release(alias)
        if "registration" not in entry:
            raise ValueError("This release has no configured registration target.")
        target = entry["registration"]
        if action == "unregister" and not target.get("allowUnregister"):
            raise ValueError("This release has no configured permission to remove its registration.")
        args = self.column_release_arguments(entry, "context-column-" + action)
        parent = self.root / target["catalogDirectory"]
        private_directory(parent)
        catalog = private_file(parent / "ResourcesDB", MAX_CATALOG_BYTES)
        key = private_file(self.root / target["registrationKey"], 256)
        args.extend(("--active-resources", str(catalog), "--registration-key-file", str(key)))
        for field, flag in COLUMN_REGISTRATION_OPTIONS.items():
            args.extend((flag, target[field]))
        identity = catalog.stat()
        approval = sha256(json.dumps([alias, args, identity.st_dev, identity.st_ino]).encode()).hexdigest()
        details = {field: target[field] for field in COLUMN_REGISTRATION_OPTIONS}
        return args, dict(details, catalog=target["catalogDirectory"], approvalId=approval)

    def column_revocation(self, alias, action):
        entry = self.column_release(alias)
        if "revocationDirectory" not in entry:
            raise ValueError("This release has no configured revocation destination.")
        completing = action == "complete"
        if completing and "revocationDigestFile" not in entry:
            raise ValueError("This release is not configured for revocation completion.")
        args = self.column_release_arguments(entry, "context-column-revoke", require_witness=not completing)
        args.insert(2, action)
        directory = self.root / entry["revocationDirectory"]
        identity = private_directory(directory)
        envelope = directory / REVOCATION_ENVELOPE
        args.extend(("--revocation-envelope", str(envelope)))
        if completing:
            digest = private_hex_pin(self.root / entry["revocationDigestFile"], 64)
            if fingerprint(private_file(envelope, REVOCATION_ENVELOPE_MAX_BYTES)) != digest:
                raise ValueError("The revocation envelope does not match the independently retained digest.")
            args.extend(("--revocation-digest", digest))
        approval = sha256(json.dumps([alias, args, identity]).encode()).hexdigest()
        target = str(envelope.relative_to(self.root))
        return args, envelope, dict(releaseEnvelope=entry["releaseEnvelope"], envelope=target, approvalId=approval)

    def arguments(self, request, mode):
        if (not isinstance(request, dict) or request.keys() != FIELDS
                or request["confirmedOffline"] is not True
                or any(not isinstance(request[field], str) for field in FIELDS - {"confirmedOffline"})):
            raise ValueError("choose a database, both keys, and a profile, then confirm offline scope")
        databases, keys = self.catalog.get("databases", {}), self.catalog.get("keys", {})
        if (request["database"] not in databases or request["sourceKey"] not in keys
                or request["targetKey"] not in keys or request["profile"] not in PROFILES):
            raise ValueError("choose only the listed database, keys, and target profile")
        self.check_root()
        database = private_file(self.root / databases[request["database"]], MAX_DATABASE)
        source = private_file(self.root / keys[request["sourceKey"]], 256)
        target = private_file(self.root / keys[request["targetKey"]], 256)
        for suffix in ("-wal", "-shm", "-journal"):
            if os.path.lexists(str(database) + suffix):
                raise ValueError("database must be a standalone SQLite export without sidecars")
        with database.open("rb") as stream:
            header = stream.read(20)
        if not header.startswith(b"SQLite format 3\x00") or header[18:20] != b"\x01\x01":
            raise ValueError("database must be a standalone SQLite export in rollback-journal mode")
        return [
            str(self.admin), "reprotect-columnfile", mode, "--database", str(database),
            "--confirmed-scope", str(database), "--source-key-file", str(source),
            "--target-key-file", str(target), "--target-profile", request["profile"],
        ], (database, source, target)

    def fingerprints(self, request, mode, kind):
        if kind == "storage":
            return self.storage_arguments(request, mode)
        argv, paths = self.arguments(request, mode)
        return argv, tuple(fingerprint(path) for path in paths)

    def storage_arguments(self, request, mode):
        if (not isinstance(request, dict) or request.keys() != STORAGE_FIELDS
                or request["confirmedOffline"] is not True
                or any(not isinstance(request[field], str) for field in STORAGE_FIELDS - {"confirmedOffline"})):
            raise ValueError("choose a storage export, both keys and profiles, then confirm offline scope")
        exports, keys = self.catalog.get("storageExports", {}), self.catalog.get("keys", {})
        if (request["storageExport"] not in exports or request["sourceKey"] not in keys
                or request["targetKey"] not in keys or request["sourceProfile"] not in PROFILES
                or request["targetProfile"] not in PROFILES):
            raise ValueError("choose only the listed exports, keys, and profiles")
        self.check_root()
        export = self.root / exports[request["storageExport"]]
        source = private_file(self.root / keys[request["sourceKey"]], 256)
        target = private_file(self.root / keys[request["targetKey"]], 256)
        inventory = storage_inventory(export, MAX_EXPORT_BYTES)
        return [
            str(self.admin), "reprotect-storage", mode, "--storage-root", str(export),
            "--confirmed-scope", str(export), "--source-key-file", str(source),
            "--target-key-file", str(target), "--source-profile", request["sourceProfile"],
            "--target-profile", request["targetProfile"],
        ], (inventory, fingerprint(source), fingerprint(target))

    def checkpoint(self, checkpoint_id, kind):
        self.check_root()
        return self.root / f"{CHECKPOINT_PREFIX[kind]}-{checkpoint_id}"

    def check_checkpoint_files(self, parent, kind):
        private_directory(parent)
        output = parent / "files"
        private_directory(output)
        expected = STORAGE_STATUS if kind == "storage" else CLI_STATUS
        if private_file(output / "status", 128).read_bytes() != expected:
            raise ValueError("CLI checkpoint was not verified")
        if kind == "storage":
            return {
                "before": storage_inventory(output / "before", MAX_EXPORT_BYTES),
                "after": storage_inventory(output / "after", 2 * MAX_EXPORT_BYTES),
                "binding": fingerprint(private_file(output / "binding", 256)),
            }
        return {name: fingerprint(private_file(output / name, 2 * MAX_DATABASE))
                for name in ("before.sqlite", "after.sqlite")}

    def check_storage_resume(self, parent, inventory):
        if os.path.lexists(parent / "verified"):
            raise ValueError("A verification receipt already exists. Preserve the checkpoint.")
        output = parent / "files"
        private_directory(output)
        private_file(output / "binding", 256)
        before = output / "before"
        if storage_inventory(before, MAX_EXPORT_BYTES) != inventory:
            raise ValueError("The before snapshot differs from the selected export.")
        after = output / "after"
        private_directory(after)
        names = {path.name for path in before.iterdir()}
        for path in after.iterdir():
            if path.name not in names:
                raise ValueError("The checkpoint contains an unexpected staged file.")
            private_file(path, MAX_EXPORT_BYTES, minimum=0)
        status = output / "status"
        if os.path.lexists(status):
            # After checking the binding, the CLI replaces any interrupted status.
            private_file(status, 128, minimum=0)

    def complete_checkpoint(self, parent, kind):
        checkpoint = self.check_checkpoint_files(parent, kind)
        marker = parent / "verified"
        fd, pending = tempfile.mkstemp(prefix=".verified-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(json.dumps(checkpoint, sort_keys=True).encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(pending, marker)
            try:
                sync_directory(parent)
            except OSError:
                marker.unlink(missing_ok=True)
                raise
        finally:
            Path(pending).unlink(missing_ok=True)

    def checkpoint_status(self, checkpoint_id, kind):
        if self.active_checkpoint == (kind, checkpoint_id):
            return "running"
        parent = self.checkpoint(checkpoint_id, kind)
        if not os.path.lexists(parent):
            return "not-started"
        try:
            private_directory(parent)
            receipt = json.loads(private_file(parent / "verified", 320).read_bytes())
            if receipt == self.check_checkpoint_files(parent, kind):
                return "verified"
        except (OSError, ValueError):
            pass
        return "incomplete"


class AdminHandler(BaseHTTPRequestHandler):
    # The sample never logs request paths, headers, or CLI diagnostics.
    def log_message(self, format, *args):
        pass

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def send_body(self, status, content_type, data, *, attachment=False):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if attachment:
            self.send_header("Content-Disposition", 'attachment; filename="cell.bin"')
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
                storage = {"storageExports": sorted(catalog["storageExports"])} if "storageExports" in catalog else {}
                witness = ({"witnessCheckpoints": sorted(catalog["witnessCheckpoints"])}
                           if "witnessCheckpoints" in catalog else {})
                previews = sorted(alias for alias, entry in catalog.get("witnessCheckpoints", {}).items()
                                  if "newWitnessKey" in entry)
                if previews:
                    witness["witnessKeyPreviews"] = previews
                staging = sorted(alias for alias, entry in catalog.get("witnessCheckpoints", {}).items()
                                 if "stagingDirectory" in entry)
                if staging:
                    witness["witnessKeyStages"] = staging
                retention = sorted(alias for alias, entry in catalog.get("witnessCheckpoints", {}).items()
                                   if entry.get("allowKeyRetention"))
                if retention:
                    witness["witnessKeyRetentions"] = retention
                advances = sorted(alias for alias, entry in catalog.get("witnessCheckpoints", {}).items()
                                  if "checkpointApproval" in entry)
                if advances:
                    witness["checkpointAdvances"] = advances
                releases = {}
                if "columnReleasePreparations" in catalog:
                    releases["columnReleasePreparations"] = sorted(catalog["columnReleasePreparations"])
                if "copyInstallInitializations" in catalog:
                    releases["copyInstallInitializations"] = sorted(catalog["copyInstallInitializations"])
                if "copyV2PromotionPreparations" in catalog:
                    releases["copyV2PromotionPreparations"] = sorted(catalog["copyV2PromotionPreparations"])
                if "copyV2Verifications" in catalog:
                    releases["copyV2Verifications"] = sorted(catalog["copyV2Verifications"])
                if "copyV2Approvals" in catalog:
                    releases["copyV2Approvals"] = sorted(catalog["copyV2Approvals"])
                if "copyV2Stages" in catalog:
                    releases["copyV2Stages"] = sorted(catalog["copyV2Stages"])
                if "copyV2Bindings" in catalog:
                    releases["copyV2Bindings"] = sorted(catalog["copyV2Bindings"])
                if "copyV2Advances" in catalog:
                    releases["copyV2Advances"] = sorted(catalog["copyV2Advances"])
                if "copyV2Commits" in catalog:
                    releases["copyV2Commits"] = sorted(catalog["copyV2Commits"])
                if "copyV2Statuses" in catalog:
                    releases["copyV2Statuses"] = sorted(catalog["copyV2Statuses"])
                if "copyV2Previews" in catalog:
                    releases["copyV2Previews"] = sorted(catalog["copyV2Previews"])
                if "copyPlanPreparations" in catalog:
                    releases["copyPlanPreparations"] = sorted(catalog["copyPlanPreparations"])
                for section in COPY_SCHEMA_SIX:
                    if section in catalog:
                        releases[section] = sorted(catalog[section])
                if "copyDestinations" in catalog:
                    releases["copyDestinations"] = sorted(catalog["copyDestinations"])
                if "copyExports" in catalog:
                    releases["copyExports"] = sorted(catalog["copyExports"])
                if "copyRegistrations" in catalog:
                    releases["copyRegistrations"] = sorted(catalog["copyRegistrations"])
                if "copyCandidates" in catalog:
                    releases["copyCandidates"] = sorted(catalog["copyCandidates"])
                if "copyPlanAdvances" in catalog:
                    releases["copyPlanAdvances"] = sorted(catalog["copyPlanAdvances"])
                if "copyPlanCommits" in catalog:
                    releases["copyPlanCommits"] = sorted(catalog["copyPlanCommits"])
                if "copyPlans" in catalog:
                    releases["copyPlans"] = sorted(catalog["copyPlans"])
                if "columnPublications" in catalog:
                    releases["columnPublications"] = sorted(catalog["columnPublications"])
                if "columnPublicationPreparations" in catalog:
                    releases["columnPublicationPreparations"] = sorted(catalog["columnPublicationPreparations"])
                if "columnAdmissionPreparations" in catalog:
                    releases["columnAdmissionPreparations"] = sorted(catalog["columnAdmissionPreparations"])
                if "columnAdmissionCompletions" in catalog:
                    releases["columnAdmissionCompletions"] = sorted(catalog["columnAdmissionCompletions"])
                if "columnReleaseCompletions" in catalog:
                    releases["columnReleaseCompletions"] = sorted(catalog["columnReleaseCompletions"])
                if "columnReleases" in catalog:
                    entries = catalog["columnReleases"].items()
                    releases["columnReleases"] = sorted(alias for alias, entry in entries if "passwordFile" in entry)
                    registrations = sorted(alias for alias, entry in entries if "registration" in entry)
                    if registrations:
                        releases["columnRegistrations"] = registrations
                    removals = sorted(alias for alias, entry in entries
                                      if entry.get("registration", {}).get("allowUnregister"))
                    if removals:
                        releases["columnUnregistrations"] = removals
                    revocations = sorted(alias for alias, entry in entries if "revocationDirectory" in entry)
                    if revocations:
                        releases["columnRevocations"] = revocations
                    completions = sorted(alias for alias, entry in entries if "revocationDigestFile" in entry)
                    if completions:
                        releases["columnRevocationCompletions"] = completions
                self.reply(200, databases=sorted(catalog.get("databases", {})), profiles=PROFILES,
                           keys=sorted(catalog.get("keys", {})), **storage, **witness, **releases)
        elif self.path.startswith(("/api/columnfile/checkpoints/", "/api/storage/checkpoints/")):
            if self.authorize():
                match = CHECKPOINT_ROUTES.fullmatch(self.path)
                if not match:
                    self.reply(400, error="Enter a valid checkpoint ID.")
                    return
                kind, checkpoint_id = match.groups()
                try:
                    state = self.server.workspace.checkpoint_status(checkpoint_id, kind)
                except (OSError, ValueError):
                    self.reply(503, error="The workspace is unavailable.")
                    return
                self.reply(200, checkpointId=checkpoint_id, checkpointState=state)
        else:
            self.reply(404, error="Page unavailable.")

    def do_POST(self):
        if not self.verify_host():
            return
        operation = OPERATIONS.get(self.path)
        if (not operation and self.path not in WITNESS_ROUTES and self.path not in CHECKPOINT_ADVANCE_ROUTES
                and self.path != COLUMN_READ_ROUTE and self.path not in COPY_ROUTES
                and self.path not in COLUMN_REGISTRATION_ROUTES
                and self.path not in COLUMN_REVOCATION_ROUTES and self.path not in COLUMN_STEP_ROUTES
                and self.path not in COLUMN_COMPLETION_ROUTES):
            self.reply(404, error="Operation unavailable.")
            return
        if self.headers.get_all("Origin") != [f"http://{self.server.authority}"]:
            self.reply(403, error="Submit the operation from the local admin page.")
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
            self.reply(409, error="An offline admin operation is already in progress.")
            return
        try:
            if self.path in WITNESS_ROUTES:
                self.run_witness_operation(workspace, request, WITNESS_ROUTES[self.path])
            elif self.path in CHECKPOINT_ADVANCE_ROUTES:
                self.run_checkpoint_advance(workspace, request, retain=self.path.endswith("-retain"))
            elif self.path in COPY_ROUTES:
                self.run_copy_plan(workspace, request, COPY_ROUTES[self.path])
            elif self.path == COLUMN_READ_ROUTE:
                self.read_released_cell(workspace, request)
            elif self.path in COLUMN_REGISTRATION_ROUTES:
                self.run_column_registration(workspace, request, *COLUMN_REGISTRATION_ROUTES[self.path])
            elif self.path in COLUMN_REVOCATION_ROUTES:
                self.run_column_operation(workspace, request, *COLUMN_REVOCATION_ROUTES[self.path])
            elif self.path in COLUMN_COMPLETION_ROUTES:
                kind, execute = COLUMN_COMPLETION_ROUTES[self.path]
                self.run_column_operation(workspace, request, "complete", execute, completion=kind)
            elif self.path in COLUMN_STEP_ROUTES:
                self.column_step(workspace, request, *COLUMN_STEP_ROUTES[self.path])
            else:
                with ExitStack() as resources:
                    self.run_reprotect(workspace, request, *operation, resources)
        finally:
            workspace.active_checkpoint = None
            workspace.worker.release()

    def run_reprotect(self, workspace, request, kind, mode, resources):
        committing = mode == "--commit"
        resuming = mode == "--resume"
        review = workspace.reviews.get(kind)
        parent = None
        checkpoint_id = None
        if committing:
            if (not isinstance(request, dict) or request.keys() != {"checkpointId", "confirmedCommit"}
                    or request["confirmedCommit"] is not True):
                self.reply(400, error="Review the dry run and explicitly confirm staging.")
                return
            if (review is None or request["checkpointId"] != review.id or monotonic() >= review.expires):
                self.reply(409, error="Run a fresh dry run before staging.")
                return
            request = review.request
            checkpoint_id = review.id
        if resuming:
            if (not isinstance(request, dict)
                    or request.keys() != STORAGE_FIELDS | {"checkpointId", "confirmedResume"}
                    or request["confirmedResume"] is not True or not isinstance(request["checkpointId"], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", request["checkpointId"])):
                self.reply(400, error="Select the original inputs and explicitly confirm resume.")
                return
            checkpoint_id = request.pop("checkpointId")
            request.pop("confirmedResume")
        else:
            workspace.reviews.pop(kind, None)
        try:
            argv, pins = workspace.fingerprints(request, mode, kind)
        except OSError:
            self.reply(400, error="A selected workspace file is unavailable or unsafe.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        if committing:
            if pins != review.fingerprints:
                self.reply(409, error="An export or key changed since the dry run. Start a new review.")
                return
            try:
                parent = workspace.checkpoint(checkpoint_id, kind)
                parent.mkdir(mode=0o700)
                sync_directory(workspace.root)
            except (OSError, ValueError):
                self.reply(502, error="Could not reserve the host checkpoint. Check its status before retrying.")
                return
        pass_fds = ()
        if checkpoint_id:
            try:
                if resuming:
                    parent = workspace.checkpoint(checkpoint_id, kind)
                    private_directory(parent)
                if kind == "storage":
                    pass_fds = (resources.enter_context(lock_checkpoint(parent)),)
                if resuming:
                    workspace.check_storage_resume(parent, pins[0])
            except BlockingIOError:
                self.reply(409, error="This checkpoint is already in use.")
                return
            except OSError:
                self.reply(409, error="The checkpoint or its resume evidence is unavailable.")
                return
            except ValueError as exc:
                self.reply(409, error=str(exc))
                return
            workspace.active_checkpoint = (kind, checkpoint_id)
            argv.extend(("--output-dir", str(parent / "files")))

        status = {"checkpointId": checkpoint_id, "checkpointState": "incomplete"} if checkpoint_id else {}
        stdout = self.run_cli(workspace, argv, pass_fds, **status)
        if stdout is None:
            return
        counts = self.verified_counts(stdout, request, kind, bool(checkpoint_id))
        if counts is None:
            self.reply(502, error="The CLI returned an unexpected result.", **status)
            return
        try:
            _, current_pins = workspace.fingerprints(request, mode, kind)
            if current_pins != pins:
                raise ValueError("changed inputs")
        except (OSError, ValueError):
            self.reply(409, error="The export or key changed during the operation.", **status)
            return

        if checkpoint_id:
            try:
                workspace.complete_checkpoint(parent, kind)
            except (OSError, ValueError):
                self.reply(502, error="Could not verify the host checkpoint. Preserve the staged files.", **status)
                return
            status["checkpointState"] = "verified"
            workspace.active_checkpoint = None
        else:
            checkpoint_id = secrets.token_hex(16)
            workspace.reviews[kind] = Review(checkpoint_id, request, pins, monotonic() + REVIEW_TIMEOUT)
            status["checkpointId"] = checkpoint_id
        self.reply(200, exitCode=0, **counts, **status)

    @staticmethod
    def verified_counts(stdout, request, kind, committing):
        if kind == "storage":
            match = STORAGE_SUMMARY.fullmatch(stdout)
            expected = b"staged storage" if committing else b"dry-run"
            if not match or match[1] != expected or match[3] != request["targetProfile"].encode("ascii"):
                return None
            return dict(internalDatabases=3, payloadParts=int(match[2]), targetProfile=request["targetProfile"],
                        sourceProfiles=dict(zip(STORAGE_PROFILES, map(int, match.groups()[3:]))))
        match = SUMMARY.fullmatch(stdout)
        expected = b"staged commit" if committing else b"dry-run"
        if not match or match[1] != expected:
            return None
        data, metadata, protected = map(int, match.groups()[1:])
        return dict(dataRows=data, metaRows=metadata, protectedValueRows=protected)

    def run_copy_plan(self, workspace, request, action):
        try:
            argv, plan, details = workspace.copy_arguments(request, action)
        except OSError:
            self.reply(400, error="A configured copy plan input is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        operation = "prepare" if action == "review" else action.removesuffix("-review")
        if operation in ("advance-install-witness", *INSTALL_OUTCOMES):
            current = self.copy_receipt(workspace, argv, "install-status")
            if current is None:
                return
            if operation in INSTALL_OUTCOMES and (current["state"] != "install-prepared"
                                                  or current["witnessState"] != "current"):
                self.reply(409, error="A prepared installation and a current witness are required.")
                return
            details.update(current)
        if operation in ("stage-v2", "approve-staged-v2", "prepare-promotion-v2"):
            binding = self.copy_receipt(workspace, argv, "bind-v2")
            if binding is None:
                return
            if binding["catalog"] != details["catalog"]:
                self.reply(409, error="The binding differs from the approved catalog.")
                return
            details.update(binding)
        if operation in ("commit-v2", "advance-v2-witness"):
            current = self.copy_receipt(workspace, argv, "status-v2")
            if current is None:
                return
            if current["catalog"] != details["catalog"]:
                self.reply(409, error="The catalog differs from the approved V2 preview.")
                return
            if operation == "advance-v2-witness" and (current["state"] != "committed"
                                                      or current["registry"] != details["approvedRegistry"]):
                self.reply(409, error="Advance requires a committed V2 allocation and its independently approved registry.")
                return
            if operation == "commit-v2" and current["state"] != "ready":
                self.reply(409, error="Commit requires a ready V2 allocation. Check its retained status.")
                return
            details.update(current)
        if operation in ("commit", "advance"):
            current = self.copy_receipt(workspace, argv, "status")
            if current is None:
                return
            if operation == "advance" and (current["state"] != "committed"
                                           or current["registry"] != details["approvedRegistry"]):
                self.reply(409, error="Advance requires a committed plan and the independently approved registry token.")
                return
            details.update(current)
        if action not in COPY_READ_ONLY:
            review = [operation, request["copyPlan"], argv, details, workspace.identity]
            if operation == "prepare-promotion-v2":
                for field in ("stagedImage", "destinationImage"):
                    path = workspace.root / details[field]
                    review.append(private_directory(path.parent))
                info = (workspace.root / details["stagedImage"]).stat()
                review.append((info.st_dev, info.st_ino, info.st_mtime_ns))
            if operation in ("stage-v2", "approve-staged-v2"):
                for field in ("passwordFile", "targetPasswordFile"):
                    info = (workspace.root / details[field]).stat()
                    review.append((info.st_dev, info.st_ino, info.st_ctime_ns))
            details["approvalId"] = sha256(json.dumps(review).encode()).hexdigest()
            if action == operation and request["approvalId"] != details["approvalId"]:
                self.reply(409, error="The evidence or allocation state changed. Review it again.")
                return
            if operation in ("stage-v2", "preview-v2", "prepare", "publication", "init-install") and os.path.lexists(plan):
                self.reply(409, error="The plan already exists. Preserve it and inspect it on the host.")
                return
            if action == "prepare-install-review":
                check = argv.copy()
                check[check.index("--prepare-install")] = "--publication-status"
                current = self.copy_receipt(workspace, check, "publication-status")
                if current is None:
                    return
                details["requestDigest"] = current["requestDigest"]
            if action != operation:
                self.reply(200, **details)
                return
            if action in ("advance-install-witness", *INSTALL_OUTCOMES):
                argv[argv.index("--install-status")] = f"--{action}"
            if action == "prepare-promotion-v2":
                argv[argv.index("--bind-v2")] = "--prepare-promotion-v2"
                argv.extend(("--staged-image", str(workspace.root / details["stagedImage"]),
                             "--image-digest", details["imageDigest"],
                             "--image-receipt", str(workspace.root / details["imageReceipt"]),
                             "--receipt-digest", details["receiptDigest"],
                             "--destination-image", str(workspace.root / details["destinationImage"]),
                             "--promotion-intent", str(plan)))
            if action in ("stage-v2", "approve-staged-v2"):
                argv[argv.index("--bind-v2")] = f"--{action}"
                argv.extend(("--password-file", str(workspace.root / details["passwordFile"]),
                             "--target-password-file", str(workspace.root / details["targetPasswordFile"])))
                if action == "stage-v2":
                    argv.extend(("--output-image", str(plan)))
                else:
                    argv.extend(("--staged-image", str(workspace.root / details["stagedImage"]),
                                 "--image-digest", details["imageDigest"], "--image-receipt", str(plan)))
            if action == "advance-v2-witness":
                argv[-1] = "--advance-v2-witness"
                argv.extend(("--approved-registry", details["approvedRegistry"]))
            if action == "commit-v2":
                argv[-1] = "--commit-v2"
            if action == "commit":
                argv[-1] = "--commit"
            elif action == "advance":
                argv[-1] = "--advance-witness"
                argv.extend(("--approved-registry", details["approvedRegistry"]))
        result = self.copy_receipt(workspace, argv, action)
        if result is None:
            return
        if (action in ("init-install", "prepare-install")
                and int(result["catalog"][:16], 16) != int(details["catalog"][:16], 16) + 1):
            self.reply(502, error="Unexpected catalog revision. Inspect the authority before proceeding.")
            return
        if action == "advance-v2-witness" and any(result[key] != details[key] for key in ("registry", "catalog")):
            self.reply(502, error="The V2 witness receipt differs from the review. Check status before proceeding.")
            return
        if action == "commit-v2" and (result["state"] != "committed" or result["witnessState"] != "advance-required"
                                      or any(result[key] != details[key] for key in ("registry", "catalog"))):
            self.reply(502, error="Unexpected V2 allocation receipt. Check status before proceeding.")
            return
        if action in ("commit", "advance") and any(result[key] != details[key] for key in ("registry", "catalog")):
            self.reply(502, error="The allocation receipt differs from the review. Check status before retrying.")
            return
        if action in ("registration", "export", "destination") and result["resourcesDigest"] != details["resourcesDigest"]:
            self.reply(502, error="The ResourcesDB digest differs from the approved digest.")
            return
        if action == "destination" and result["destinationResourcesDigest"] != details["destinationResourcesDigest"]:
            self.reply(502, error="The staged ResourcesDB digest differs from the approved digest.")
            return
        if action in ("stage-v2", "approve-staged-v2", "prepare-promotion-v2"):
            limit, field, retained = {
                "stage-v2": (MAX_V2_IMAGE, "imageDigest", None),
                "approve-staged-v2": (MAX_V2_RECEIPT, "receiptDigest", "existingReceiptDigest"),
                "prepare-promotion-v2": (MAX_V2_INTENT, "intentDigest", "existingIntentDigest"),
            }[action]
            try:
                saved = fingerprint(private_file(plan, limit))
            except (OSError, ValueError):
                saved = None
            if saved != result[field] or saved != details.get(retained, saved):
                self.reply(502, error="The saved file differs from the CLI receipt. Preserve it for inspection.")
                return
        if action in ("preview-v2", "prepare", "publication"):
            try:
                saved = fingerprint(private_file(plan, 512 if action == "publication" else MAX_COPY_PLAN))
            except (OSError, ValueError):
                saved = None
            if action == "publication":
                if saved != result["publicationPlanDigest"]:
                    self.reply(502, error="The saved publication plan did not match the CLI receipt.")
                    return
            elif saved != result["planDigest"] or result["witnessState"] != "current":
                self.reply(502, error="The saved plan or witness state did not match the expected receipt.")
                return
        if action in ("preview-v2", "status-v2", "bind-v2"):
            if action == "preview-v2":
                check = argv[:argv.index("--preview-v2")] + ["--status-v2", "--plan-digest", saved]
                result = self.copy_receipt(workspace, check, "status-v2")
                if result is None:
                    return
            if result["catalog"] != details["catalog"] or (action == "preview-v2" and result["state"] != "ready"):
                self.reply(502, error="Unexpected preview status. Preserve the signed plan for inspection.")
                return
            if action == "preview-v2":
                result["state"] = "previewed-v2"
        self.reply(200, **result)

    def copy_receipt(self, workspace, argv, action):
        stdout = self.run_cli(workspace, argv, errors={
            1: "The CLI could not confirm the copy plan. Check status before retrying.",
            2: "The retained evidence conflicts with the current authority.",
        })
        if stdout is None:
            return None
        if action in ("status-v2", "commit-v2", "advance-v2-witness", "bind-v2"):
            receipt = COPY_V2_STATUS.fullmatch(stdout)
            advancing = action == "advance-v2-witness"
            if (not receipt or receipt[2].decode("ascii") != argv[argv.index("--plan-digest") + 1]
                    or (receipt[1] == b"bound-v2") != (action == "bind-v2")
                    or (receipt[1] == b"witness-advanced") != advancing or bool(receipt[6]) != advancing
                    or (receipt[1] != b"committed") != (receipt[5] == b"current")):
                self.reply(502, error="Unexpected V2 status. Inspect the signed preview on the host.")
                return None
            state, digest, registry, catalog, witness = (value.decode("ascii") for value in receipt.groups()[:5])
            result = dict(state=state, planDigest=digest, registry=registry, catalog=catalog, witnessState=witness)
            if advancing:
                token = argv[argv.index("--retained-witness-token") + 1]
                if int(receipt[6][:16], 16) != int(token[:16], 16) + 1:
                    self.reply(502, error="Unexpected V2 witness revision. Inspect the authority on the host.")
                    return None
                result["witnessToken"] = receipt[6].decode("ascii")
            return result
        if action == "prepare-promotion-v2":
            receipt = COPY_V2_PROMOTION.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected promotion intent receipt. Inspect the evidence on the host.")
                return None
            return dict(state="promotion-prepared-v2", intentDigest=receipt[1].decode("ascii"))
        if action == "verify-staged-v2":
            receipt = COPY_V2_VERIFY.fullmatch(stdout)
            if not receipt or receipt[1].decode("ascii") != argv[argv.index("--receipt-digest") + 1]:
                self.reply(502, error="Unexpected verification result. Inspect the receipt on the host.")
                return None
            return dict(state="verified-v2-image", receiptDigest=receipt[1].decode("ascii"),
                        imageDigest=argv[argv.index("--image-digest") + 1])
        if action == "approve-staged-v2":
            receipt = COPY_V2_APPROVAL.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected approval receipt. Inspect the evidence on the host.")
                return None
            return dict(state="approved-v2-image", receiptDigest=receipt[1].decode("ascii"))
        if action == "stage-v2":
            receipt = COPY_V2_STAGE.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected staging receipt. Inspect the image on the host.")
                return None
            return dict(state="staged-v2", imageDigest=receipt[1].decode("ascii"))
        if action == "preview-v2":
            receipt = COPY_V2_PREVIEW.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected preview receipt. Inspect the plan on the host.")
                return None
            return dict(state="previewed-v2", planDigest=receipt[1].decode("ascii"), witnessState="current")
        if action == "advance-install-witness":
            receipt = COPY_INSTALL_ADVANCE.fullmatch(stdout)
            if not receipt or receipt[1].decode("ascii") != argv[argv.index("--current-catalog") + 1]:
                self.reply(502, error="Unexpected witness receipt. Check the retained evidence on the host.")
                return None
            return dict(state="witness-advanced", catalog=receipt[1].decode("ascii"),
                        witnessState="current", contextAuthentication="absent", witnessToken=receipt[2].decode("ascii"))
        if action in ("install-status", *INSTALL_OUTCOMES):
            receipt = COPY_INSTALL_STATUS.fullmatch(stdout)
            catalog = argv[argv.index("--current-catalog") + 1]
            if (not receipt or (action == "install-status" and receipt[2].decode("ascii") != catalog)
                    or (action in INSTALL_OUTCOMES and (
                        receipt[1] != INSTALL_OUTCOMES[action] or receipt[3] != b"advance-required"
                        or int(receipt[2][:16], 16) != int(catalog[:16], 16) + 1))):
                self.reply(502, error="Unexpected installation status. Inspect the authority on the host.")
                return None
            return dict(state=receipt[1].decode("ascii"), catalog=receipt[2].decode("ascii"),
                        witnessState=receipt[3].decode("ascii"), contextAuthentication="absent")
        if action == "prepare-install":
            receipt = COPY_INSTALL_RECEIPT.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected installation receipt. Check installation status on the host.")
                return None
            return dict(state="install-prepared", catalog=receipt[1].decode("ascii"),
                        witnessState="advance-required", contextAuthentication="absent")
        if action == "init-install":
            receipt = COPY_INIT_RECEIPT.fullmatch(stdout)
            if not receipt:
                self.reply(502, error="Unexpected initialization receipt. Inspect the authority before proceeding.")
                return None
            return dict(state="install-initialized", catalog=receipt[1].decode("ascii"),
                        witnessState="advance-required")
        if action in ("publication", "publication-status"):
            receipt = COPY_PUBLICATION_RECEIPT.fullmatch(stdout)
            state = "publication-current" if action == "publication-status" else "publication-prepared"
            if (not receipt or receipt[1].decode("ascii") != state
                    or receipt[2].decode("ascii") != argv[argv.index("--plan-digest") + 1]
                    or (action == "publication-status"
                        and receipt[3].decode("ascii") != argv[argv.index("--publication-digest") + 1])):
                self.reply(502, error="Unexpected publication receipt. Inspect the plan on the host.")
                return None
            return dict(state=state, publication="disabled", contextAuthentication="absent",
                        planDigest=receipt[2].decode("ascii"), publicationPlanDigest=receipt[3].decode("ascii"),
                        requestDigest=receipt[4].decode("ascii"))
        if action in COPY_CHECK_SCHEMAS:
            receipt = COPY_CHECK_RECEIPT.fullmatch(stdout)
            if (not receipt or receipt[1].decode("ascii") != action
                    or receipt[2].decode("ascii") != argv[argv.index("--plan-digest") + 1]
                    or bool(receipt[3]) != (action in ("registration", "export", "destination"))
                    or bool(receipt[4]) != (action in ("export", "destination"))
                    or bool(receipt[5]) != (action == "destination")):
                self.reply(502, error="Unexpected copy verification receipt.")
                return None
            result = dict(state=f"verified-legacy-{action}", publication="disabled",
                          inventory="complete-columnfile-cells", contextAuthentication="absent",
                          planDigest=receipt[2].decode("ascii"))
            if action in ("registration", "export", "destination"):
                result.update(registration="selected-source-columnfile", resourcesDigest=receipt[3].decode("ascii"))
            if action in ("export", "destination"):
                result.update(exportInventory="complete-registered-payloads", payloadAuthentication="registered-file-macs")
            if action == "destination":
                result.update(destinationRegistration="verified-add-only-copy",
                              destinationResourcesDigest=receipt[5].decode("ascii"))
            return result
        receipt = COPY_RECEIPT.fullmatch(stdout)
        states = {"status": (b"ready", b"committed"), "prepare": (b"prepared",), "commit": (b"committed",)}
        states["advance"] = (b"witness-advanced",)
        if not receipt or receipt[1] not in states[action] or bool(receipt[6]) != (action == "advance"):
            self.reply(502, error="Unexpected copy plan receipt. Inspect the plan on the host.")
            return None
        state, digest, registry, catalog, witness = (value.decode("ascii") for value in receipt.groups()[:5])
        if action != "prepare" and digest != argv[argv.index("--plan-digest") + 1]:
            self.reply(502, error="The CLI returned an unexpected plan digest.")
            return None
        result = dict(state=state, planDigest=digest, registry=registry, catalog=catalog, witnessState=witness)
        if action == "advance":
            if witness not in ("current", "already-advanced"):
                self.reply(502, error="Unexpected witness state. Check status before retrying.")
                return None
            result["witnessToken"] = receipt[6].decode("ascii")
        return result

    def run_witness_operation(self, workspace, request, command):
        try:
            argv = workspace.witness_arguments(request, command)
        except OSError:
            self.reply(400, error="A configured authority or custody file is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        committing = command in {"context-witness-key-stage", "context-witness-key-retain"}
        errors = ({
            1: "The CLI could not confirm the rotation operation. Check the inputs and retry the exact approval.",
            2: "The rotation approval or checkpoint conflicts with the current authority and custody.",
        } if committing else {
            1: "The CLI could not read or validate the configured checkpoint inputs.",
            2: "The checkpoint does not match the independently retained custody record.",
        })
        stdout = self.run_cli(workspace, argv, errors=errors)
        if stdout is None:
            return
        receipt = WITNESS_RECEIPTS[command].fullmatch(stdout)
        if not receipt:
            self.reply(502, error="The CLI returned an unexpected checkpoint result.")
            return
        if receipt.groups():
            current, proposed, digest = (value.decode("ascii") for value in receipt.groups())
            if committing and digest != request["rotationDigest"]:
                self.reply(502, error="The rotation receipt does not match the approved digest.")
                return
            self.reply(200, exitCode=0, currentKeyId=current, newKeyId=proposed, rotationDigest=digest)
        else:
            self.reply(200, exitCode=0, checkpointState="verified")

    def run_checkpoint_advance(self, workspace, request, *, retain):
        fields = {"witnessCheckpoint"}
        if retain:
            fields.update({"confirmedOffline", "confirmedRetain", "approvalId"})
        if (not isinstance(request, dict) or request.keys() != fields
                or not isinstance(request["witnessCheckpoint"], str)):
            self.reply(400, error="Select a configured checkpoint approval.")
            return
        if retain and (request["confirmedOffline"] is not True or request["confirmedRetain"] is not True
                       or not isinstance(request["approvalId"], str)):
            self.reply(400, error="Review the approval and explicitly confirm updating custody.")
            return
        try:
            alias = request["witnessCheckpoint"]
            entry = workspace.witness_entry(alias)
            previous, approved, receipt = workspace.checkpoint_approval(alias, entry)
            if retain:
                if request["approvalId"] != receipt["approvalId"]:
                    self.reply(409, error="The configured approval changed. Review it again before retaining the checkpoint.")
                    return
                argv = workspace.witness_authority_arguments(entry, "context-checkpoint-retain")
        except OSError:
            self.reply(400, error="A configured approval, authority, or custody file is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        if not retain:
            self.reply(200, **receipt)
            return
        argv.extend(("--previous-witness-token", previous, "--approved-witness-token", approved))
        stdout = self.run_cli(workspace, argv, errors={
            1: "The CLI could not confirm checkpoint retention. Check the inputs and retry the exact approval.",
            2: "The checkpoint approval conflicts with the current authority or custody record.",
        })
        if stdout is None:
            return
        approved_line = b"witness-token=" + approved.encode("ascii") + b"\n"
        if not CHECKPOINT_RETAINED.fullmatch(stdout) or not stdout.endswith(approved_line):
            self.reply(502, error="The CLI returned an unexpected retention receipt.")
            return
        self.reply(200, exitCode=0, checkpointState="retained", **receipt)

    def read_released_cell(self, workspace, request):
        try:
            argv = workspace.column_read_arguments(request)
        except OSError:
            self.reply(400, error="A configured release file or directory is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        cell = self.run_cli(workspace, argv, errors={
            1: "The CLI could not read the requested cell or validate the configured inputs.",
            2: "The release or retained witness approval does not match the current authority.",
            3: "The verified cell reader is unavailable in this CLI build.",
        })
        if cell is None:
            return
        if len(cell) > MAX_CELL_BYTES:
            self.reply(502, error="The CLI returned a cell larger than the supported limit.")
            return
        self.send_body(200, "application/octet-stream", cell, attachment=True)

    def run_column_registration(self, workspace, request, action, execute):
        confirmation = "confirmedRegistration" if action == "register" else "confirmedUnregistration"
        fields = {"release"}
        if execute:
            fields.update({"approvalId", "confirmedOffline", confirmation})
        if not isinstance(request, dict) or request.keys() != fields or not isinstance(request["release"], str):
            self.reply(400, error="Select a configured column registration target.")
            return
        if execute and (request["confirmedOffline"] is not True or request[confirmation] is not True
                        or not isinstance(request["approvalId"], str)):
            self.reply(400, error="Review the target and explicitly confirm the offline catalog action.")
            return
        try:
            argv, details = workspace.column_registration(request["release"], action)
        except OSError:
            self.reply(400, error="A configured release or registration file is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        if not execute:
            self.reply(200, **details)
            return
        if request["approvalId"] != details["approvalId"]:
            self.reply(409, error="The configured release or catalog target changed. Review it again.")
            return
        stdout = self.run_cli(workspace, argv, errors={
            1: "The CLI could not confirm registration. Check for conflicting rows or invalid inputs before retrying.",
            2: "The release or retained witness approval does not match the current authority.",
            3: "Column registration is unavailable in this CLI build.",
        })
        if stdout is None:
            return
        state = "present" if action == "register" else "absent"
        if stdout != f"registration={state}\n".encode("ascii"):
            self.reply(502, error="The CLI returned an unexpected registration receipt.")
            return
        self.reply(200, exitCode=0, registration=state)

    def run_column_operation(self, workspace, request, action, execute, *, completion=None):
        completing = action == "complete"
        confirmation = "confirmedCompletion" if completing else "confirmedPreparation"
        key = "export" if completion == "admission" else "release"
        fields = {key}
        if execute:
            fields.update({"approvalId", "confirmedOffline", confirmation})
        if not isinstance(request, dict) or request.keys() != fields or not isinstance(request[key], str):
            self.reply(400, error="Select a configured target for this step.")
            return
        if execute and (request["confirmedOffline"] is not True or request[confirmation] is not True
                        or not isinstance(request["approvalId"], str)):
            self.reply(400, error="Review the target and explicitly confirm this offline step.")
            return
        try:
            if completion:
                argv, envelope, details = workspace.column_completion(request[key], completion)
            else:
                argv, envelope, details = workspace.column_revocation(request[key], action)
        except OSError:
            self.reply(400, error="A configured artifact is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        if not execute:
            self.reply(200, **details)
            return
        if request["approvalId"] != details["approvalId"]:
            self.reply(409, error="The evidence or destination changed. Review it again.")
            return
        if not completing and os.path.lexists(envelope):
            self.reply(409, error="The revocation envelope already exists. Preserve it and inspect it on the host.")
            return
        stdout = self.run_cli(workspace, argv, errors={
            1: ("The CLI could not confirm completion. Preserve the approvals and retry the same completion."
                if completing else "The CLI could not prepare revocation. Inspect the release and any envelope on the host."),
            2: "The evidence or retained approval does not match the current authority.",
            3: "This operation is unavailable in this CLI build.",
        })
        if stdout is None:
            return
        receipt = (COLUMN_COMPLETION_RECEIPT if completing else REVOCATION_RECEIPT).fullmatch(stdout)
        if not receipt:
            self.reply(502, error="The CLI returned an unexpected receipt. Inspect the envelope on the host.")
            return
        if completing:
            self.reply(200, exitCode=0, catalog=receipt[1].decode("ascii"), witnessToken=receipt[2].decode("ascii"))
            return
        self.reply_prepared_artifact(envelope, receipt[1], REVOCATION_ENVELOPE_MAX_BYTES,
                                     details["envelope"], "revocationDigest")

    def column_step(self, workspace, request, operation, execute):
        publishing = operation in ("publish", "recover")
        fields = {"export", "approvalId", "confirmedOffline"} if execute else {"export"}
        if execute and publishing:
            fields.add("confirmedPublication")
        if (not isinstance(request, dict) or request.keys() != fields or not isinstance(request["export"], str)
                or (execute and (request["confirmedOffline"] is not True
                                 or not isinstance(request["approvalId"], str)
                                 or (publishing and request["confirmedPublication"] is not True)))):
            self.reply(400, error="Select a configured export and confirm the reviewed offline action.")
            return
        try:
            if operation == "release":
                argv, output, details = workspace.column_release_preparation(request["export"])
            else:
                argv, output, details = workspace.column_approval_step(request["export"], operation)
        except OSError:
            self.reply(400, error="A configured column operation input is unavailable.")
            return
        except ValueError as exc:
            self.reply(400, error=str(exc))
            return
        if not execute:
            self.reply(200, **details)
            return
        if request["approvalId"] != details["approvalId"]:
            self.reply(409, error="The evidence or destination changed. Review it again.")
            return
        if publishing:
            stdout = self.run_cli(workspace, argv, errors={
                1: "Publication could not be confirmed. Preserve the original evidence and review recovery.",
                2: "The retained evidence does not match the current authority.",
                3: "Publication is unavailable in this CLI build.",
            })
            if stdout is None:
                return
            if stdout != b"publication-complete\n":
                self.reply(502, error="Unexpected receipt. Preserve the original evidence and review recovery.")
                return
            self.reply(200, exitCode=0, publication="complete", publishedExport=details["publishedExport"])
            return
        if os.path.lexists(output):
            self.reply(409, error="The output already exists. Preserve it and inspect it on the host.")
            return
        stdout = self.run_cli(workspace, argv, errors={
            1: f"The CLI could not prepare the {operation}. Inspect the evidence and output on the host.",
            2: "The retained approval does not match the current authority.",
            3: f"{operation.capitalize()} preparation is unavailable in this CLI build.",
        })
        if stdout is None:
            return
        receipts = {"publication": PUBLICATION_RECEIPT, "admission": ADMISSION_RECEIPT, "release": RELEASE_RECEIPT}
        receipt = receipts[operation].fullmatch(stdout)
        if not receipt:
            self.reply(502, error="The CLI returned an unexpected receipt. Inspect the output on the host.")
            return
        if operation == "publication":
            self.reply_prepared_artifact(output, receipt[1], MAX_PUBLICATION_INTENT, details["publicationIntent"],
                                         "publicationDigest", path_field="publicationIntent")
        elif operation == "admission":
            self.reply_prepared_artifact(output, receipt[1], MAX_ADMISSION_JOURNAL, output.name,
                                         "admissionDigest", path_field="admissionJournal")
        else:
            self.reply_prepared_artifact(output, receipt[1], MAX_RELEASE_ENVELOPE, output.name, "releaseDigest")

    def reply_prepared_artifact(self, artifact, pin, limit, display_path, digest_field, *, path_field="envelope"):
        digest = pin.decode("ascii")
        try:
            saved = fingerprint(private_file(artifact, limit))
        except (OSError, ValueError):
            saved = None
        if saved != digest:
            self.reply(502, error="The saved output did not match the CLI receipt.")
            return
        self.reply(200, exitCode=0, **{path_field: display_path, digest_field: digest})

    def run_cli(self, workspace, argv, pass_fds=(), *, errors=None, **status):
        try:
            result = subprocess.run(argv, cwd=workspace.root, env={"PATH": os.defpath, "LANG": "C"},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=CLI_TIMEOUT, check=False, pass_fds=pass_fds)
        except subprocess.TimeoutExpired:
            self.reply(504, error="The operation exceeded the time limit.", **status)
            return None
        except OSError:
            self.reply(502, error="Could not start the installed CLI.", **status)
            return None
        if result.returncode != 0:
            error = (errors or {}).get(result.returncode,
                                       "The CLI could not complete the operation. Inspect the workspace on the host.")
            self.reply(422, error=error, exitCode=result.returncode, **status)
            return None
        return result.stdout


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
