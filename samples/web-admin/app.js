"use strict";

const get = (id) => document.getElementById(id);
const runForm = get("dry-run");
const unlockForm = get("unlock");
const commitForm = get("commit");
const checkpointForm = get("checkpoint-form");
const storageForm = get("storage-form");
const storageCommitForm = get("storage-commit");
const storageResumeForm = get("storage-resume");
const witnessForm = get("witness-form");
const witnessPreview = get("witness-key-preview");
const witnessStageForm = get("witness-stage-form");
const witnessRetainForm = get("witness-retain-form");
const checkpointAdvanceForm = get("checkpoint-advance-form");
const columnReadForm = get("column-read-form");
const columnRegisterForm = get("column-register-form");
const columnRevokeForm = get("column-revoke-form");
const registrationFields = ["catalog", "orgResourceId", "storageId", "documentId", "metadataProfile"];
let registrationApprovalId = "";
let registrationAction = "";
let unregistrationAliases = [];
let revocationApprovalId = "";
let revocationAction = "";
let revocationCompletionAliases = [];
const checkpointApprovalFields = ["previousRevision", "approvedRevision", "approvalId"];
const previewFields = ["currentKeyId", "newKeyId", "rotationDigest"];
const lock = get("lock");
const selectors = ["database", "sourceKey", "targetKey", "profile"];
const counts = ["dataRows", "metaRows", "protectedValueRows"];
const storageControls = {
  storageExport: "storageExport",
  sourceKey: "storageSourceKey",
  targetKey: "storageTargetKey",
  sourceProfile: "storageSourceProfile",
  targetProfile: "storageTargetProfile",
};
let token = "";
let approvedCheckpoint = "";
let approvedStorageCheckpoint = "";
let resumableCheckpoint = "";
let previewAliases = [];
let stageAliases = [];
let retentionAliases = [];
let advanceAliases = [];
let advanceApprovalId = "";

function report(message = "", error = false, region = "status") {
  const status = get(region);
  status.textContent = message;
  status.dataset.error = String(error);
}

async function api(path, body, download = false) {
  const headers = { Authorization: `Bearer ${token}` };
  const options = { headers, credentials: "omit", redirect: "error", mode: "same-origin" };
  if (body) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (download && response.ok) {
    if (response.headers.get("Content-Type") !== "application/octet-stream") {
      throw new Error("The server returned an unexpected download format.");
    }
    return response.blob();
  }
  const result = await response.json();
  if (!response.ok) {
    const exit = Number.isInteger(result.exitCode) ? ` (exit ${result.exitCode})` : "";
    throw new Error(`${result.error}${exit}`);
  }
  return result;
}

function populate(id, values, prompt) {
  const placeholder = new Option(prompt, "", true, true);
  placeholder.disabled = true;
  get(id).replaceChildren(placeholder, ...values.map((value) => new Option(value, value)));
}

function clearResult() {
  approvedCheckpoint = "";
  get("result").hidden = true;
  commitForm.hidden = true;
  commitForm.reset();
  counts.forEach((id) => { get(id).textContent = ""; });
}

function busy(value) {
  get("run-fields").disabled = value;
  get("storage-fields").disabled = value;
  get("witness-fields").disabled = value;
  get("copy-init-fields").disabled = value;
  get("copy-v2-promotion-prep-fields").disabled = value;
  get("copy-v2-approval-fields").disabled = value;
  get("copy-v2-stage-fields").disabled = value;
  get("copy-v2-preview-fields").disabled = value;
  get("copy-prep-fields").disabled = value;
  get("copy-install-fields").disabled = value;
  get("copy-publication-fields").disabled = value;
  get("copy-v2-commit-fields").disabled = value;
  get("copy-commit-fields").disabled = value;
  get("copy-install-abort-fields").disabled = value;
  get("copy-install-complete-fields").disabled = value;
  get("copy-install-advance-fields").disabled = value;
  get("copy-v2-advance-fields").disabled = value;
  get("copy-advance-fields").disabled = value;
  get("copy-v2-bind-fields").disabled = value;
  get("copy-v2-status-fields").disabled = value;
  get("copy-plan-fields").disabled = value;
  get("copy-candidate-fields").disabled = value;
  get("copy-registration-fields").disabled = value;
  get("copy-export-fields").disabled = value;
  get("copy-v2-verify-fields").disabled = value;
  get("copy-install-check-fields").disabled = value;
  get("copy-publication-check-fields").disabled = value;
  get("copy-destination-fields").disabled = value;
  get("witness-stage-fields").disabled = value;
  get("witness-retain-fields").disabled = value;
  get("checkpoint-advance-fields").disabled = value;
  get("column-publication-prep-fields").disabled = value;
  get("column-publication-finish-fields").disabled = value;
  get("column-admission-prep-fields").disabled = value;
  get("column-admission-complete-fields").disabled = value;
  get("column-release-prep-fields").disabled = value;
  get("column-release-complete-fields").disabled = value;
  get("column-read-fields").disabled = value;
  get("column-register-fields").disabled = value;
  get("column-revoke-fields").disabled = value;
  commitForm.querySelector("button").disabled = value;
  storageCommitForm.querySelector("button").disabled = value;
  storageResumeForm.querySelector("button").disabled = value;
  checkpointForm.querySelector("button").disabled = value;
  lock.disabled = value;
}

function clearResume() {
  resumableCheckpoint = "";
  storageResumeForm.hidden = true;
  storageResumeForm.reset();
}

async function checkCheckpoint(kind, id) {
  const status = get("checkpoint-status");
  clearResume();
  status.textContent = "Checking checkpoint…";
  try {
    const { checkpointState } = await api(`/api/${kind}/checkpoints/${encodeURIComponent(id)}`);
    const prefix = kind === "storage" ? "storage-checkpoint" : "checkpoint";
    status.textContent = {
      "not-started": "No checkpoint has been created for this ID.",
      running: "Checkpoint staging is in progress.",
      incomplete: "Checkpoint incomplete. Preserve the files and inspect them on the host before retrying.",
      verified: `Verified. On the host, find the staged files in ${prefix}-${id}/files/.`,
    }[checkpointState];
    if (kind === "storage" && checkpointState === "incomplete" && !get("storage-panel").hidden) {
      resumableCheckpoint = id;
      storageResumeForm.hidden = false;
    }
  } catch (error) {
    status.textContent = error.message;
  }
}

function showCheckpointId(kind, id) {
  clearResume();
  get("checkpoint-kind").value = kind;
  get("checkpoint-id").value = id;
  get("checkpoint-status").textContent = "Save the checkpoint ID before staging. You can use it to check the result after reconnecting.";
}

function clearStorageResult() {
  approvedStorageCheckpoint = "";
  get("storage-result").hidden = true;
  storageCommitForm.hidden = true;
  storageCommitForm.reset();
  get("storage-profiles").replaceChildren();
}

unlockForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = unlockForm.querySelector("button");
  button.disabled = true;
  token = get("token").value;
  get("token").value = "";
  report("Checking operator token…");
  try {
    const catalog = await api("/api/catalog");
    populate("database", catalog.databases, "Select an export");
    populate("sourceKey", catalog.keys, "Select the current key");
    populate("targetKey", catalog.keys, "Select the intended key");
    populate("profile", catalog.profiles, "Select a profile");
    get("unlock-panel").hidden = true;
    get("config-panel").hidden = catalog.databases.length === 0;
    const exports = catalog.storageExports ?? [];
    const witnesses = catalog.witnessCheckpoints ?? [];
    const copyInitializations = catalog.copyInstallInitializations ?? [];
    const copyV2PromotionPreparations = catalog.copyV2PromotionPreparations ?? [];
    const copyV2Approvals = catalog.copyV2Approvals ?? [];
    const copyV2Stages = catalog.copyV2Stages ?? [];
    const copyV2Previews = catalog.copyV2Previews ?? [];
    const copyPreparations = catalog.copyPlanPreparations ?? [];
    const copyInstallations = catalog.copyInstallPreparations ?? [];
    const copyPublications = catalog.copyPublicationPreparations ?? [];
    const copyV2Commits = catalog.copyV2Commits ?? [];
    const copyCommits = catalog.copyPlanCommits ?? [];
    const copyInstallAborts = catalog.copyInstallAborts ?? [];
    const copyInstallCompletions = catalog.copyInstallCompletions ?? [];
    const copyInstallAdvances = catalog.copyInstallAdvances ?? [];
    const copyV2Advances = catalog.copyV2Advances ?? [];
    const copyAdvances = catalog.copyPlanAdvances ?? [];
    const copyV2Bindings = catalog.copyV2Bindings ?? [];
    const copyV2Statuses = catalog.copyV2Statuses ?? [];
    const copyPlans = catalog.copyPlans ?? [];
    const copyCandidates = catalog.copyCandidates ?? [];
    const copyRegistrations = catalog.copyRegistrations ?? [];
    const copyExports = catalog.copyExports ?? [];
    const copyV2Verifications = catalog.copyV2Verifications ?? [];
    const copyInstallChecks = catalog.copyInstallStatuses ?? [];
    const copyPublicationChecks = catalog.copyPublications ?? [];
    const copyDestinations = catalog.copyDestinations ?? [];
    const publicationPreparations = catalog.columnPublicationPreparations ?? [];
    const publications = catalog.columnPublications ?? [];
    const admissionPreparations = catalog.columnAdmissionPreparations ?? [];
    const admissions = catalog.columnAdmissionCompletions ?? [];
    const preparations = catalog.columnReleasePreparations ?? [];
    const releases = catalog.columnReleases ?? [];
    const registrations = catalog.columnRegistrations ?? [];
    const revocations = catalog.columnRevocations ?? [];
    revocationCompletionAliases = catalog.columnRevocationCompletions ?? [];
    unregistrationAliases = catalog.columnUnregistrations ?? [];
    previewAliases = catalog.witnessKeyPreviews ?? [];
    stageAliases = catalog.witnessKeyStages ?? [];
    retentionAliases = catalog.witnessKeyRetentions ?? [];
    advanceAliases = catalog.checkpointAdvances ?? [];
    get("checkpoint-panel").hidden = !catalog.databases.length && !exports.length;
    populate("storageExport", exports, "Select a storage export");
    populate("storageSourceKey", catalog.keys, "Select the current key");
    populate("storageTargetKey", catalog.keys, "Select the intended key");
    populate("storageSourceProfile", catalog.profiles, "Select the current profile");
    populate("storageTargetProfile", catalog.profiles, "Select the intended profile");
    get("storage-panel").hidden = exports.length === 0;
    populate("copy-init", copyInitializations, "Select a copy plan");
    populate("copy-v2-promotion-prep", copyV2PromotionPreparations, "Select a copy plan");
    populate("copy-v2-approval", copyV2Approvals, "Select a copy plan");
    populate("copy-v2-stage", copyV2Stages, "Select a copy plan");
    populate("copy-v2-preview", copyV2Previews, "Select a copy plan");
    populate("copy-prep", copyPreparations, "Select a copy plan");
    populate("copy-install", copyInstallations, "Select a copy plan");
    populate("copy-publication", copyPublications, "Select a copy plan");
    populate("copy-v2-commit", copyV2Commits, "Select a copy plan");
    populate("copy-commit", copyCommits, "Select a copy plan");
    populate("copy-install-abort", copyInstallAborts, "Select a copy plan");
    populate("copy-install-complete", copyInstallCompletions, "Select a copy plan");
    populate("copy-install-advance", copyInstallAdvances, "Select a copy plan");
    populate("copy-v2-advance", copyV2Advances, "Select a copy plan");
    populate("copy-advance", copyAdvances, "Select a copy plan");
    get("copy-init-panel").hidden = copyInitializations.length === 0;
    get("copy-v2-promotion-prep-panel").hidden = copyV2PromotionPreparations.length === 0;
    get("copy-v2-approval-panel").hidden = copyV2Approvals.length === 0;
    get("copy-v2-stage-panel").hidden = copyV2Stages.length === 0;
    get("copy-v2-preview-panel").hidden = copyV2Previews.length === 0;
    get("copy-prep-panel").hidden = copyPreparations.length === 0;
    get("copy-install-panel").hidden = copyInstallations.length === 0;
    get("copy-publication-panel").hidden = copyPublications.length === 0;
    get("copy-v2-commit-panel").hidden = copyV2Commits.length === 0;
    get("copy-commit-panel").hidden = copyCommits.length === 0;
    get("copy-install-abort-panel").hidden = copyInstallAborts.length === 0;
    get("copy-install-complete-panel").hidden = copyInstallCompletions.length === 0;
    get("copy-install-advance-panel").hidden = copyInstallAdvances.length === 0;
    get("copy-v2-advance-panel").hidden = copyV2Advances.length === 0;
    get("copy-advance-panel").hidden = copyAdvances.length === 0;
    populate("copy-v2-bind", copyV2Bindings, "Select a copy plan");
    populate("copy-v2-status", copyV2Statuses, "Select a copy plan");
    populate("copy-plan", copyPlans, "Select a copy plan");
    populate("copy-candidate", copyCandidates, "Select a candidate");
    populate("copy-registration", copyRegistrations, "Select a registration");
    populate("copy-export", copyExports, "Select an export");
    populate("copy-v2-verify", copyV2Verifications, "Select a copy plan");
    populate("copy-install-check", copyInstallChecks, "Select a copy plan");
    populate("copy-publication-check", copyPublicationChecks, "Select a copy plan");
    populate("copy-destination", copyDestinations, "Select a destination");
    get("copy-v2-bind-panel").hidden = copyV2Bindings.length === 0;
    get("copy-v2-status-panel").hidden = copyV2Statuses.length === 0;
    get("copy-plan-panel").hidden = copyPlans.length === 0;
    get("copy-candidate-panel").hidden = copyCandidates.length === 0;
    get("copy-registration-panel").hidden = copyRegistrations.length === 0;
    get("copy-export-panel").hidden = copyExports.length === 0;
    get("copy-v2-verify-panel").hidden = copyV2Verifications.length === 0;
    get("copy-install-check-panel").hidden = copyInstallChecks.length === 0;
    get("copy-publication-check-panel").hidden = copyPublicationChecks.length === 0;
    get("copy-destination-panel").hidden = copyDestinations.length === 0;
    populate("witness-checkpoint", witnesses, "Select a checkpoint");
    get("witness-panel").hidden = witnesses.length === 0;
    populate("publication-prep-export", publicationPreparations, "Select a publication destination");
    populate("publication-finish-export", publications, "Select a publication destination");
    populate("admission-prep-export", admissionPreparations, "Select a published export");
    get("column-publication-prep-panel").hidden = publicationPreparations.length === 0;
    get("column-publication-finish-panel").hidden = publications.length === 0;
    get("column-admission-prep-panel").hidden = admissionPreparations.length === 0;
    populate("admission-complete-export", admissions, "Select a published export");
    get("column-admission-complete-panel").hidden = admissions.length === 0;
    populate("release-prep-export", preparations, "Select an admitted export");
    get("column-release-prep-panel").hidden = preparations.length === 0;
    const completions = catalog.columnReleaseCompletions ?? [];
    populate("release-complete-export", completions, "Select a prepared release");
    get("column-release-complete-panel").hidden = completions.length === 0;
    populate("column-release", releases, "Select a released export");
    get("column-read-panel").hidden = releases.length === 0;
    populate("registration-release", registrations, "Select a released export");
    get("column-register-panel").hidden = registrations.length === 0;
    populate("revocation-release", revocations, "Select a released export");
    get("column-revoke-panel").hidden = revocations.length === 0;
    lock.hidden = false;
    get(catalog.databases.length ? "database" : exports.length ? "storageExport" :
        witnesses.length ? "witness-checkpoint" :
        copyInitializations.length ? "copy-init" :
        copyV2PromotionPreparations.length ? "copy-v2-promotion-prep" :
        copyV2Approvals.length ? "copy-v2-approval" :
        copyV2Stages.length ? "copy-v2-stage" :
        copyV2Previews.length ? "copy-v2-preview" :
        copyPreparations.length ? "copy-prep" :
        copyInstallations.length ? "copy-install" :
        copyPublications.length ? "copy-publication" :
        copyV2Commits.length ? "copy-v2-commit" :
        copyCommits.length ? "copy-commit" :
        copyInstallAborts.length ? "copy-install-abort" :
        copyInstallCompletions.length ? "copy-install-complete" :
        copyInstallAdvances.length ? "copy-install-advance" :
        copyV2Advances.length ? "copy-v2-advance" :
        copyAdvances.length ? "copy-advance" :
        copyV2Bindings.length ? "copy-v2-bind" :
        copyV2Statuses.length ? "copy-v2-status" :
        copyPlans.length ? "copy-plan" :
        copyCandidates.length ? "copy-candidate" :
        copyRegistrations.length ? "copy-registration" :
        copyExports.length ? "copy-export" :
        copyV2Verifications.length ? "copy-v2-verify" :
        copyInstallChecks.length ? "copy-install-check" :
        copyPublicationChecks.length ? "copy-publication-check" :
        copyDestinations.length ? "copy-destination" :
        publicationPreparations.length ? "publication-prep-export" :
        publications.length ? "publication-finish-export" :
        admissionPreparations.length ? "admission-prep-export" :
        admissions.length ? "admission-complete-export" :
        preparations.length ? "release-prep-export" :
        completions.length ? "release-complete-export" : releases.length ? "column-release" :
        registrations.length ? "registration-release" : "revocation-release").focus();
    report();
  } catch (error) {
    token = "";
    report(error.message, true);
    get("token").focus();
  } finally {
    button.disabled = false;
  }
});

lock.addEventListener("click", () => {
  token = "";
  clearResult();
  report();
  runForm.reset();
  checkpointForm.reset();
  clearResume();
  storageForm.reset();
  witnessForm.reset();
  previewAliases = [];
  stageAliases = [];
  retentionAliases = [];
  advanceAliases = [];
  checkpointAdvanceForm.hidden = true;
  clearCheckpointApproval();
  witnessPreview.hidden = true;
  witnessStageForm.hidden = true;
  witnessStageForm.reset();
  witnessRetainForm.hidden = true;
  witnessRetainForm.reset();
  clearWitnessPreview();
  for (const reset of copyReviews) reset();
  get("copy-init").replaceChildren();
  get("copy-v2-promotion-prep").replaceChildren();
  get("copy-v2-approval").replaceChildren();
  get("copy-v2-stage").replaceChildren();
  get("copy-v2-preview").replaceChildren();
  get("copy-prep").replaceChildren();
  get("copy-install").replaceChildren();
  get("copy-publication").replaceChildren();
  get("copy-v2-commit").replaceChildren();
  get("copy-commit").replaceChildren();
  get("copy-install-abort").replaceChildren();
  get("copy-install-complete").replaceChildren();
  get("copy-install-advance").replaceChildren();
  get("copy-v2-advance").replaceChildren();
  get("copy-advance").replaceChildren();
  get("copy-init-panel").hidden = true;
  get("copy-v2-promotion-prep-panel").hidden = true;
  get("copy-v2-approval-panel").hidden = true;
  get("copy-v2-stage-panel").hidden = true;
  get("copy-v2-preview-panel").hidden = true;
  get("copy-prep-panel").hidden = true;
  get("copy-install-panel").hidden = true;
  get("copy-publication-panel").hidden = true;
  get("copy-v2-commit-panel").hidden = true;
  get("copy-commit-panel").hidden = true;
  get("copy-install-abort-panel").hidden = true;
  get("copy-install-complete-panel").hidden = true;
  get("copy-install-advance-panel").hidden = true;
  get("copy-v2-advance-panel").hidden = true;
  get("copy-advance-panel").hidden = true;
  clearCopyStatus("copy-v2-bind");
  clearCopyStatus("copy-v2-status");
  clearCopyStatus("copy-plan");
  for (const reset of copyChecks) reset();
  get("copy-v2-bind").replaceChildren();
  get("copy-v2-status").replaceChildren();
  get("copy-plan").replaceChildren();
  get("copy-candidate").replaceChildren();
  get("copy-registration").replaceChildren();
  get("copy-export").replaceChildren();
  get("copy-v2-verify").replaceChildren();
  get("copy-install-check").replaceChildren();
  get("copy-publication-check").replaceChildren();
  get("copy-destination").replaceChildren();
  get("copy-v2-bind-panel").hidden = true;
  get("copy-v2-status-panel").hidden = true;
  get("copy-plan-panel").hidden = true;
  get("copy-candidate-panel").hidden = true;
  get("copy-registration-panel").hidden = true;
  get("copy-export-panel").hidden = true;
  get("copy-v2-verify-panel").hidden = true;
  get("copy-install-check-panel").hidden = true;
  get("copy-publication-check-panel").hidden = true;
  get("copy-destination-panel").hidden = true;
  get("witness-checkpoint").replaceChildren();
  report("", false, "witness-status");
  get("witness-panel").hidden = true;
  for (const step of columnSteps) step.reset();
  columnReadForm.reset();
  get("column-release").replaceChildren();
  get("column-read-panel").hidden = true;
  report("", false, "column-read-status");
  columnRegisterForm.reset();
  clearRegistrationTarget();
  unregistrationAliases = [];
  get("load-unregistration-target").hidden = true;
  get("registration-release").replaceChildren();
  get("column-register-panel").hidden = true;
  report("", false, "registration-status");
  columnRevokeForm.reset();
  clearRevocationTarget();
  revocationCompletionAliases = [];
  get("load-revocation-completion").hidden = true;
  get("revocation-release").replaceChildren();
  get("column-revoke-panel").hidden = true;
  report("", false, "revocation-status");
  Object.values(storageControls).forEach((id) => get(id).replaceChildren());
  clearStorageResult();
  report("", false, "storage-status");
  get("storage-panel").hidden = true;
  get("checkpoint-status").textContent = "";
  get("checkpoint-panel").hidden = true;
  selectors.forEach((id) => get(id).replaceChildren());
  get("config-panel").hidden = true;
  get("unlock-panel").hidden = false;
  lock.hidden = true;
  get("token").focus();
});

runForm.addEventListener("input", (event) => {
  if (event.target.id !== "confirmed") get("confirmed").checked = false;
  clearResult();
  report();
});

runForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const request = Object.fromEntries(selectors.map((id) => [id, get(id).value]));
  request.confirmedOffline = get("confirmed").checked;
  busy(true);
  clearResult();
  report("Running verification…");
  try {
    const result = await api("/api/columnfile/dry-run", request);
    counts.forEach((id) => { get(id).textContent = result[id]; });
    approvedCheckpoint = result.checkpointId;
    showCheckpointId("columnfile", approvedCheckpoint);
    commitForm.hidden = false;
    get("result").hidden = false;
    report("Dry run verified. Source unchanged.");
  } catch (error) {
    report(error.message, true);
  } finally {
    get("confirmed").checked = false;
    busy(false);
    get(approvedCheckpoint ? "confirmed-commit" : "confirmed").focus();
  }
});

async function stageCheckpoint(kind, checkpointId, form, region) {
  busy(true);
  form.hidden = true;
  form.reset();
  report("Staging checkpoint…", false, region);
  try {
    await api(`/api/${kind}/commit`, { checkpointId, confirmedCommit: true });
    report("Checkpoint staged and verified. Source unchanged.", false, region);
  } catch (error) {
    report(error.message, true, region);
  } finally {
    showCheckpointId(kind, checkpointId);
    await checkCheckpoint(kind, checkpointId);
    busy(false);
    get("checkpoint-id").focus();
  }
}

commitForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!approvedCheckpoint || !get("confirmed-commit").checked) return;
  const id = approvedCheckpoint;
  approvedCheckpoint = "";
  await stageCheckpoint("columnfile", id, commitForm, "status");
});

checkpointForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  busy(true);
  try {
    await checkCheckpoint(get("checkpoint-kind").value, get("checkpoint-id").value);
  } finally {
    busy(false);
  }
});

checkpointForm.addEventListener("input", clearResume);

storageForm.addEventListener("input", (event) => {
  if (event.target.id !== "storage-confirmed") get("storage-confirmed").checked = false;
  get("storage-confirmed-resume").checked = false;
  clearStorageResult();
  report("", false, "storage-status");
});

storageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const request = Object.fromEntries(Object.entries(storageControls).map(([field, id]) => [field, get(id).value]));
  request.confirmedOffline = get("storage-confirmed").checked;
  busy(true);
  clearStorageResult();
  report("Verifying storage export…", false, "storage-status");
  try {
    const result = await api("/api/storage/dry-run", request);
    get("storage-databases").textContent = result.internalDatabases;
    get("storage-parts").textContent = result.payloadParts;
    const profiles = Object.entries(result.sourceProfiles).map(([name, count]) => {
      const item = document.createElement("li");
      item.textContent = `${name} — ${count}`;
      return item;
    });
    get("storage-profiles").replaceChildren(...profiles);
    approvedStorageCheckpoint = result.checkpointId;
    showCheckpointId("storage", approvedStorageCheckpoint);
    storageCommitForm.hidden = false;
    get("storage-result").hidden = false;
    report("Storage dry run verified. Source unchanged.", false, "storage-status");
  } catch (error) {
    report(error.message, true, "storage-status");
  } finally {
    get("storage-confirmed").checked = false;
    busy(false);
    get(approvedStorageCheckpoint ? "storage-confirmed-commit" : "storage-confirmed").focus();
  }
});

storageCommitForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!approvedStorageCheckpoint || !get("storage-confirmed-commit").checked) return;
  const id = approvedStorageCheckpoint;
  approvedStorageCheckpoint = "";
  await stageCheckpoint("storage", id, storageCommitForm, "storage-status");
});

storageResumeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!resumableCheckpoint || !get("storage-confirmed-resume").checked) return;
  const id = resumableCheckpoint;
  const request = Object.fromEntries(Object.entries(storageControls).map(([field, element]) => [field, get(element).value]));
  if (Object.values(request).some((value) => !value)) {
    report("Select the original export, keys, and profiles before resuming.", true, "checkpoint-status");
    return;
  }
  busy(true);
  clearResume();
  report("Resuming storage checkpoint…", false, "checkpoint-status");
  try {
    await api("/api/storage/resume", { ...request, checkpointId: id, confirmedOffline: true, confirmedResume: true });
    await checkCheckpoint("storage", id);
  } catch (error) {
    await checkCheckpoint("storage", id);
    report(error.message, true, "checkpoint-status");
  } finally {
    busy(false);
    get(resumableCheckpoint ? "storage-confirmed-resume" : "checkpoint-id").focus();
  }
});

function clearWitnessPreview() {
  get("witness-preview-result").hidden = true;
  previewFields.forEach((id) => { get(id).textContent = ""; });
}

function showRotationDetails(result) {
  previewFields.forEach((id) => { get(id).textContent = result[id]; });
  get("witness-preview-result").hidden = false;
}

function clearCheckpointApproval() {
  advanceApprovalId = "";
  checkpointAdvanceForm.reset();
  get("checkpoint-advance-details").hidden = true;
  checkpointApprovalFields.forEach((id) => { get(id).textContent = ""; });
}

witnessForm.addEventListener("input", (event) => {
  if (event.target.id !== "witness-confirmed") get("witness-confirmed").checked = false;
  const alias = get("witness-checkpoint").value;
  witnessPreview.hidden = !previewAliases.includes(alias);
  witnessStageForm.hidden = !stageAliases.includes(alias);
  witnessRetainForm.hidden = !retentionAliases.includes(alias);
  checkpointAdvanceForm.hidden = !advanceAliases.includes(alias);
  if (event.target.id === "witness-checkpoint") {
    witnessStageForm.reset();
    witnessRetainForm.reset();
    clearCheckpointApproval();
  }
  clearWitnessPreview();
  report("", false, "witness-status");
});

witnessForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const request = {
    witnessCheckpoint: get("witness-checkpoint").value,
    confirmedOffline: get("witness-confirmed").checked,
  };
  const preview = event.submitter === witnessPreview;
  busy(true);
  clearWitnessPreview();
  report(preview ? "Preparing key rotation preview…" : "Verifying witness checkpoint…", false, "witness-status");
  try {
    const result = await api(preview ? "/api/witness/key-preview" : "/api/witness/checkpoint-verify", request);
    if (preview) showRotationDetails(result);
    report(preview ? "Rotation preview verified." : "Witness checkpoint verified.",
           false, "witness-status");
  } catch (error) {
    report(error.message, true, "witness-status");
  } finally {
    get("witness-confirmed").checked = false;
    busy(false);
    get("witness-confirmed").focus();
  }
});

function bindWitnessApproval(form, operation, confirmation, progress, success) {
  const digest = get(`witness-${operation}-digest`);
  const approved = get(`witness-${operation}-confirmed`);
  digest.addEventListener("input", () => { approved.checked = false; });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!approved.checked) return;
    const request = {
      witnessCheckpoint: get("witness-checkpoint").value,
      rotationDigest: digest.value,
      confirmedOffline: true,
      [confirmation]: true,
    };
    busy(true);
    clearWitnessPreview();
    report(progress, false, "witness-status");
    try {
      showRotationDetails(await api(`/api/witness/key-${operation}`, request));
      report(success, false, "witness-status");
    } catch (error) {
      report(error.message, true, "witness-status");
    } finally {
      approved.checked = false;
      busy(false);
      approved.focus();
    }
  });
}

bindWitnessApproval(witnessStageForm, "stage", "confirmedStage",
                    "Staging replacement witness…", "Replacement witness staged and verified.");
bindWitnessApproval(witnessRetainForm, "retain", "confirmedCutover",
                    "Updating witness custody…", "Staged key ID retained. Verify the staged witness before resuming readers.");

get("load-checkpoint-approval").addEventListener("click", async () => {
  clearCheckpointApproval();
  busy(true);
  report("Loading checkpoint approval…", false, "witness-status");
  try {
    const result = await api("/api/witness/checkpoint-approval", {
      witnessCheckpoint: get("witness-checkpoint").value,
    });
    advanceApprovalId = result.approvalId;
    checkpointApprovalFields.forEach((id) => { get(id).textContent = result[id]; });
    get("checkpoint-advance-details").hidden = false;
    report("Review the configured checkpoint advance.", false, "witness-status");
  } catch (error) {
    report(error.message, true, "witness-status");
  } finally {
    busy(false);
    get(advanceApprovalId ? "checkpoint-advance-confirmed" : "load-checkpoint-approval").focus();
  }
});

checkpointAdvanceForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const confirmed = get("checkpoint-advance-confirmed");
  if (!advanceApprovalId || !confirmed.checked) return;
  busy(true);
  report("Retaining checkpoint advance…", false, "witness-status");
  try {
    await api("/api/witness/checkpoint-retain", {
      witnessCheckpoint: get("witness-checkpoint").value,
      approvalId: advanceApprovalId,
      confirmedOffline: true,
      confirmedRetain: true,
    });
    report("Checkpoint advance retained and verified.", false, "witness-status");
  } catch (error) {
    report(error.message, true, "witness-status");
  } finally {
    confirmed.checked = false;
    busy(false);
    confirmed.focus();
  }
});

columnReadForm.addEventListener("input", (event) => {
  if (event.target.id !== "column-confirmed") get("column-confirmed").checked = false;
  report("", false, "column-read-status");
});

columnReadForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const confirmed = get("column-confirmed");
  if (!confirmed.checked) return;
  const request = {
    release: get("column-release").value,
    table: get("column-table").value,
    row: get("column-row").value,
    field: get("column-field").value,
    confirmedOffline: true,
  };
  busy(true);
  report("Verifying the released cell…", false, "column-read-status");
  try {
    const cell = await api("/api/columnfile/read", request, true);
    const url = URL.createObjectURL(cell);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cell.bin";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    report("Verified cell download requested.", false, "column-read-status");
  } catch (error) {
    report(error.message, true, "column-read-status");
  } finally {
    confirmed.checked = false;
    busy(false);
    confirmed.focus();
  }
});

function clearRegistrationTarget() {
  registrationApprovalId = "";
  registrationAction = "";
  get("registration-confirmed").checked = false;
  get("registration-details").hidden = true;
  registrationFields.forEach((field) => { get(`registration-${field}`).textContent = ""; });
}

get("registration-release").addEventListener("input", () => {
  clearRegistrationTarget();
  get("load-unregistration-target").hidden = !unregistrationAliases.includes(get("registration-release").value);
  report("", false, "registration-status");
});

async function reviewRegistrationTarget(action, button) {
  if (!get("registration-release").reportValidity()) return;
  const removing = action === "unregister";
  clearRegistrationTarget();
  busy(true);
  report("Loading registration target…", false, "registration-status");
  try {
    const route = removing ? "/api/columnfile/unregistration-target" : "/api/columnfile/registration-target";
    const target = await api(route, { release: get("registration-release").value });
    registrationApprovalId = target.approvalId;
    registrationAction = action;
    registrationFields.forEach((field) => { get(`registration-${field}`).textContent = target[field]; });
    get("registration-confirmation").textContent =
      `I approve ${removing ? "removing" : "installing"} this exact registration and confirm that the engine and catalog, release, and authority writers are stopped.`;
    get("registration-submit").textContent = removing ? "Remove registration" : "Install registration";
    get("registration-details").hidden = false;
    report("", false, "registration-status");
  } catch (error) {
    report(error.message, true, "registration-status");
  } finally {
    busy(false);
    get(registrationApprovalId ? "registration-confirmed" : button).focus();
  }
}

get("load-registration-target").addEventListener("click", () => reviewRegistrationTarget("register", "load-registration-target"));
get("load-unregistration-target").addEventListener("click", () => reviewRegistrationTarget("unregister", "load-unregistration-target"));

columnRegisterForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const confirmed = get("registration-confirmed");
  if (!registrationApprovalId || !confirmed.checked) return;
  const removing = registrationAction === "unregister";
  const confirmation = removing ? "confirmedUnregistration" : "confirmedRegistration";
  busy(true);
  report(removing ? "Removing registration…" : "Installing registration…", false, "registration-status");
  try {
    await api(`/api/columnfile/${registrationAction}`, {
      release: get("registration-release").value,
      approvalId: registrationApprovalId,
      confirmedOffline: true,
      [confirmation]: true,
    });
    report(removing ? "Registration absent from the approved catalog." : "Registration present in the approved catalog.",
           false, "registration-status");
  } catch (error) {
    report(error.message, true, "registration-status");
  } finally {
    confirmed.checked = false;
    busy(false);
    confirmed.focus();
  }
});

function clearRevocationTarget() {
  revocationApprovalId = "";
  revocationAction = "";
  get("revocation-confirmed").checked = false;
  get("revocation-details").hidden = true;
  get("revocation-result").hidden = true;
  get("revocation-completion-result").hidden = true;
  ["revocation-source", "revocation-envelope", "revocation-digest", "revocation-catalog",
    "revocation-witness-token"].forEach((id) => {
    get(id).textContent = "";
  });
}

get("revocation-release").addEventListener("input", () => {
  clearRevocationTarget();
  get("load-revocation-completion").hidden = !revocationCompletionAliases.includes(get("revocation-release").value);
  report("", false, "revocation-status");
});

async function reviewRevocationTarget(action, button) {
  const release = get("revocation-release");
  if (!release.reportValidity()) return;
  clearRevocationTarget();
  busy(true);
  report("Loading revocation target…", false, "revocation-status");
  try {
    const completing = action === "complete";
    const route = completing ? "revocation-completion-target" : "revocation-target";
    const target = await api(`/api/columnfile/${route}`, { release: release.value });
    revocationApprovalId = target.approvalId;
    revocationAction = action;
    get("revocation-source").textContent = target.releaseEnvelope;
    get("revocation-envelope").textContent = target.envelope;
    const offline = "I confirm that the engine, export writers, and authority writers are stopped.";
    get("revocation-confirmation").textContent = completing
      ? `I approve revoking this release and have retired any registration that needs removal. ${offline}`
      : `I approve preparing revocation for this release. ${offline}`;
    get("revocation-submit").textContent = completing ? "Complete revocation" : "Prepare revocation";
    get("revocation-details").hidden = false;
    report("", false, "revocation-status");
  } catch (error) {
    report(error.message, true, "revocation-status");
  } finally {
    busy(false);
    get(revocationApprovalId ? "revocation-confirmed" : button).focus();
  }
}

get("load-revocation-target").addEventListener("click", () => reviewRevocationTarget("prepare", "load-revocation-target"));
get("load-revocation-completion").addEventListener("click", () => reviewRevocationTarget("complete", "load-revocation-completion"));

columnRevokeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!revocationApprovalId || !get("revocation-confirmed").checked) return;
  const action = revocationAction;
  const completing = action === "complete";
  const confirmation = completing ? "confirmedCompletion" : "confirmedPreparation";
  const request = {
    release: get("revocation-release").value,
    approvalId: revocationApprovalId,
    confirmedOffline: true,
    [confirmation]: true,
  };
  clearRevocationTarget();
  busy(true);
  report(completing ? "Completing revocation…" : "Preparing revocation…", false, "revocation-status");
  try {
    const result = await api(`/api/columnfile/revocation-${action}`, request);
    if (completing) {
      get("revocation-catalog").textContent = result.catalog;
      get("revocation-witness-token").textContent = result.witnessToken;
      get("revocation-completion-result").hidden = false;
      report("Release revoked. Retain both successor pins independently before restarting readers.",
             false, "revocation-status");
    } else {
      get("revocation-digest").textContent = result.revocationDigest;
      get("revocation-result").hidden = false;
      report(`Revocation envelope saved at ${result.envelope}.`, false, "revocation-status");
    }
  } catch (error) {
    report(error.message, true, "revocation-status");
  } finally {
    busy(false);
  }
});

function showCopyReceipt(prefix, result) {
  const states = { "bound-v2": "Binding verified", "previewed-v2": "Preview saved", prepared: "Prepared", ready: "Ready to commit", committed: "Committed", "witness-advanced": "Committed" };
  get(`${prefix}-state`).textContent = states[result.state];
  get(`${prefix}-witness`).textContent = result.witnessState.replaceAll("-", " ");
  get(`${prefix}-digest`).textContent = result.planDigest;
  get(`${prefix}-registry`).textContent = result.registry;
  get(`${prefix}-catalog`).textContent = result.catalog;
  if (result.witnessToken) get(`${prefix}-token`).textContent = result.witnessToken;
}

function bindCopyReview(prefix, action, route, confirmation) {
  let approvalId = "";
  const selection = get(prefix);
  const field = name => get(`${prefix}-${name}`);
  function clear() {
    approvalId = "";
    field("approved").checked = false;
    field("confirmed").checked = false;
    field("details").hidden = true;
    field("result").hidden = true;
    for (const value of field("panel").querySelectorAll("dd")) value.textContent = "";
    report("", false, `${prefix}-status`);
  }
  selection.addEventListener("input", clear);
  field("review").addEventListener("click", async () => {
    if (!selection.reportValidity()) return;
    clear();
    busy(true);
    try {
      const target = await api(`/api/copy-plan/${route}`, { copyPlan: selection.value });
      approvalId = target.approvalId;
      for (const name of ["deployment", "organization", "approvalFile", "approvalDigest", "witnessTokenFile", "planFile"]) {
        field(name).textContent = target[name];
      }
      if (action === "prepare-promotion-v2") {
        for (const name of ["source", "sourceMap", "sourceDigest", "currentWitnessTokenFile", "planDigest",
                            "stagedImage", "imageDigest", "imageReceipt", "receiptDigest", "destinationImage",
                            "promotionIntent", "registry", "catalog"]) {
          field(`review-${name}`).textContent = target[name];
        }
        field("existingIntent").textContent = target.existingIntentDigest ?? "New intent";
      } else if (action === "stage-v2" || action === "approve-staged-v2") {
        const imageFields = action === "stage-v2" ? ["outputImage"] : ["stagedImage", "imageDigest", "imageReceipt"];
        if (action === "approve-staged-v2") {
          field("existingReceipt").textContent = target.existingReceiptDigest ?? "New receipt";
        }
        for (const name of ["source", "sourceMap", "sourceDigest", "passwordFile", "targetPasswordFile",
                            "currentWitnessTokenFile", ...imageFields, "planDigest", "registry", "catalog"]) {
          field(`review-${name}`).textContent = target[name];
        }
      } else if (action === "preview-v2") {
        for (const name of ["source", "sourceMap", "sourceDigest", "passwordFile", "registry", "catalog"]) {
          field(`review-${name}`).textContent = target[name];
        }
      } else if (action === "prepare-publication" || action === "prepare-install") {
        for (const name of ["planDigest", "resourcesDigest", "destinationResourcesDigest", "destinationMap", "publicationFile"]) {
          field(name).textContent = target[name];
        }
        if (action === "prepare-install") {
          for (const name of ["publicationPlanDigest", "requestDigest", "catalog"]) {
            field(`review-${name}`).textContent = target[name];
          }
        }
      } else if (["advance-install-witness", "complete-install", "abort-install"].includes(action)) {
        for (const name of ["state", "witnessState", "planDigest", "publicationPlanDigest", "registry", "catalog"]) {
          field(`review-${name}`).textContent = target[name];
        }
      } else if (action === "init-install") {
        field("review-catalog").textContent = target.catalog;
      } else if (action !== "prepare") {
        showCopyReceipt(`${prefix}-review`, target);
      }
      if (action === "commit-v2") {
        for (const name of ["source", "sourceMap", "sourceDigest"]) {
          field(`review-${name}`).textContent = target[name];
        }
      }
      if (action === "advance" || action === "advance-v2-witness") field("approvedRegistryFile").textContent = target.approvedRegistryFile;
      field("details").hidden = false;
    } catch (error) {
      report(error.message, true, `${prefix}-status`);
    } finally {
      busy(false);
    }
  });
  field("form").addEventListener("submit", event => {
    event.preventDefault();
    if (!approvalId) return;
    const request = { copyPlan: selection.value, approvalId,
      [confirmation]: field("approved").checked, confirmedOffline: field("confirmed").checked };
    clear();
    runCopyPlan(prefix, action, request);
  });
  return clear;
}

const copyReviews = [
  bindCopyReview("copy-install", "prepare-install", "install-preparation-target", "confirmedInstallPreparation"),
  bindCopyReview("copy-publication", "prepare-publication", "publication-target", "confirmedPublication"),
  bindCopyReview("copy-init", "init-install", "init-install-target", "confirmedInitialization"),
  bindCopyReview("copy-v2-promotion-prep", "prepare-promotion-v2", "prepare-promotion-v2-target",
                 "confirmedV2PromotionPreparation"),
  bindCopyReview("copy-v2-approval", "approve-staged-v2", "approve-staged-v2-target", "confirmedV2Approval"),
  bindCopyReview("copy-v2-stage", "stage-v2", "stage-v2-target", "confirmedV2Stage"),
  bindCopyReview("copy-v2-preview", "preview-v2", "preview-v2-target", "confirmedPreview"),
  bindCopyReview("copy-prep", "prepare", "preparation-target", "confirmedPreparation"),
  bindCopyReview("copy-v2-commit", "commit-v2", "commit-v2-target", "confirmedV2Commit"),
  bindCopyReview("copy-commit", "commit", "commit-target", "confirmedCommit"),
  bindCopyReview("copy-install-abort", "abort-install", "install-abort-target", "confirmedInstallAbort"),
  bindCopyReview("copy-install-complete", "complete-install", "install-completion-target",
                 "confirmedInstallCompletion"),
  bindCopyReview("copy-install-advance", "advance-install-witness", "install-witness-target",
                 "confirmedInstallAdvance"),
  bindCopyReview("copy-v2-advance", "advance-v2-witness", "advance-v2-witness-target", "confirmedV2Advance"),
  bindCopyReview("copy-advance", "advance", "advance-target", "confirmedAdvance"),
];

function bindCopyCheck(action, progress, success, route = `check-${action}`) {
  const values = {};
  if (action === "v2-verify") {
    values.image = "imageDigest";
    values.receipt = "receiptDigest";
  } else if (action === "install-check") {
    values.state = "state";
    values.catalog = "catalog";
    values.witness = "witnessState";
  } else if (action === "publication-check") {
    values.digest = "planDigest";
    values.publication = "publicationPlanDigest";
    values.request = "requestDigest";
  } else {
    values.digest = "planDigest";
    if (action !== "candidate") values.resources = "resourcesDigest";
    if (action === "destination") values.staged = "destinationResourcesDigest";
  }
  const prefix = `copy-${action}`;
  const field = name => get(`${prefix}-${name}`);
  const status = `${prefix}-status`;
  function clear() {
    field("confirmed").checked = false;
    field("result").hidden = true;
    for (const name of Object.keys(values)) field(name).textContent = "";
    report("", false, status);
  }

  get(prefix).addEventListener("input", clear);
  field("form").addEventListener("submit", async event => {
    event.preventDefault();
    const request = { copyPlan: get(prefix).value, confirmedOffline: field("confirmed").checked };
    clear();
    busy(true);
    report(progress, false, status);
    try {
      const result = await api(`/api/copy-plan/${route}`, request);
      for (const [name, key] of Object.entries(values)) field(name).textContent = result[key];
      field("result").hidden = false;
      report(success, false, status);
    } catch (error) {
      report(error.message, true, status);
    } finally {
      busy(false);
    }
  });
  return clear;
}

const copyChecks = [
  bindCopyCheck("candidate", "Checking candidate cells…", "Legacy candidate verified."),
  bindCopyCheck("registration", "Checking source registration…", "Source registration verified."),
  bindCopyCheck("export", "Checking export inventory and file MACs…", "Source export verified."),
  bindCopyCheck("v2-verify", "Checking staged image and receipt…", "Staged image and receipt verified.",
                "verify-staged-v2"),
  bindCopyCheck("install-check", "Checking installation…", "Installation journal verified.", "install-status"),
  bindCopyCheck("publication-check", "Checking publication plan…", "Publication plan is current.",
                "publication-status"),
  bindCopyCheck("destination", "Checking staged registration…", "Destination registration verified."),
];

function clearCopyStatus(prefix) {
  get(`${prefix}-confirmed`).checked = false;
  get(`${prefix}-result`).hidden = true;
  for (const value of get(`${prefix}-result`).querySelectorAll("dd")) value.textContent = "";
  report("", false, `${prefix}-status`);
}

async function runCopyPlan(prefix, action, request) {
  busy(true);
  const status = `${prefix}-status`;
  const progress = { "init-install": "Initializing installation tracking…",
    "abort-install": "Aborting the installation…",
    "complete-install": "Completing the installation…",
    "advance-install-witness": "Advancing the installation witness…",
    "prepare-install": "Preparing the installation…",
    "prepare-publication": "Preparing the publication plan…",
    "advance-v2-witness": "Advancing the V2 allocation witness…",
    "commit-v2": "Committing the V2 allocation…",
    "bind-v2": "Checking the V2 target binding…",
    "status-v2": "Checking the retained V2 preview…",
    "prepare-promotion-v2": "Preparing the promotion intent…",
    "approve-staged-v2": "Approving the staged image…",
    "stage-v2": "Staging the protected V2 image…",
    "preview-v2": "Preparing the signed V2 preview…",
    prepare: "Preparing the signed plan…", commit: "Committing the allocation…",
    advance: "Advancing the witness…", status: "Checking the retained plan…" };
  report(progress[action], false, status);
  try {
    const result = await api(`/api/copy-plan/${action}`, request);
    if (action === "init-install" || action === "prepare-install") {
      get(`${prefix}-catalog`).textContent = result.catalog;
      get(`${prefix}-result`).hidden = false;
      const message = action === "init-install" ? "Installation tracking initialized." : "Installation prepared.";
      report(`${message} Retain the new catalog pin and advance the witness separately.`, false, status);
      return;
    }
    if (action === "complete-install" || action === "abort-install") {
      get(`${prefix}-catalog`).textContent = result.catalog;
      get(`${prefix}-result`).hidden = false;
      const message = action === "abort-install" ? "Installation aborted." : "Installation completed.";
      report(`${message} Retain the new catalog pin and advance the witness separately.`, false, status);
      return;
    }
    if (action === "advance-install-witness") {
      get("copy-install-advance-token").textContent = result.witnessToken;
      get("copy-install-advance-catalog").textContent = result.catalog;
      get("copy-install-advance-result").hidden = false;
      report("Witness current. Retain the token independently before proceeding.", false, status);
      return;
    }
    if (action === "prepare-promotion-v2") {
      get("copy-v2-promotion-prep-digest").textContent = result.intentDigest;
      get("copy-v2-promotion-prep-result").hidden = false;
      report("Promotion intent verified. Retain its digest independently before promotion.", false, status);
      return;
    }
    if (action === "approve-staged-v2") {
      get("copy-v2-approval-digest").textContent = result.receiptDigest;
      get("copy-v2-approval-result").hidden = false;
      report("Image approved. Retain the receipt digest independently for verification.", false, status);
      return;
    }
    if (action === "stage-v2") {
      get("copy-v2-stage-digest").textContent = result.imageDigest;
      get("copy-v2-stage-result").hidden = false;
      report("Staged image verified. Retain its digest independently before approval.", false, status);
      return;
    }
    if (action === "prepare-publication") {
      get("copy-publication-digest").textContent = result.publicationPlanDigest;
      get("copy-publication-request").textContent = result.requestDigest;
    } else {
      showCopyReceipt(prefix, result);
    }
    get(`${prefix}-result`).hidden = false;
    const message = action === "bind-v2" ? "Target binding verified."
      : action === "preview-v2" ? "Signed preview verified. Retain the digest and review the proposed registry."
      : action === "commit-v2" ? "Allocation committed. Review the registry pin and advance the witness separately."
      : action === "advance-v2-witness" ? "Witness current. Retain the new token independently before proceeding."
      : action === "advance" ? "Witness advance verified." : "Copy plan verified.";
    report(message, false, status);
  } catch (error) {
    report(error.message, true, status);
  } finally {
    busy(false);
  }
}

function bindCopyStatus(prefix, action) {
  get(prefix).addEventListener("input", () => clearCopyStatus(prefix));
  get(`${prefix}-form`).addEventListener("submit", event => {
    event.preventDefault();
    const request = { copyPlan: get(prefix).value, confirmedOffline: get(`${prefix}-confirmed`).checked };
    clearCopyStatus(prefix);
    runCopyPlan(prefix, action, request);
  });
}

bindCopyStatus("copy-plan", "status");
bindCopyStatus("copy-v2-status", "status-v2");
bindCopyStatus("copy-v2-bind", "bind-v2");

function bindColumnStep(prefix, operation, complete) {
  const alias = prefix === "release-complete" ? "release" : "export";
  const base = `/api/columnfile/${operation}`;
  const field = name => get(`${prefix}-${name}`);
  const form = get(`column-${prefix}-form`);
  const selection = field("export");
  const publicationAction = field("action");
  const review = get(`load-${prefix}`);
  const status = `${prefix}-status`;
  let approvalId = "";

  function clear() {
    approvalId = "";
    field("confirmed").checked = false;
    field("details").hidden = true;
    for (const value of form.querySelectorAll("dd")) value.textContent = "";
    if (!publicationAction) {
      field("result").hidden = true;
      for (const value of field("result").querySelectorAll("dd")) value.textContent = "";
    }
    report("", false, status);
  }

  selection.addEventListener("input", clear);
  publicationAction?.addEventListener("change", clear);
  review.addEventListener("click", async () => {
    if (!selection.reportValidity()) return;
    clear();
    busy(true);
    report(`Loading ${operation} target…`, false, status);
    try {
      const route = publicationAction ? `${publicationAction.value}-target` :
        complete ? "completion-target" : "preparation-target";
      const target = await api(`${base}-${route}`, { [alias]: selection.value });
      approvalId = target.approvalId;
      field("published").textContent = target.publishedExport;
      if (target.envelope) field("envelope").textContent = target.envelope;
      if (target.admissionJournal) field("journal").textContent = target.admissionJournal;
      if (complete) field("digest").textContent = target.admissionDigest ?? target.releaseDigest;
      if (target.approvalFile) {
        field("approval").textContent = target.approvalFile;
        field("approval-digest").textContent = target.approvalDigest;
        field("witness").textContent = target.witnessTokenFile;
        if (operation === "publication") {
          field("staging").textContent = target.staging;
          field("intent").textContent = target.publicationIntent;
          if (publicationAction) {
            field("location").textContent = target.location;
            field("digest").textContent = target.publicationDigest;
            field("submit").textContent = publicationAction.value === "publish" ? "Publish export" : "Recover publication";
          }
        } else {
          field("publication-row").hidden = !target.publicationDigest;
          field("publication").textContent = target.publicationDigest ?? "";
        }
      }
      field("details").hidden = false;
      report("", false, status);
    } catch (error) {
      report(error.message, true, status);
    } finally {
      busy(false);
      (approvalId ? field("confirmed") : review).focus();
    }
  });

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!approvalId || !field("confirmed").checked) return;
    const request = { [alias]: selection.value, approvalId, confirmedOffline: true };
    if (complete) request.confirmedCompletion = true;
    if (publicationAction) request.confirmedPublication = true;
    const action = publicationAction ? publicationAction.value : complete ? "complete" : "prepare";
    clear();
    busy(true);
    report(publicationAction ? "Verifying publication…" :
      complete ? `Completing ${operation}…` : `Preparing ${operation}…`, false, status);
    try {
      const result = await api(`${base}-${action}`, request);
      if (publicationAction) {
        report(`Publication verified for ${result.publishedExport}.`, false, status);
        return;
      }
      if (complete) {
        field("catalog").textContent = result.catalog;
        field("witness-token").textContent = result.witnessToken;
        report("Completion confirmed. Retain both pins independently.", false, status);
      } else {
        field("digest").textContent = result.publicationDigest ?? result.admissionDigest ?? result.releaseDigest;
        report(`Saved ${result.publicationIntent ?? result.admissionJournal ?? result.envelope} on the host.`, false, status);
      }
      field("result").hidden = false;
    } catch (error) {
      report(error.message, true, status);
    } finally {
      busy(false);
    }
  });

  return {
    reset() {
      form.reset();
      clear();
      selection.replaceChildren();
      get(`column-${prefix}-panel`).hidden = true;
    },
  };
}

const columnSteps = [
  bindColumnStep("publication-prep", "publication", false),
  bindColumnStep("publication-finish", "publication", false),
  bindColumnStep("admission-prep", "admission", false),
  bindColumnStep("admission-complete", "admission", true),
  bindColumnStep("release-prep", "release", false),
  bindColumnStep("release-complete", "release", true),
];
