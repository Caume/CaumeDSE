"use strict";

const get = (id) => document.getElementById(id);
const runForm = get("dry-run");
const unlockForm = get("unlock");
const commitForm = get("commit");
const checkpointForm = get("checkpoint-form");
const storageForm = get("storage-form");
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

function report(message = "", error = false, region = "status") {
  const status = get(region);
  status.textContent = message;
  status.dataset.error = String(error);
}

async function api(path, body) {
  const headers = { Authorization: `Bearer ${token}` };
  const options = { headers, credentials: "omit", redirect: "error", mode: "same-origin" };
  if (body) {
    headers["Content-Type"] = "application/json";
    options.method = "POST";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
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
  commitForm.querySelector("button").disabled = value;
  checkpointForm.querySelector("button").disabled = value;
  lock.disabled = value;
}

async function checkCheckpoint(id) {
  const status = get("checkpoint-status");
  status.textContent = "Checking checkpoint…";
  try {
    const { checkpointState } = await api(`/api/columnfile/checkpoints/${encodeURIComponent(id)}`);
    status.textContent = {
      "not-started": "No checkpoint has been created for this ID.",
      running: "Checkpoint staging is in progress.",
      incomplete: "Checkpoint incomplete. Preserve the files and inspect them on the host before retrying.",
      verified: `Verified. On the host, find the staged files in checkpoint-${id}/files/.`,
    }[checkpointState];
  } catch (error) {
    status.textContent = error.message;
  }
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
    get("checkpoint-panel").hidden = false;
    const exports = catalog.storageExports ?? [];
    populate("storageExport", exports, "Select a storage export");
    populate("storageSourceKey", catalog.keys, "Select the current key");
    populate("storageTargetKey", catalog.keys, "Select the intended key");
    populate("storageSourceProfile", catalog.profiles, "Select the current profile");
    populate("storageTargetProfile", catalog.profiles, "Select the intended profile");
    get("storage-panel").hidden = exports.length === 0;
    lock.hidden = false;
    get(catalog.databases.length ? "database" : "storageExport").focus();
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
  storageForm.reset();
  Object.values(storageControls).forEach((id) => get(id).replaceChildren());
  get("storage-result").hidden = true;
  get("storage-profiles").replaceChildren();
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
    get("checkpoint-id").value = approvedCheckpoint;
    get("checkpoint-status").textContent = "Save the checkpoint ID before staging. You can use it to check the result after reconnecting.";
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

commitForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!approvedCheckpoint) return;
  const checkpointId = approvedCheckpoint;
  approvedCheckpoint = "";
  busy(true);
  commitForm.hidden = true;
  commitForm.reset();
  report("Staging checkpoint…");
  try {
    await api("/api/columnfile/commit", { checkpointId, confirmedCommit: true });
    report("Checkpoint staged and verified. Source unchanged.");
  } catch (error) {
    report(error.message, true);
  } finally {
    get("checkpoint-id").value = checkpointId;
    await checkCheckpoint(checkpointId);
    busy(false);
    get("checkpoint-id").focus();
  }
});

checkpointForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  busy(true);
  try {
    await checkCheckpoint(get("checkpoint-id").value);
  } finally {
    busy(false);
  }
});

storageForm.addEventListener("input", (event) => {
  if (event.target.id !== "storage-confirmed") get("storage-confirmed").checked = false;
  get("storage-result").hidden = true;
  report("", false, "storage-status");
});

storageForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const request = Object.fromEntries(Object.entries(storageControls).map(([field, id]) => [field, get(id).value]));
  request.confirmedOffline = get("storage-confirmed").checked;
  busy(true);
  get("storage-result").hidden = true;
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
    get("storage-result").hidden = false;
    report("Storage dry run verified. Source unchanged.", false, "storage-status");
  } catch (error) {
    report(error.message, true, "storage-status");
  } finally {
    get("storage-confirmed").checked = false;
    busy(false);
    get("storage-confirmed").focus();
  }
});
