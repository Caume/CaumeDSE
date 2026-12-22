"use strict";

const get = (id) => document.getElementById(id);
const runForm = get("dry-run");
const unlockForm = get("unlock");
const lock = get("lock");
const selectors = ["database", "sourceKey", "targetKey", "profile"];
const counts = ["dataRows", "metaRows", "protectedValueRows"];
let token = "";

function report(message = "", error = false) {
  const status = get("status");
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
  get("result").hidden = true;
  counts.forEach((id) => { get(id).textContent = ""; });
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
    get("config-panel").hidden = false;
    lock.hidden = false;
    get("database").focus();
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
  get("run-fields").disabled = true;
  lock.disabled = true;
  clearResult();
  report("Running verification…");
  try {
    const result = await api("/api/columnfile/dry-run", request);
    counts.forEach((id) => { get(id).textContent = result[id]; });
    get("result").hidden = false;
    report("Dry run verified. Source unchanged.");
  } catch (error) {
    report(error.message, true);
  } finally {
    get("confirmed").checked = false;
    get("run-fields").disabled = false;
    lock.disabled = false;
    get("confirmed").focus();
  }
});
