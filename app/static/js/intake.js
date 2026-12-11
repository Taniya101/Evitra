// Evidence intake: hash the file in the browser BEFORE it is uploaded.
// The server hashes it again; if the two differ, the upload was damaged or
// altered in transit and is rejected. Nothing here can be trusted on its own —
// it's a second, independent measurement.
(function () {
  const form = document.getElementById("evidence-form");
  if (!form) return;
  const fileInput = form.querySelector("input[type=file]");
  const hidden = form.querySelector("input[name=client_sha256]");
  const out = document.getElementById("browser-hash");
  const state = document.getElementById("hash-state");
  const algo = form.querySelector("select[name=acquisition_algorithm]");
  const acq = form.querySelector("input[name=acquisition_hash]");
  const button = form.querySelector("button[type=submit]");

  function hex(buffer) {
    return Array.from(new Uint8Array(buffer)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function compare() {
    state.className = "badge";
    if (!hidden.value) { state.textContent = "Waiting for file"; return; }
    if (algo.value !== "sha256") {
      state.textContent = "Server will compare " + algo.options[algo.selectedIndex].text;
      return;
    }
    const wanted = acq.value.trim().toLowerCase();
    if (!wanted) { state.textContent = "Enter the acquisition hash"; return; }
    if (wanted === hidden.value) { state.textContent = "Matches acquisition hash"; state.classList.add("badge-ok"); }
    else { state.textContent = "Does NOT match acquisition hash"; state.classList.add("badge-bad"); }
  }

  fileInput.addEventListener("change", async () => {
    hidden.value = "";
    button.disabled = true;
    const file = fileInput.files[0];
    if (!file) { out.textContent = "—"; compare(); return; }
    if (!window.crypto || !window.crypto.subtle) {
      out.textContent = "This browser can't hash files (HTTPS is required).";
      return;
    }
    out.textContent = "Hashing " + file.name + " …";
    try {
      const digest = await window.crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      hidden.value = hex(digest);
      out.textContent = hidden.value;
      button.disabled = false;
    } catch (e) {
      out.textContent = "Could not hash the file in the browser.";
    }
    compare();
  });

  algo.addEventListener("change", compare);
  acq.addEventListener("input", compare);
  form.addEventListener("submit", () => { button.disabled = true; button.textContent = "Uploading and verifying…"; });
  button.disabled = true;
})();
