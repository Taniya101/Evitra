// Shell behaviour. No inline scripts anywhere: the CSP only allows files like this one.
(function () {
  // Live UTC clock in the status bar. Forensic timestamps are always UTC.
  const clock = document.getElementById("utc-clock");
  if (clock) {
    const pad = (n) => String(n).padStart(2, "0");
    const tick = () => {
      const d = new Date();
      clock.textContent =
        `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
        `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
    };
    tick();
    setInterval(tick, 1000);
  }

  // Pending state: the clicked button shows progress and a second click does nothing,
  // so a slow tool run or upload can't be submitted twice.
  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (form.dataset.submitted === "1") { event.preventDefault(); return; }
    form.dataset.submitted = "1";
    const button = event.submitter || form.querySelector("button[type=submit]");
    if (!button) return;
    const label = form.dataset.pending || button.dataset.pending || "Working…";
    // Disable after the browser has captured the submitter's value.
    setTimeout(() => {
      button.disabled = true;
      button.classList.add("is-pending");
      button.setAttribute("aria-busy", "true");
      button.dataset.label = button.textContent;
      button.textContent = label;
    }, 0);
  });

  // Coming back with the browser's Back button restores the page from cache: reset pending forms.
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("form[data-submitted='1']").forEach((form) => {
      delete form.dataset.submitted;
      form.querySelectorAll("button.is-pending").forEach((b) => {
        b.disabled = false; b.classList.remove("is-pending"); b.removeAttribute("aria-busy");
        if (b.dataset.label) b.textContent = b.dataset.label;
      });
    });
  });

  // Dismissible messages.
  document.querySelectorAll(".flash").forEach((flash) => {
    const close = document.createElement("button");
    close.type = "button";
    close.className = "flash-close";
    close.setAttribute("aria-label", "Dismiss message");
    close.textContent = "×";
    close.addEventListener("click", () => flash.remove());
    flash.appendChild(close);
  });
})();
