// Live UTC clock in the status bar. Forensic timestamps are always UTC.
(function () {
  const el = document.getElementById("utc-clock");
  if (!el) return;
  const pad = (n) => String(n).padStart(2, "0");
  function tick() {
    const d = new Date();
    el.textContent =
      `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
      `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
  }
  tick();
  setInterval(tick, 1000);
})();
