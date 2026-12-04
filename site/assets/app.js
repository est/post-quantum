/* Progressive enhancement only. The page is fully readable without JS. */
(() => {
  const nodes = document.querySelectorAll("time[datetime]");
  for (const node of nodes) {
    const iso = node.getAttribute("datetime");
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) continue;

    const utc = node.textContent.trim();
    try {
      node.textContent = new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
        timeZoneName: "short"
      }).format(date);
      node.setAttribute("title", `UTC: ${utc}`);
    } catch {
      // Keep the server-rendered UTC string if Intl fails.
    }
  }

  document.documentElement.classList.add("js");
})();
