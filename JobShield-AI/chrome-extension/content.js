// DOM Extraction script executed in the user's active authenticated tab.
(() => {
  const EMAIL_REGEX = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;

  function extractCleanText() {
    const clone = document.body ? document.body.cloneNode(true) : null;
    if (!clone) return "";

    const noiseSelectors = [
      "nav",
      "footer",
      "script",
      "style",
      "noscript",
      "svg",
      "[role='navigation']",
      "[aria-hidden='true']"
    ];
    clone.querySelectorAll(noiseSelectors.join(",")).forEach((el) => el.remove());

    const raw = (clone.innerText || clone.textContent || "").replace(/\s+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
    return raw.slice(0, 12000);
  }

  function extractEmails(text) {
    const found = new Set();
    document.querySelectorAll("a[href^='mailto:']").forEach((a) => {
      const href = a.getAttribute("href") || "";
      const addr = href.replace(/^mailto:/i, "").split("?")[0].trim();
      if (addr) found.add(addr);
    });
    const matches = (text || "").match(EMAIL_REGEX) || [];
    matches.forEach((m) => found.add(m));
    return Array.from(found).slice(0, 15);
  }

  const text = extractCleanText();
  const emails = extractEmails(text);

  return {
    url: window.location.href,
    title: document.title || "Untitled Job Posting",
    text,
    emails
  };
})();
