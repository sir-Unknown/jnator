// Creates the "Jnator" tab inside Chrome DevTools
chrome.devtools.panels.create(
  "Jnator",
  "",
  "panel.html",
  (panel) => {
    console.log("[Jnator] Panel created");
  }
);
