/**
 * Jnator — Background Service Worker
 * 
 * Handles extension lifecycle and message routing.
 * Fetch relay removed — Edit & Resend now runs in page context
 * for proper cookie/session handling.
 */

chrome.runtime.onInstalled.addListener((details) => {
  if (details.reason === "install") {
    console.log("[Jnator] Extension installed");
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "ping") {
    sendResponse({ status: "ok", version: chrome.runtime.getManifest().version });
  }
  return true;
});
