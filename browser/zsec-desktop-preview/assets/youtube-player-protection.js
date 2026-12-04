(() => {
  "use strict";

  const host = location.hostname.toLowerCase();
  if (window.top !== window || !(
    host === "youtube.com" || host.endsWith(".youtube.com") ||
    host === "youtube-nocookie.com" || host.endsWith(".youtube-nocookie.com")
  )) return;
  if (globalThis.__zsecYoutubeProtection?.version === 2) return;

  const AD_KEYS = ["adPlacements", "adSlots", "playerAds"];
  const AD_MARKER = /"(?:adPlacements|playerAds|adSlots)"\s*:/;
  const status = {
    version: 2,
    loaded: true,
    sanitizedPayloads: 0,
    removedFields: 0,
    hiddenContainers: 0,
    skipControlsUsed: 0
  };
  Object.defineProperty(globalThis, "__zsecYoutubeProtection", {
    configurable: false,
    enumerable: false,
    writable: false,
    value: status
  });

  function pruneAdvertising(root) {
    if (!root || typeof root !== "object") return root;
    let removed = 0;
    // Only the player-response entry point supplies this object.
    for (const key of AD_KEYS) {
      if (Object.prototype.hasOwnProperty.call(root, key) && Reflect.deleteProperty(root, key))
        removed += 1;
    }
    if (removed > 0) {
      status.sanitizedPayloads += 1;
      status.removedFields += removed;
    }
    return root;
  }

  const nativeParse = JSON.parse.bind(JSON);
  function protectInitialObject(name) {
    const existing = Object.getOwnPropertyDescriptor(globalThis, name);
    if (existing && existing.configurable === false) {
      if ("value" in existing) pruneAdvertising(existing.value);
      return;
    }
    let stored = existing && "value" in existing ? pruneAdvertising(existing.value) : undefined;
    try {
      Object.defineProperty(globalThis, name, {
        configurable: true,
        enumerable: existing?.enumerable === true,
        get() {
          return existing?.get ? pruneAdvertising(existing.get.call(globalThis)) : stored;
        },
        set(value) {
          const cleaned = pruneAdvertising(value);
          if (existing?.set) existing.set.call(globalThis, cleaned);
          else stored = cleaned;
        }
      });
    } catch {
      // Player fetch filtering remains available if the page locks this property.
    }
  }

  protectInitialObject("ytInitialPlayerResponse");

  function isPlayerDataUrl(candidate) {
    try {
      const url = new URL(String(candidate), location.href);
      return (url.hostname === "youtube.com" || url.hostname.endsWith(".youtube.com")) &&
        (url.pathname === "/youtubei/v1/player" || url.pathname === "/get_video_info");
    } catch {
      return false;
    }
  }

  if (typeof globalThis.fetch === "function" && typeof Response === "function") {
    const nativeFetch = globalThis.fetch.bind(globalThis);
    const nativeJson = Response.prototype.json;
    const nativeText = Response.prototype.text;
    globalThis.fetch = async function zsecFetch(input, init) {
      const response = await nativeFetch(input, init);
      const candidate = typeof input === "string" || input instanceof URL ? input : input?.url;
      if (!isPlayerDataUrl(candidate)) return response;
      try {
        Object.defineProperty(response, "json", {
          configurable: true,
          value: async function zsecResponseJson() {
            return pruneAdvertising(await nativeJson.call(response));
          }
        });
        Object.defineProperty(response, "text", {
          configurable: true,
          value: async function zsecResponseText() {
            const text = await nativeText.call(response);
            if (text.length > 16 * 1024 * 1024 || !AD_MARKER.test(text)) return text;
            try {
              const previous = status.removedFields;
              const data = pruneAdvertising(nativeParse(text));
              return status.removedFields === previous ? text : JSON.stringify(data);
            } catch {
              return text;
            }
          }
        });
      } catch {
        // Keep the original response intact if this runtime does not allow own methods.
      }
      return response;
    };
  }

  const HIDE_SELECTORS = [
    "#masthead-ad",
    "#player-ads",
    ".video-ads",
    ".ytp-ad-module",
    ".ytp-ad-overlay-container",
    ".ytp-ad-player-overlay",
    "ytd-ad-slot-renderer",
    "ytd-action-companion-ad-renderer",
    "ytd-display-ad-renderer",
    "ytd-in-feed-ad-layout-renderer",
    "ytd-promoted-video-renderer",
    "ytd-promoted-sparkles-web-renderer",
    "ytd-search-pyv-renderer"
  ];
  const SKIP_SELECTORS = [
    ".ytp-ad-skip-button-modern",
    ".ytp-ad-skip-button",
    ".ytp-ad-skip-button-slot button",
    ".ytp-skip-ad-button",
    ".ytp-ad-overlay-close-button"
  ];
  let scheduled = false;
  let disposed = false;
  let lastSkipControl = null;

  function cleanPage() {
    scheduled = false;
    if (disposed) return;
    for (const selector of HIDE_SELECTORS) {
      for (const element of document.querySelectorAll(selector)) {
        if (!(element instanceof HTMLElement) || element.dataset.zsecAdHidden === "true") continue;
        element.dataset.zsecAdHidden = "true";
        element.style.setProperty("display", "none", "important");
        element.setAttribute("aria-hidden", "true");
        status.hiddenContainers += 1;
      }
    }
    let visible = null;
    selectors: for (const selector of SKIP_SELECTORS) {
      const candidates = document.querySelectorAll(selector);
      for (let index = 0; index < Math.min(candidates.length, 32); index += 1) {
        const button = candidates[index];
        if (!(button instanceof HTMLElement) || button.offsetParent === null) continue;
        if (button.disabled === true || button.getAttribute("aria-disabled") === "true") continue;
        visible = button;
        if (button !== lastSkipControl) {
          button.click();
          status.skipControlsUsed += 1;
        }
        break selectors;
      }
    }
    lastSkipControl = visible;
  }

  function scheduleCleanup() {
    if (scheduled || disposed) return;
    scheduled = true;
    requestAnimationFrame(cleanPage);
  }

  const observer = new MutationObserver(scheduleCleanup);
  function startCleanup() {
    if (disposed || !document.documentElement) return;
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["class", "style", "hidden", "disabled", "aria-disabled"]
    });
    scheduleCleanup();
  }
  if (document.documentElement) startCleanup();
  else document.addEventListener("DOMContentLoaded", startCleanup, { once: true });
  document.addEventListener("yt-navigate-finish", scheduleCleanup, { passive: true });
  window.addEventListener("pagehide", () => {
    disposed = true;
    lastSkipControl = null;
    observer.disconnect();
  });
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return;
    disposed = false;
    startCleanup();
  });
})();
