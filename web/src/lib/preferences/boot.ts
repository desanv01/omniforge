import { PREFERENCE_DEFAULTS, PREFERENCE_PERSISTENCE, PREFERENCE_VALUES } from "./preferences-config";

// Only build-time constants are interpolated. Browser values are validated
// one at a time before hydration, without letting a bad cookie reset its peers.
export function preferenceBootScript() {
  return `
    (function () {
      var root = document.documentElement;
      var defaults = ${JSON.stringify(PREFERENCE_DEFAULTS)};
      var storage = ${JSON.stringify(PREFERENCE_PERSISTENCE)};
      var allowed = ${JSON.stringify(PREFERENCE_VALUES)};
      function read(key) {
        try {
          var mode = storage[key];
          var value = null;
          if (mode === "localStorage") {
            value = window.localStorage.getItem(key);
          } else if (mode === "client-cookie" || mode === "server-cookie") {
            var prefix = key + "=";
            var row = document.cookie.split(/;\\s*/).find(function (entry) {
              return entry.startsWith(prefix);
            });
            if (row) value = decodeURIComponent(row.slice(prefix.length));
          }
          if (allowed[key].includes(value)) return value;
        } catch {}
        return defaults[key];
      }
      Object.keys(defaults).forEach(function (key) {
        root.setAttribute("data-" + key.replace(/_/g, "-"), read(key));
      });
      var mode = root.getAttribute("data-theme-mode");
      var dark = mode === "dark" || (mode === "system" && window.matchMedia &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
      root.classList.toggle("dark", !!dark);
      root.style.colorScheme = dark ? "dark" : "light";
    })();
  `;
}
