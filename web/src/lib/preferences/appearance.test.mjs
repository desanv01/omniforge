import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";

// Resolve the same extensionless TS imports as the web build in this test process.
const hooks = registerHooks({
  resolve(name, context, next) {
    if (name.startsWith(".") && !name.endsWith(".ts")) return next(`${name}.ts`, context);
    return next(name, context);
  },
});
const { preferenceBootScript } = await import("./boot.ts");
const { PREFERENCE_DEFAULTS, PREFERENCE_VALUES } = await import("./preferences-config.ts");
const { persistPreference } = await import("./preferences-storage.ts");
const { availableFonts, describeFont, fontOptions, fontStyles } = await import("./fonts.ts");
const { applyThemeMode, subscribeToSystemTheme } = await import("./theme-utils.ts");
hooks.deregister();

function install(t, values) {
  for (const [name, value] of Object.entries(values)) {
    const prior = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, value });
    t.after(() => {
      if (prior) Object.defineProperty(globalThis, name, prior);
      else delete globalThis[name];
    });
  }
}

function boot(cookie, matches = false) {
  const attrs = {};
  const documentElement = {
    setAttribute(key, value) {
      attrs[key] = value;
    },
    getAttribute(key) {
      return attrs[key];
    },
    classList: {
      toggle(key, value) {
        attrs[key] = value;
      },
    },
    style: {},
  };
  runInNewContext(preferenceBootScript(), {
    document: { cookie, documentElement },
    window: { matchMedia: () => ({ matches }) },
  });
  assert.equal(attrs.dark, documentElement.style.colorScheme === "dark");
  return attrs;
}

test("all eight settings survive a fresh boot and defaults replace each saved value", (t) => {
  const jar = new Map();
  const document = {
    get cookie() {
      return Array.from(jar, ([key, value]) => `${key}=${value}`).join("; ");
    },
    set cookie(input) {
      const [key, value] = input.split(";")[0].split("=");
      assert.match(input, /; expires=.+; path=\/$/);
      jar.set(key, value);
    },
  };
  install(t, { document });
  assert.deepEqual(
    Object.values(PREFERENCE_VALUES).map((items) => items.length),
    [3, 4, 18, 2, 2, 2, 3, 2],
  );
  for (const [key, values] of Object.entries(PREFERENCE_VALUES)) {
    for (const value of values) {
      assert.equal(persistPreference(key, value), true);
      assert.equal(boot(document.cookie)[`data-${key.replaceAll("_", "-")}`], value);
    }
  }
  assert.equal(persistPreference("font", "other; case=changed"), false);
  assert.equal(jar.size, 8);
  for (const [key, value] of Object.entries(PREFERENCE_DEFAULTS)) assert.equal(persistPreference(key, value), true);
  assert.deepEqual(boot(document.cookie), boot(""));
});

test("invalid cookies are isolated and blocked persistence is reported", (t) => {
  install(t, {
    document: {
      set cookie(_) {
        throw new Error("blocked");
      },
    },
  });
  assert.equal(persistPreference("density", "compact"), false);
  const attrs = boot("font=%ZZ; theme_preset=unknown; density=compact; navbar_style=scroll; sidebar_variant=hidden");
  assert.equal(attrs["data-font"], "geist");
  assert.equal(attrs["data-theme-preset"], "default");
  assert.equal(attrs["data-sidebar-variant"], "floating");
  assert.equal(attrs["data-density"], "compact");
  assert.equal(attrs["data-navbar-style"], "scroll");
});

test("fixed light and dark ignore the system while system follows changes and unsubscribes", (t) => {
  for (const dark of [true, false]) {
    assert.equal(boot("theme_mode=system", dark).dark, dark);
    assert.equal(boot("theme_mode=light", dark).dark, false);
    assert.equal(boot("theme_mode=dark", dark).dark, true);
  }
  const media = Object.assign(new EventTarget(), { matches: false });
  const root = {
    style: {},
    setAttribute: t.mock.fn(),
    classList: { add: t.mock.fn(), remove: t.mock.fn(), toggle: t.mock.fn() },
  };
  install(t, {
    document: { documentElement: root },
    window: { matchMedia: () => media },
    requestAnimationFrame: (callback) => callback(),
  });
  const stop = subscribeToSystemTheme(() => applyThemeMode("system"));
  media.matches = true;
  media.dispatchEvent(Object.assign(new Event("change"), { matches: true }));
  assert.equal(root.style.colorScheme, "dark");
  assert.deepEqual(root.classList.toggle.mock.calls[0].arguments, ["dark", true]);
  assert.deepEqual(root.setAttribute.mock.calls[0].arguments, ["data-theme-mode", "system"]);
  stop();
  media.matches = false;
  media.dispatchEvent(Object.assign(new Event("change"), { matches: false }));
  assert.equal(root.style.colorScheme, "dark");
});

test("all font choices report a verified local face, a bundled face or an explicit fallback", async (t) => {
  let local = true;
  const fonts = {
    async load(value) {
      if (!local && value.includes("OmniForge")) throw new Error("missing local face");
      return [{ status: "loaded" }];
    },
  };
  install(t, {
    document: { fonts, body: {} },
    getComputedStyle: () => ({ getPropertyValue: () => '"Bundled font", sans-serif' }),
  });
  assert.doesNotMatch(fontStyles, /url\(|@import/i);
  assert.equal(fontOptions.length, 18);
  assert.deepEqual(
    await availableFonts(),
    fontOptions.map(({ key }) => key),
  );
  local = false;
  assert.deepEqual(await availableFonts(), ["geist", "geistMono", "geistPixelSquare"]);
  for (const { key, label } of fontOptions) {
    assert.ok(fontStyles.includes(`html[data-font="${key}"] body`));
    const bundled = key.startsWith("geist");
    local = true;
    assert.equal(await describeFont(key), `${label} loaded from ${bundled ? "the app" : "this device"}.`);
    if (!bundled) {
      assert.ok(fontStyles.includes(`local("${label}")`));
      local = false;
      const face = key === "jetBrainsMono" ? "Geist Mono" : "Geist";
      assert.equal(await describeFont(key), `${label} is unavailable. Using bundled ${face}.`);
    }
  }
  fonts.load = async () => [];
  assert.match(await describeFont("geist"), /browser’s fallback/);
  delete fonts.load;
  assert.match(await describeFont("geist"), /cannot verify/);
});
