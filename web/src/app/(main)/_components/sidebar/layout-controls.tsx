"use client";

import { useEffect, useId, useState } from "react";

import { Settings } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { availableFonts, describeFont, type FontKey, fontAvailability, fontOptions } from "@/lib/preferences/fonts";
import {
  CONTENT_LAYOUT_OPTIONS,
  NAVBAR_STYLE_OPTIONS,
  SIDEBAR_COLLAPSIBLE_OPTIONS,
  SIDEBAR_VARIANT_OPTIONS,
} from "@/lib/preferences/layout";
import {
  applyContentLayout,
  applyDensity,
  applyFont,
  applyNavbarStyle,
  applySidebarCollapsible,
  applySidebarVariant,
} from "@/lib/preferences/layout-utils";
import { PREFERENCE_DEFAULTS, type PreferenceKey, type PreferenceValueMap } from "@/lib/preferences/preferences-config";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { THEME_MODE_OPTIONS, THEME_PRESET_OPTIONS, type ThemePreset } from "@/lib/preferences/theme";
import { applyThemePreset } from "@/lib/preferences/theme-utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

function Choices<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: readonly { label: string; value: T }[];
  value: T;
  onChange: (next: T) => void;
}) {
  const id = useId();
  return (
    <div className="space-y-1">
      <p id={id} className="font-medium">
        {label}
      </p>
      <ToggleGroup
        aria-labelledby={id}
        type="single"
        variant="outline"
        spacing={0}
        className="w-full"
        value={value}
        onValueChange={(next) => {
          const choice = options.find((item) => item.value === next);
          if (choice) onChange(choice.value);
        }}
      >
        {options.map((item) => (
          <ToggleGroupItem
            key={item.value}
            value={item.value}
            className="h-auto min-h-9 pointer-coarse:min-h-11 min-w-0 flex-1 whitespace-normal py-1 text-[0.8125rem] leading-snug data-[state=on]:font-semibold data-[state=on]:underline data-[state=on]:underline-offset-4"
          >
            {item.label}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
    </div>
  );
}

function FontStatus({ font, id }: { font: FontKey; id: string }) {
  const [message, setMessage] = useState("");
  useEffect(() => {
    let active = true;
    setMessage("");
    void describeFont(font).then((text) => {
      if (active) setMessage(text);
    });
    return () => {
      active = false;
    };
  }, [font]);
  return (
    <p role="status" id={id} className="text-xs leading-normal">
      {message || "Checking this font…"}
    </p>
  );
}

export function LayoutControls() {
  const prefs = usePreferencesStore((state) => state);
  const id = useId();
  const [unsaved, setUnsaved] = useState<PreferenceKey[]>([]);
  const [available, setAvailable] = useState<FontKey[]>();
  const [filter, setFilter] = useState(false);
  const [restored, setRestored] = useState(false);
  const actions: { [K in PreferenceKey]: (value: PreferenceValueMap[K]) => void } = {
    theme_mode: prefs.setThemeMode,
    theme_preset: (value) => {
      applyThemePreset(value);
      prefs.setThemePreset(value);
    },
    font: (value) => {
      applyFont(value);
      prefs.setFont(value);
    },
    density: (value) => {
      applyDensity(value);
      prefs.setDensity(value);
    },
    content_layout: (value) => {
      applyContentLayout(value);
      prefs.setContentLayout(value);
    },
    navbar_style: (value) => {
      applyNavbarStyle(value);
      prefs.setNavbarStyle(value);
    },
    sidebar_variant: (value) => {
      applySidebarVariant(value);
      prefs.setSidebarVariant(value);
    },
    sidebar_collapsible: (value) => {
      applySidebarCollapsible(value);
      prefs.setSidebarCollapsible(value);
    },
  };
  function change<K extends PreferenceKey>(key: K, value: PreferenceValueMap[K]) {
    actions[key](value);
    const saved = persistPreference(key, value);
    setRestored(false);
    setUnsaved((previous) => {
      const others = previous.filter((item) => item !== key);
      return saved ? others : [...others, key];
    });
  }
  function restore() {
    for (const key of Object.keys(PREFERENCE_DEFAULTS) as PreferenceKey[]) change(key, PREFERENCE_DEFAULTS[key]);
    setRestored(true);
  }

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button size="icon" aria-label="Appearance settings" title="Appearance settings">
          <Settings aria-hidden />
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        aria-labelledby={`${id}-title`}
        collisionPadding={8}
        className="appearance-settings max-h-[var(--radix-popover-content-available-height)] w-80 max-w-[calc(100vw-1rem)] gap-4 overflow-y-auto overscroll-contain p-4"
      >
        <div className="space-y-1">
          <h2 id={`${id}-title`} className="font-semibold text-base">
            Appearance settings
          </h2>
          <p className="text-xs leading-normal">Applies in this browser across cases.</p>
        </div>
        <Choices
          label="Theme mode"
          options={THEME_MODE_OPTIONS}
          value={prefs.themeMode}
          onChange={(value) => change("theme_mode", value)}
        />
        <div className="space-y-1">
          <Label htmlFor={`${id}-preset`}>Theme preset</Label>
          <Select value={prefs.themePreset} onValueChange={(value: ThemePreset) => change("theme_preset", value)}>
            <SelectTrigger id={`${id}-preset`} className="min-h-9 pointer-coarse:min-h-11 w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="appearance-options" position="popper" collisionPadding={8}>
              <SelectGroup>
                {THEME_PRESET_OPTIONS.map((preset) => (
                  <SelectItem key={preset.value} value={preset.value}>
                    <span
                      aria-hidden
                      className="size-2.5 rounded-full"
                      style={{ backgroundColor: preset.primary[prefs.resolvedThemeMode] }}
                    />
                    {preset.label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
        <Choices
          label="Density"
          options={
            [
              { label: "Comfortable", value: "comfortable" },
              { label: "Compact", value: "compact" },
            ] as const
          }
          value={prefs.density}
          onChange={(value) => change("density", value)}
        />
        <div className="space-y-1">
          <Label htmlFor={`${id}-font`}>Font</Label>
          <Select value={prefs.font} onValueChange={(value: FontKey) => change("font", value)}>
            <SelectTrigger
              id={`${id}-font`}
              aria-describedby={`${id}-font-status`}
              className="min-h-9 pointer-coarse:min-h-11 w-full"
            >
              <SelectValue>{fontOptions.find((item) => item.key === prefs.font)?.label}</SelectValue>
            </SelectTrigger>
            <SelectContent className="appearance-options" position="popper" collisionPadding={8}>
              <SelectGroup>
                {fontOptions
                  .filter((font) => !filter || available?.includes(font.key))
                  .map((font) => (
                    <SelectItem key={font.key} value={font.key} textValue={font.label} className="whitespace-normal">
                      {font.label}
                      <span className="block text-muted-foreground text-xs">
                        {available?.includes(font.key) && fontAvailability(font.key) !== "Bundled"
                          ? "On this device"
                          : fontAvailability(font.key)}
                      </span>
                    </SelectItem>
                  ))}
              </SelectGroup>
            </SelectContent>
          </Select>
          <label className="flex min-h-9 items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={filter}
              onChange={(event) => {
                setFilter(event.currentTarget.checked);
                if (event.currentTarget.checked && !available) void availableFonts().then(setAvailable);
              }}
            />
            {filter && !available ? "Checking local fonts…" : "Show fonts available here only"}
          </label>
          <p className="rounded border px-2 py-1 font-sans">OmniForge · Aa 0123</p>
          <FontStatus id={`${id}-font-status`} font={prefs.font} />
        </div>
        <Choices
          label="Page layout"
          options={CONTENT_LAYOUT_OPTIONS}
          value={prefs.contentLayout}
          onChange={(value) => change("content_layout", value)}
        />
        <Choices
          label="Header"
          options={NAVBAR_STYLE_OPTIONS}
          value={prefs.navbarStyle}
          onChange={(value) => change("navbar_style", value)}
        />
        <Choices
          label="Sidebar style"
          options={SIDEBAR_VARIANT_OPTIONS}
          value={prefs.sidebarVariant}
          onChange={(value) => change("sidebar_variant", value)}
        />
        <Choices
          label="Sidebar collapse"
          options={SIDEBAR_COLLAPSIBLE_OPTIONS}
          value={prefs.sidebarCollapsible}
          onChange={(value) => change("sidebar_collapsible", value)}
        />
        <Button type="button" variant="outline" className="w-full" onClick={restore}>
          Restore Defaults
        </Button>
        {unsaved.length > 0 && (
          <p role="alert">Some changes apply only to this page. Allow browser cookies to save them.</p>
        )}
        {unsaved.length === 0 && restored && <p role="status">Appearance defaults restored.</p>}
      </PopoverContent>
    </Popover>
  );
}
