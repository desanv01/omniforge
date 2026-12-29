// This is the complete list of user-selectable families. Check only the chosen face
// unless the user explicitly filters this list. Never enumerate or fetch fonts.
const names = {
  geist: "Geist",
  inter: "Inter",
  notoSans: "Noto Sans",
  nunitoSans: "Nunito Sans",
  figtree: "Figtree",
  roboto: "Roboto",
  raleway: "Raleway",
  dmSans: "DM Sans",
  publicSans: "Public Sans",
  outfit: "Outfit",
  geistMono: "Geist Mono",
  geistPixelSquare: "Geist Pixel Square",
  jetBrainsMono: "JetBrains Mono",
  notoSerif: "Noto Serif",
  robotoSlab: "Roboto Slab",
  merriweather: "Merriweather",
  lora: "Lora",
  playfairDisplay: "Playfair Display",
} as const;

export type FontKey = keyof typeof names;
export const FONT_VALUES = Object.keys(names) as FontKey[];
export const fontOptions = FONT_VALUES.map((key) => ({ key, label: names[key] }));

function fontSource(key: FontKey) {
  let bundled: "geistMono" | "geistPixelSquare" | "geist" = "geist";
  if (key === "geistMono" || key === "jetBrainsMono") bundled = "geistMono";
  if (key === "geistPixelSquare") bundled = "geistPixelSquare";
  const variable = {
    geist: "--font-geist",
    geistMono: "--font-geist-mono",
    geistPixelSquare: "--font-geist-pixel-square",
  }[bundled];
  return { bundled, variable, local: bundled === key ? undefined : `OmniForge ${names[key]}` } as const;
}

// Local aliases allow FontFaceSet.load to distinguish an installed face from
// the automatic fallback. Only build-time constants enter this stylesheet.
export const fontStyles = fontOptions
  .map(({ key, label }) => {
    const { local, variable } = fontSource(key);
    const alias = local
      ? `@font-face{font-family:"${local}";src:local("${label}"),local("${label} Regular"),local("${label.replaceAll(" ", "")}-Regular");font-display:swap}`
      : "";
    const family = local ? `"${local}",` : "";
    return `${alias}html[data-font="${key}"] body{--font-sans:${family}var(${variable},system-ui)}`;
  })
  .join("\n");

export function fontAvailability(key: FontKey) {
  const { local, bundled } = fontSource(key);
  return local ? `Device · fallback ${names[bundled]}` : "Bundled";
}

// Only probe this fixed set of aliases on an explicit request, without persisting the result.
export async function availableFonts() {
  const available = await Promise.all(
    FONT_VALUES.map(async (key) => {
      const { local } = fontSource(key);
      if (!local) return key;
      try {
        const faces = await document.fonts.load(`16px "${local}"`, "OmniForge");
        return faces.some((face) => face.status === "loaded") ? key : null;
      } catch {
        return null;
      }
    }),
  );
  return available.filter((key) => key !== null);
}

export async function describeFont(key: FontKey) {
  const { local, variable, bundled } = fontSource(key);
  const label = names[key];
  if (!document.fonts?.load) return `This browser cannot verify ${label}. A fallback may be in use.`;
  async function loaded(family: string) {
    try {
      const faces = await document.fonts.load(`16px ${family}`, "OmniForge");
      return faces.some((face) => face.status === "loaded");
    } catch {
      return false;
    }
  }
  if (local && (await loaded(`"${local}"`))) return `${label} loaded from this device.`;
  const family = getComputedStyle(document.body).getPropertyValue(variable).split(",")[0].trim();
  if (family && (await loaded(family))) {
    return local ? `${label} is unavailable. Using bundled ${names[bundled]}.` : `${label} loaded from the app.`;
  }
  return `${label} is unavailable. Using the browser’s fallback font.`;
}
