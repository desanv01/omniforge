import { preferenceBootScript } from "@/lib/preferences/boot";

export function ThemeBootScript() {
  /* biome-ignore lint/security/noDangerouslySetInnerHtml: required for pre-hydration boot script */
  return <script dangerouslySetInnerHTML={{ __html: preferenceBootScript() }} />;
}
