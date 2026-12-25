export type AnimationType = "starfield" | "aurora" | "particles" | "rain" | "waves" | "none";

export type InterfaceFont =
  | "IBM Plex Sans" | "Inter" | "Manrope" | "Poppins" | "Space Grotesk" | "Outfit"
  | "Sora" | "Plus Jakarta Sans" | "DM Sans" | "Figtree"
  | "system-ui" | "serif";

export type MonoFont =
  | "JetBrains Mono" | "Fira Code" | "IBM Plex Mono"
  | "Roboto Mono" | "Source Code Pro" | "monospace";

export interface ThemeSettings {
  themeId: string;
  primaryHue: number;
  accentHue: number;
  saturation: number;
  bgLightness: number;
  interfaceFont: InterfaceFont;
  monoFont: MonoFont;
  textSize: number;
  animation: AnimationType;
}

export interface ThemePreset {
  id: string;
  name: string;
  primaryHue: number;
  accentHue: number;
  saturation: number;
  bgLightness: number;
}

export const THEME_PRESETS: ThemePreset[] = [
  { id: "ammeter", name: "Ammeter", primaryHue: 68, accentHue: 155, saturation: 85, bgLightness: 11 },
  { id: "ocean",               name: "Ocean",               primaryHue: 200, accentHue: 183, saturation: 100, bgLightness: 12 },
  { id: "sunset",              name: "Sunset",              primaryHue: 25,  accentHue: 345, saturation: 100, bgLightness: 10 },
  { id: "void",                name: "Void",                primaryHue: 280, accentHue: 260, saturation: 100, bgLightness: 8  },
  { id: "emerald",             name: "Emerald",             primaryHue: 145, accentHue: 160, saturation: 100, bgLightness: 10 },
  { id: "cherry",              name: "Cherry",              primaryHue: 5,   accentHue: 330, saturation: 100, bgLightness: 10 },
  { id: "gold",                name: "Gold",                primaryHue: 50,  accentHue: 35,  saturation: 100, bgLightness: 10 },
  { id: "neon",                name: "Neon",                primaryHue: 295, accentHue: 140, saturation: 100, bgLightness: 8  },
  { id: "stealth",             name: "Stealth",             primaryHue: 240, accentHue: 200, saturation: 15,  bgLightness: 8  },
  { id: "rose-pine",           name: "Rosé Pine",           primaryHue: 320, accentHue: 280, saturation: 75,  bgLightness: 10 },
  { id: "catppuccin-mocha",    name: "Catppuccin Mocha",    primaryHue: 292, accentHue: 218, saturation: 80,  bgLightness: 8  },
  { id: "plain-dark",          name: "Plain Dark",          primaryHue: 285, accentHue: 285, saturation: 8,   bgLightness: 8  },
];

export const DEFAULT_SETTINGS: ThemeSettings = {
  themeId: "ammeter",
  primaryHue: 68,
  accentHue: 155,
  saturation: 85,
  bgLightness: 11,
  interfaceFont: "IBM Plex Sans",
  monoFont: "IBM Plex Mono",
  textSize: 100,
  animation: "none",
};

const STORAGE_KEY = "autosecure-theme";

export function loadSettings(): ThemeSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {}
  return DEFAULT_SETTINGS;
}

export function saveSettings(s: ThemeSettings) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(s));
  applySettings(s);
}

// Defaults are already loaded via <link> tags in the root route head
const loadedFonts = new Set<string>(["IBM Plex Sans", "IBM Plex Mono", "Archivo"]);

function loadGoogleFont(font: string) {
  if (!font || ["system-ui", "serif", "monospace"].includes(font) || loadedFonts.has(font)) return;
  loadedFonts.add(font);
  const link = document.createElement("link");
  link.rel = "stylesheet";
  link.href = `https://fonts.googleapis.com/css2?family=${font.replace(/ /g, "+")}:wght@400;500;600;700&display=swap`;
  document.head.appendChild(link);
}

export function applySettings(s: ThemeSettings) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  const sat = s.saturation / 100;
  const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));
  const bgL = clamp(s.bgLightness * 0.013, 0.04, 0.5);

  const ph = s.primaryHue;
  const ah = s.accentHue;
  root.style.setProperty("--primary",       `oklch(0.78 ${(0.15 * sat).toFixed(3)} ${ph})`);
  root.style.setProperty("--primary-foreground", `oklch(0.16 0.01 ${ph})`);
  root.style.setProperty("--primary-glow",  `var(--primary)`);
  root.style.setProperty("--accent",        `oklch(0.73 ${(0.12 * sat).toFixed(3)} ${ah})`);
  root.style.setProperty("--accent-foreground", `oklch(0.15 0.01 ${ah})`);
  root.style.setProperty("--accent-glow",   `var(--accent)`);
  root.style.setProperty("--background",    `oklch(${bgL.toFixed(3)} 0.004 75)`);
  root.style.setProperty("--card",          `oklch(${clamp(bgL + 0.04, 0, 1).toFixed(3)} 0.005 75)`);
  root.style.setProperty("--muted",         `oklch(${clamp(bgL + 0.095, 0, 1).toFixed(3)} 0.006 75)`);
  root.style.setProperty("--muted-foreground", `oklch(${clamp(bgL + 0.54, 0, 1).toFixed(3)} 0.01 80)`);
  root.style.setProperty("--border",        `oklch(${clamp(bgL + 0.165, 0, 1).toFixed(3)} 0.008 75)`);
  root.style.setProperty("--ring",          `oklch(0.78 ${(0.15 * sat).toFixed(3)} ${ph})`);
  root.style.setProperty("--shadow-glow",   "none");
  root.style.setProperty("--shadow-glow-accent", "none");
  root.style.setProperty("--gradient-hero", "var(--primary)");
  root.style.setProperty("--gradient-text", "var(--foreground)");
  root.style.setProperty("--body-bg", "none");
  root.style.setProperty("--gradient-radial", "none");

  const fontSans =
    s.interfaceFont === "system-ui" ? "system-ui, sans-serif"
    : s.interfaceFont === "serif"   ? "Georgia, serif"
    : `"${s.interfaceFont}", system-ui, sans-serif`;
  root.style.setProperty("--font-sans", fontSans);

  const fontMono =
    s.monoFont === "monospace" ? "monospace"
    : `"${s.monoFont}", monospace`;
  root.style.setProperty("--font-mono", fontMono);

  root.style.fontSize = `${s.textSize}%`;
  root.setAttribute("data-animation", s.animation);

  loadGoogleFont(s.interfaceFont);
  loadGoogleFont(s.monoFont);
}

export function applySettingsFromStorage() {
  applySettings(loadSettings());
}

export function previewColors(primaryHue: number, accentHue: number, sat: number) {
  const s = sat / 100;
  return {
    primary: `hsl(${primaryHue}, ${Math.round(75 * s)}%, 60%)`,
    accent:  `hsl(${accentHue},  ${Math.round(70 * s)}%, 65%)`,
  };
}
