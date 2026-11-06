/** Dark "command center" theme. Tremor reads the `tremor` / `dark-tremor` tokens below, so every chart, table and
 *  badge picks up the same palette as the hand-written components. */
const ink = { 950: "#06080d", 900: "#0a0e15", 850: "#0d121b", 800: "#111823", 700: "#19212e", 600: "#232d3d", 500: "#364256", 400: "#56647b", 300: "#7d8aa1", 200: "#a9b4c6", 100: "#d3dae6", 50: "#eef1f6" };

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}", "./node_modules/@tremor/**/*.{js,ts,jsx,tsx,mjs}"],
  theme: {
    transparent: "transparent",
    current: "currentColor",
    extend: {
      fontFamily: {
        sans: ['"Geist Variable"', '"Inter Variable"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"Geist Mono Variable"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      letterSpacing: { tightest: "-0.02em", label: "0.09em" },
      colors: {
        ink,
        tremor: {
          brand: { faint: ink[850], muted: ink[700], subtle: "#3b82f6", DEFAULT: "#60a5fa", emphasis: "#93c5fd", inverted: ink[950] },
          background: { muted: ink[900], subtle: ink[850], DEFAULT: "#0c111a", emphasis: ink[100] },
          border: { DEFAULT: ink[700] },
          ring: { DEFAULT: ink[700] },
          content: { subtle: ink[400], DEFAULT: ink[300], emphasis: ink[100], strong: ink[50], inverted: ink[950] },
        },
        "dark-tremor": {
          brand: { faint: ink[850], muted: ink[700], subtle: "#3b82f6", DEFAULT: "#60a5fa", emphasis: "#93c5fd", inverted: ink[950] },
          background: { muted: ink[900], subtle: ink[800], DEFAULT: "#0c111a", emphasis: ink[100] },
          border: { DEFAULT: ink[700] },
          ring: { DEFAULT: ink[700] },
          content: { subtle: ink[400], DEFAULT: ink[300], emphasis: ink[100], strong: ink[50], inverted: ink[950] },
        },
      },
      boxShadow: {
        "tremor-input": "none", "tremor-card": "none", "tremor-dropdown": "0 8px 24px rgb(0 0 0 / 0.5)",
        "dark-tremor-input": "none", "dark-tremor-card": "none", "dark-tremor-dropdown": "0 8px 24px rgb(0 0 0 / 0.6)",
      },
      borderRadius: { "tremor-small": "4px", "tremor-default": "6px", "tremor-full": "9999px" },
      fontSize: {
        "tremor-label": ["0.75rem", { lineHeight: "1rem" }], "tremor-default": ["0.8125rem", { lineHeight: "1.25rem" }],
        "tremor-title": ["0.9375rem", { lineHeight: "1.5rem" }], "tremor-metric": ["1.75rem", { lineHeight: "2rem" }],
      },
    },
  },
  safelist: [
    ...["emerald", "blue", "amber", "violet", "red", "orange", "slate", "cyan"].flatMap((c) =>
      ["bg", "text", "border", "fill", "stroke", "ring"].flatMap((p) => [`${p}-${c}-400`, `${p}-${c}-500`, `${p}-${c}-950`, `dark:${p}-${c}-500`, `dark:${p}-${c}-950`])),
  ],
  plugins: [],
};
