/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        slate: {
          950: "#020617",
        },
        // Graphite neutral ramp: every surface, hairline and text role comes from here
        ink: {
          950: "#0f0f10", // deepest: inputs, table header
          900: "#141415", // page
          850: "#19191b", // card
          800: "#232325", // raised: active tab, secondary button
          700: "#2c2c2f", // hover on raised
        },
        fg: {
          DEFAULT: "#ededed", // primary text
          2: "#a1a1a6", // secondary text
          3: "#939399", // muted text, icons, meta (4.5:1 even on ink-700)
        },
        // One accent. `fill` is dark enough for white text (4.5:1); `DEFAULT` is for ink, rings, selection
        accent: {
          DEFAULT: "#4c8dff",
          fill: "#2f6fe0",
          "fill-hover": "#2a63c9",
        },
        // Semantic colors, only for the status dot and the findings strip
        sev: {
          insecure: "#e5484d",
          warning: "#f5a524",
          secure: "#4cc38a",
          info: "#7aa2f7",
        },
      },
      transitionTimingFunction: {
        out: "cubic-bezier(0.22, 1, 0.36, 1)",
      },
    },
  },
  plugins: [],
}
