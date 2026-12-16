export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#0d1117", panel: "#131a22", raised: "#1a232d", line: "#26313d",
        fg: "#dde5ee", dim: "#8795a5", ember: "#ff9a3c", steel: "#6fb3ff", ok: "#5fd3a0", bad: "#ff6b6b",
      },
      fontFamily: {
        sans: ['"Schibsted Grotesk"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "monospace"],
      },
    },
  },
};
