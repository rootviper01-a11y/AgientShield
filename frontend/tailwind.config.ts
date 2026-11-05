/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        brand: {
          50:  "#f0f4ff",
          100: "#dde8ff",
          500: "#3b5bdb",
          600: "#3451c7",
          700: "#2c44b0",
          900: "#1a2a6b",
        },
        danger: {
          50:  "#fff5f5",
          500: "#e03131",
          600: "#c92a2a",
        },
        warning: {
          50:  "#fff9db",
          500: "#f08c00",
        },
        success: {
          50:  "#ebfbee",
          500: "#2f9e44",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
    },
  },
  plugins: [],
};
