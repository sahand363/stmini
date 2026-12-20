/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        surface: "#151020",
        background: "#0d0a14",
        accent: "#b08cff"
      }
    }
  },
  plugins: []
};
