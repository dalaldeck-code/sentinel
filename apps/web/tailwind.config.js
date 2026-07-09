/** @type {import('tailwindcss').Config} */
export default {
  content: ['./app/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        bg: '#0b0f17',
        panel: '#121826',
        edge: '#1e2838',
        ink: '#e6edf6',
        muted: '#8494a8',
        critical: '#ff5470',
        high: '#ff8a3d',
        medium: '#f5c453',
        low: '#4fb0d9',
        ok: '#3ddc97',
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
    },
  },
  plugins: [],
};
