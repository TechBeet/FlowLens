/** @type {import('tailwindcss').Config} */
export default {
  content: ['./src/**/*.{html,js,svelte,ts}'],
  theme: {
    extend: {
      colors: {
        // HTTP Debugger Pro inspired color palette
        primary: {
          50: '#f0f7ff',
          100: '#dff0ff',
          200: '#b8e5ff',
          300: '#79d2ff',
          400: '#39bfff',
          500: '#0fa8ff',
          600: '#0084e8',
          700: '#0067ba',
          800: '#005297',
          900: '#003d72',
        },
        surface: {
          50: '#f8fafc',
          100: '#f1f5f9',
          200: '#e2e8f0',
          300: '#cbd5e1',
          400: '#94a3b8',
          500: '#64748b',
          600: '#475569',
          700: '#334155',
          800: '#1e293b',
          900: '#0f172a',
        },
        // Status colors for HTTP codes
        'status-2xx': {
          bg: '#f0fdf4',
          text: '#166534',
          border: '#86efac',
        },
        'status-4xx': {
          bg: '#fef2f2',
          text: '#991b1b',
          border: '#fca5a5',
        },
        'status-5xx': {
          bg: '#fff7ed',
          text: '#9a3412',
          border: '#fdba74',
        },
        // Method colors
        'method-get': '#22c55e',
        'method-post': '#f59e0b',
        'method-put': '#3b82f6',
        'method-delete': '#ef4444',
        'method-patch': '#a855f7',
        'method-head': '#6b7280',
        'method-options': '#8b5cf6',
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
      boxShadow: {
        'toolbar': '0 -2px 8px rgba(0,0,0,0.15)',
        'panel': '0 1px 3px rgba(0,0,0,0.1), 0 1px 2px rgba(0,0,0,0.06)',
        'dropdown': '0 4px 12px rgba(0,0,0,0.15), 0 2px 4px rgba(0,0,0,0.08)',
      },
    },
  },
  plugins: [],
  darkMode: 'class',
};
