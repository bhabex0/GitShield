/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        'accent': '#3b82f6',
        'accent-hover': '#2563eb',
        'accent-secondary': '#8b5cf6',
        'accent-dim': 'rgba(59, 130, 246, 0.1)',
        /* Text colour for accent-tinted surfaces: #3b82f6 only reaches
           4.41:1 on the accent-dim background, so the lighter shade is
           used wherever accent text sits on an accent tint. */
        'accent-text': '#60a5fa',

        'bg-primary': '#060a13',
        'bg-secondary': '#0b1220',
        'bg-tertiary': '#111a2e',
        'bg-card': 'rgba(15, 23, 42, 0.55)',

        'fg-primary': '#f8fafc',
        'fg-secondary': '#cbd5e1',
        'fg-tertiary': '#94a3b8',
        'fg-muted': '#7487a1',

        'border': 'rgba(255, 255, 255, 0.06)',
        'border-hover': 'rgba(255, 255, 255, 0.1)',

        'danger': '#ef4444',
        /* Text colour for danger-tinted surfaces: #ef4444 only reaches
           4.23:1 on the danger tint (rgba(239,68,68,0.10) over the tertiary
           surface), so the lighter shade is used wherever danger text sits
           on a danger tint. */
        'danger-text': '#f87171',
        /* Solid danger fill for surfaces that carry white text: white on
           #ef4444 is 3.76:1, white on #dc2626 is 4.83:1. */
        'danger-solid': '#dc2626',
        'warning': '#f97316',
        'success': '#22c55e',
        'info': '#3b82f6',
      },
      borderColor: {
        DEFAULT: 'rgba(255, 255, 255, 0.06)',
      },
      opacity: {
        2: '0.02',
      },
      fontSize: {
        xs: ['11px', { lineHeight: '1.4' }],
        sm: ['13px', { lineHeight: '1.5' }],
        base: ['13px', { lineHeight: '1.5' }],
        lg: ['18px', { lineHeight: '1.4' }],
      },
      gap: {
        5: '24px',
        6: '32px',
      },
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'SF Mono', 'monospace'],
      },
    },
  },
  plugins: [],
};
