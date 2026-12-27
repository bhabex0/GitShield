import { create } from 'zustand';
import { persist } from 'zustand/middleware';

type Theme = 'light' | 'dark' | 'system';

interface ThemeState {
  theme: Theme;
  resolvedTheme: 'light' | 'dark';
  setTheme: (theme: Theme) => void;
  toggleTheme: () => void;
  initialize: () => void;
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set, get) => ({
      // Dark is the default: it is the palette the dashboard has always
      // rendered.  "Light" and "System" are opt-in from the header switch or
      // the Settings page.
      theme: 'dark',
      resolvedTheme: 'dark',

      setTheme: (theme: Theme) => {
        set({ theme });
        get().initialize();
      },

      toggleTheme: () => {
        const { theme } = get();
        const newTheme = theme === 'dark' ? 'light' : theme === 'light' ? 'system' : 'dark';
        get().setTheme(newTheme);
      },

      initialize: () => {
        const { theme } = get();
        let resolved: 'light' | 'dark';

        if (theme === 'system') {
          resolved = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
        } else {
          resolved = theme;
        }

        set({ resolvedTheme: resolved });
        // `dark` drives Tailwind's `dark:` variants, `light` swaps the
        // semantic surface tokens in index.css.  Both are needed: without
        // the `light` class the switch was a no-op, because the palette was
        // hard-wired to dark.
        document.documentElement.classList.toggle('dark', resolved === 'dark');
        document.documentElement.classList.toggle('light', resolved === 'light');
      },
    }),
    {
      name: 'theme-storage',
      partialize: (state) => ({ theme: state.theme }),
      onRehydrateStorage: () => (state) => {
        if (state) {
          state.initialize();
        }
      },
    }
  )
);

// Listen for system theme changes
if (typeof window !== 'undefined') {
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
    const { theme, initialize } = useThemeStore.getState();
    if (theme === 'system') {
      initialize();
    }
  });
}