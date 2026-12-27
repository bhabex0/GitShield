import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { User, UserRole } from '../types';
import { api } from '../api/client';

export const ROLE_LEVELS: Record<UserRole, number> = { viewer: 1, analyst: 2, admin: 3 };

export function roleAtLeast(role: string | undefined | null, minimum: UserRole): boolean {
  const normalized = String(role || 'viewer').toLowerCase() as UserRole;
  const current = ROLE_LEVELS[normalized] ?? 1;
  return current >= ROLE_LEVELS[minimum];
}

interface AuthState {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (username: string, credential: string) => Promise<void>;
  logout: () => Promise<void>;
  checkAuth: () => Promise<void>;
  updateUser: (user: Partial<User>) => void;
  hasRole: (minimum: UserRole) => boolean;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null,
      token: null,
      isAuthenticated: false,
      isLoading: true,

      login: async (username: string, credential: string) => {
        set({ isLoading: true });
        try {
          const response = await api.login(username, credential);
          api.setToken(response.token);
          set({
            user: response.user,
            token: response.token,
            isAuthenticated: true,
            isLoading: false,
          });
        } catch (error) {
          set({ isLoading: false });
          throw error;
        }
      },

      logout: async () => {
        try {
          await api.logout();
        } catch (error) {
          console.error('Logout error:', error);
        } finally {
          api.clearToken();
          try {
            localStorage.removeItem('gitshield-token');
            localStorage.removeItem('glm_token');
          } catch { /* storage may be disabled */ }
          set({ user: null, token: null, isAuthenticated: false, isLoading: false });
        }
      },

      checkAuth: async () => {
        let token = api.getToken() || get().token;
        if (!token) {
          set({ isAuthenticated: false, isLoading: false, user: null, token: null });
          return;
        }
        api.setToken(token);
        try {
          const user = await api.getCurrentUser();
          set({ user, token, isAuthenticated: true, isLoading: false });
        } catch (error) {
          api.clearToken();
          set({ user: null, token: null, isAuthenticated: false, isLoading: false });
        }
      },

      updateUser: (userData: Partial<User>) => {
        set((state) => ({
          user: state.user ? { ...state.user, ...userData } : null,
        }));
      },

      hasRole: (minimum: UserRole) => roleAtLeast(get().user?.role, minimum),
    }),
    {
      name: 'auth-storage',
      partialize: (state) => ({
        token: state.token,
        user: state.user,
        isAuthenticated: state.isAuthenticated,
      }),
      onRehydrateStorage: () => (state) => {
        if (state?.token) {
          api.setToken(state.token);
        }
      },
    }
  )
);
