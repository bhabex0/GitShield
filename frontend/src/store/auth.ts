import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { createContext, createElement, useContext, type ReactNode } from 'react';
import { User } from '../types';
import { api } from '../api/client';

interface AuthState {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  checkAuth: () => Promise<void>;
  updateUser: (user: Partial<User>) => void;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null,
      token: null,
      isAuthenticated: false,
      isLoading: true,

      login: async (username: string, password: string) => {
        set({ isLoading: true });
        try {
          const response = await api.login(username, password);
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
          set({ user: null, token: null, isAuthenticated: false });
        }
      },

      checkAuth: async () => {
        const token = api.getToken();
        if (!token) {
          set({ isAuthenticated: false, isLoading: false, user: null });
          return;
        }

        try {
          const user = await api.getCurrentUser();
          set({ user, isAuthenticated: true, isLoading: false });
        } catch (error) {
          api.clearToken();
          set({ user: null, isAuthenticated: false, isLoading: false });
        }
      },

      updateUser: (userData: Partial<User>) => {
        set((state) => ({
          user: state.user ? { ...state.user, ...userData } : null,
        }));
      },
    }),
    {
      name: 'auth-storage',
      partialize: (state) => ({
        token: state.token,
        user: state.user,
        isAuthenticated: state.isAuthenticated,
      }),
    }
  )
);

// Initialize auth on app start
export const initAuth = () => {
  const { checkAuth } = useAuthStore.getState();
  checkAuth();
};

export const AuthContext = createContext<AuthState | null>(null);

/** Provides the auth store to the tree; components may also use useAuthStore directly. */
export function AuthProvider({ children }: { children: ReactNode }) {
  const state = useAuthStore();
  return createElement(AuthContext.Provider, { value: state }, children);
}

/** Context-aware accessor that falls back to the zustand store. */
export function useAuth() {
  const context = useContext(AuthContext);
  const store = useAuthStore();
  return context ?? store;
}