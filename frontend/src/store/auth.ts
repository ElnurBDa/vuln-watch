import { create } from "zustand";

import { loginApi, logoutApi, meApi, refreshApi, type UserPublic } from "../api/auth";

const ACCESS_KEY = "vulnwatch_access";

let bootstrapInflight: Promise<void> | null = null;

type AuthState = {
  accessToken: string | null;
  user: UserPublic | null;
  hydrated: boolean;
  bootstrap: () => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  setAccessToken: (t: string | null) => void;
};

export const useAuthStore = create<AuthState>((set, get) => ({
  accessToken: null,
  user: null,
  hydrated: false,

  setAccessToken: (t) => {
    if (t) sessionStorage.setItem(ACCESS_KEY, t);
    else sessionStorage.removeItem(ACCESS_KEY);
    set({ accessToken: t });
  },

  bootstrap: async () => {
    if (get().hydrated) return;
    if (bootstrapInflight) {
      await bootstrapInflight;
      return;
    }
    bootstrapInflight = (async () => {
      try {
        let token = sessionStorage.getItem(ACCESS_KEY);
        if (!token) {
          const tr = await refreshApi();
          token = tr?.access_token ?? null;
          if (token) sessionStorage.setItem(ACCESS_KEY, token);
        }
        set({ accessToken: token });

        const current = get().accessToken;
        if (current) {
          try {
            const user = await meApi(current);
            set({ user });
          } catch {
            sessionStorage.removeItem(ACCESS_KEY);
            set({ accessToken: null, user: null });
          }
        } else {
          set({ user: null });
        }
      } finally {
        set({ hydrated: true });
        bootstrapInflight = null;
      }
    })();
    await bootstrapInflight;
  },

  login: async (email, password) => {
    const tr = await loginApi(email, password);
    sessionStorage.setItem(ACCESS_KEY, tr.access_token);
    set({ accessToken: tr.access_token });
    const user = await meApi(tr.access_token);
    set({ user });
  },

  logout: async () => {
    await logoutApi();
    sessionStorage.removeItem(ACCESS_KEY);
    set({ accessToken: null, user: null });
  },
}));
