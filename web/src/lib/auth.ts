const USER_META_KEY = "artex_user";
const LEGACY_TOKEN_KEY = "artex_token";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

function parseUserFromJWT(token: string): CurrentUser | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
    const username: string = payload.sub ?? "ARTEX";
    const role: string = payload.role ?? "viewer";
    return { id: "1", name: username, username, email: "", avatar: "", role };
  } catch {
    return null;
  }
}

export const auth = {
  // Returns a non-secret session indicator when authenticated via the server-set
  // HttpOnly cookie (raw JWTs are never stored in localStorage or JS cookies).
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    if (sessionStorage.getItem(USER_META_KEY)) return "cookie-session";
    return process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null;
  },

  setToken(token: string): void {
    if (typeof window === "undefined") return;
    // Remove any legacy plaintext JWT left in localStorage from older versions.
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    const user = parseUserFromJWT(token);
    if (user) {
      sessionStorage.setItem(USER_META_KEY, JSON.stringify(user));
    }
  },

  clearToken(): void {
    if (typeof window === "undefined") return;
    localStorage.removeItem(LEGACY_TOKEN_KEY);
    sessionStorage.removeItem(USER_META_KEY);
    // Ask the backend to clear the HttpOnly session cookie.
    void fetch("/api/auth/logout", {
      method: "POST",
      credentials: "include",
      headers: { "X-Requested-With": "XMLHttpRequest" },
    }).catch(() => {});
  },

  getCurrentUser(): CurrentUser | null {
    if (typeof window === "undefined") return null;
    try {
      const raw = sessionStorage.getItem(USER_META_KEY);
      if (raw) return JSON.parse(raw) as CurrentUser;
    } catch {
      // Ignore malformed sessionStorage metadata.
    }
    if (process.env.NEXT_PUBLIC_MOCK === "1") {
      return { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "admin" };
    }
    return null;
  },
};
