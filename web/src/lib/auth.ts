const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export type SignInResult = { token: string } | { authenticated: true; session_id: string };
export interface OwnerSession {
  authenticated: true;
  session_id: string;
  owner_scope: string;
  paired: boolean;
  expires_at: string;
}

let integrated = false;
let defense = false;
let review = false;
let workbench = false;
let ownerView: { id: string; signal: AbortSignal } | undefined;
function retireOtherViews() {
  const channel = new BroadcastChannel("omniforge-owner");
  channel.postMessage("retire");
  channel.close();
}

export const auth = {
  isIntegrated: () => integrated,
  isDefense: () => defense,
  isReview: () => review,
  isWorkbench: () => workbench,

  // Only the layout can accept a generation. A background session probe
  // must never retarget an open dialog to a newer tab's cookie.
  bindOwnerView(id: string, signal: AbortSignal) {
    if (workbench && !signal.aborted) ownerView = { id, signal };
  },

  ownerActionHeaders(): Record<string, string> {
    if (!workbench) return {};
    if (!ownerView?.id || ownerView.signal.aborted) throw new Error("Refresh the application session.");
    return { "X-OmniForge-Session": ownerView.id };
  },

  async status(signal?: AbortSignal) {
    if (process.env.NEXT_PUBLIC_MOCK === "1") return { initialized: true, integrated: false };
    const response = await fetch("/api/auth/status", { cache: "no-store", redirect: "error", signal });
    if (!response.ok) throw new Error("Unable to verify sign-in mode");
    const status = await response.json();
    if (typeof status?.initialized !== "boolean") throw new Error("Invalid sign-in status");
    integrated = status.integrated === true;
    defense = integrated && status.defense === true;
    review = defense && status.review === true;
    workbench = review && status.workbench === true;
    if (status.workbench === true && !workbench) throw new Error("Invalid Workbench profile");
    if (integrated) this.clearToken();
    return { initialized: status.initialized as boolean, integrated };
  },

  async session(signal?: AbortSignal): Promise<OwnerSession | null> {
    const response = await fetch("/api/auth/session", { cache: "no-store", redirect: "error", signal });
    if (response.status === 401) return null;
    if (!response.ok) throw new Error("Session check failed");
    const session = await response.json();
    if (session?.authenticated !== true || !session.session_id ||
        !(Date.parse(session.expires_at) > Date.now())) return null;
    return session;
  },

  accept(result: SignInResult) {
    if ("token" in result && !integrated && result.token) {
      this.setToken(result.token);
      return "/dashboard";
    }
    if ("authenticated" in result && result.authenticated === true && result.session_id) {
      this.clearToken();
      retireOtherViews();
      return "/cases/";
    }
    throw new Error("Invalid sign-in response");
  },

  retire() {
    retireOtherViews();
    window.dispatchEvent(new Event("omniforge:auth-lost"));
  },

  async logout() {
    if (integrated) {
      window.dispatchEvent(new Event("omniforge:signing-out"));
      try {
        const response = await fetch("/api/auth/logout", {
          method: "POST", cache: "no-store", redirect: "error", headers: this.ownerActionHeaders(),
        });
        // A stale Workbench view must not broadcast retirement to the active one.
        if (!response.ok && (workbench || response.status !== 401)) throw new Error();
      } catch {
        window.dispatchEvent(new Event("omniforge:logout-failed"));
        return;
      }
      retireOtherViews();
    }
    this.clearToken();
    window.location.replace("/login");
  },

  getToken(): string | null {
    if (typeof window === "undefined" || integrated) return null;
    // Mock demo：无真实登录，返回一个假 token 让路由守卫放行、直接进主界面。
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // 同步写 cookie，供 Next.js middleware 服务端读取
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  // 从 JWT payload 的 sub 字段解析当前用户，仅用于展示，不做签名验证。
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "ARTEX";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
