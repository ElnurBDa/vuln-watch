export type Role = "admin" | "analyst" | "viewer";

export type UserPublic = {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  created_at: string;
  last_login: string | null;
  is_active: boolean;
};

export type TokenResponse = {
  access_token: string;
  token_type: string;
  expires_in: number;
};

const JSON_HEADERS = { "Content-Type": "application/json" };

async function parseError(res: Response): Promise<string> {
  try {
    const body: unknown = await res.json();
    if (body && typeof body === "object" && "detail" in body) {
      const d = (body as { detail: unknown }).detail;
      if (typeof d === "string") return d;
      if (Array.isArray(d)) return "Request validation failed";
    }
  } catch {
    /* ignore */
  }
  return `HTTP ${res.status}`;
}

export async function loginApi(email: string, password: string): Promise<TokenResponse> {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    credentials: "include",
    headers: JSON_HEADERS,
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error(await parseError(res));
  return (await res.json()) as TokenResponse;
}

export async function refreshApi(): Promise<TokenResponse | null> {
  const res = await fetch("/api/auth/refresh", {
    method: "POST",
    credentials: "include",
    headers: JSON_HEADERS,
    body: JSON.stringify({}),
  });
  if (!res.ok) return null;
  return (await res.json()) as TokenResponse;
}

export async function logoutApi(): Promise<void> {
  await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
}

export async function meApi(accessToken: string): Promise<UserPublic> {
  const res = await fetch("/api/auth/me", {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) throw new Error(await parseError(res));
  return (await res.json()) as UserPublic;
}

export function authHeaders(accessToken: string): HeadersInit {
  return { Authorization: `Bearer ${accessToken}` };
}
