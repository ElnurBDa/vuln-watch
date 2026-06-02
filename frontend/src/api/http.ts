const ACCESS_KEY = "vulnwatch_access";

export function getAccessToken(): string | null {
  return sessionStorage.getItem(ACCESS_KEY);
}

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const token = getAccessToken();
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (!headers.has("Content-Type") && init.body && !(init.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(path, { ...init, headers, credentials: "include" });
}

export async function parseJsonError(res: Response): Promise<string> {
  try {
    const body: unknown = await res.json();
    if (body && typeof body === "object" && "detail" in body) {
      const d = (body as { detail: unknown }).detail;
      if (typeof d === "string") return d;
      if (Array.isArray(d)) {
        const parts = d
          .map((item) => {
            if (item && typeof item === "object" && "msg" in item) {
              return String((item as { msg?: unknown }).msg ?? "");
            }
            return typeof item === "string" ? item : "";
          })
          .filter(Boolean);
        if (parts.length) return parts.join("; ");
        return "Validation error";
      }
    }
  } catch {
    /* ignore */
  }
  if (res.status === 401) return "Session expired or not signed in.";
  if (res.status === 403) return "You do not have permission for this action.";
  if (res.status === 502 || res.status === 503) return "Service temporarily unavailable. Try again shortly.";
  return `HTTP ${res.status}`;
}
