import type { Role, UserPublic } from "./auth";
import { apiFetch, parseJsonError } from "./http";

export type UserListResponse = {
  items: UserPublic[];
  total: number;
  skip: number;
  limit: number;
};

export async function fetchUsers(skip = 0, limit = 100): Promise<UserListResponse> {
  const q = new URLSearchParams({ skip: String(skip), limit: String(limit) });
  const res = await apiFetch(`/api/users/?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as UserListResponse;
}

export async function createUser(body: {
  email: string;
  password: string;
  full_name: string;
  role: Role;
}): Promise<UserPublic> {
  const res = await apiFetch("/api/users/", {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as UserPublic;
}

export async function patchUser(
  userId: string,
  body: {
    full_name?: string;
    role?: Role;
    is_active?: boolean;
    password?: string;
  },
): Promise<UserPublic> {
  const res = await apiFetch(`/api/users/${encodeURIComponent(userId)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as UserPublic;
}
