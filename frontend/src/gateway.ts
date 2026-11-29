export type Identity = { key_id: string; user_group: string; policy_group: string };
export type ProfileResponse = { auth_required: boolean; profile: Identity | null };

export type Policy = {
  profile_id: string;
  version: number;
  [section: string]: unknown;
};

export type Policies = { count: number; groups: Record<string, Policy> };

export type AuditEvent = {
  id: string;
  request_id?: string;
  timestamp?: string;
  user_id?: string;
  user_group?: string;
  action?: string;
  overhead_ms?: string;
  cache_hit?: string;
  response_status?: string;
  policy_profile?: string;
  policy_version?: string;
  terminal_stage?: string;
  detector?: string;
  reason?: string;
  rule_id?: string;
  modules_triggered?: string[];
};

export type AuditDetail = AuditEvent & {
  stages?: { stage: string; status: string; duration_ms: number }[];
  decisions?: { module: string; action: string; reason: string; rule_id: string }[];
};

export type Audit = { events: AuditEvent[]; redis_available: boolean };

export class GatewayError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

export async function gatewayJSON<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    const timeout = AbortSignal.timeout(15_000);
    response = await fetch(path, {
      ...options,
      cache: "no-store",
      signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
    });
  } catch (error) {
    if (options.signal?.aborted) throw error;
    throw new GatewayError(0, "Не удалось связаться с Gateway.");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.error?.message ?? data?.detail?.message ?? data?.detail;
    throw new GatewayError(response.status, typeof detail === "string" ? detail : `Ошибка Gateway (${response.status}).`);
  }
  if (data === null) throw new GatewayError(502, "Gateway вернул ответ в неожиданном формате.");
  return data as T;
}

export const profileRequest = (key?: string, signal?: AbortSignal) =>
  gatewayJSON<ProfileResponse>("/v1/profile", { headers: key ? { "X-API-Key": key } : undefined, signal });

export const policyRequest = (token: string, signal?: AbortSignal) =>
  gatewayJSON<Policies>("/v1/admin/policies", { headers: { "X-Admin-Token": token }, signal });
