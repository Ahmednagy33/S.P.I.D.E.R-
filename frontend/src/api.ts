const API_BASE = import.meta.env.VITE_API_BASE || "";

let csrfToken = "";

export function setCsrf(token: string) {
  csrfToken = token;
}

export async function api<T = any>(path: string, opts: RequestInit = {}): Promise<T> {
  const headers = new Headers(opts.headers || {});
  if (csrfToken && opts.method && !["GET", "HEAD"].includes(opts.method.toUpperCase())) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  if (opts.body && !(opts.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers,
    credentials: "include",
  });
  if (!resp.ok) {
    const body = await resp.json().catch(() => ({ detail: resp.statusText }));
    throw new Error(body.detail || `HTTP ${resp.status}`);
  }
  const ct = resp.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    return resp.json();
  }
  return (await resp.text()) as unknown as T;
}

export function liveWsUrl(assessmentId: string, afterSeq: number): string {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const host = API_BASE ? new URL(API_BASE).host : window.location.host;
  return `${proto}//${host}/api/v1/assessments/${assessmentId}/live?after=${afterSeq}`;
}
