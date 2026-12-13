export function getCookie(name: string) {
  return document.cookie.split("; ").find((item) => item.startsWith(`${name}=`))?.split("=").slice(1).join("=");
}

export async function api<T>(url: string, init: RequestInit = {}): Promise<T> {
  let csrf = getCookie("wg_csrf");
  if (!csrf) {
    await fetch("/api/csrf", { credentials: "same-origin", cache: "no-store" });
    csrf = getCookie("wg_csrf");
  }
  const response = await fetch(url, {
    ...init,
    credentials: "same-origin",
    headers: {
      ...(init.body ? { "Content-Type": "application/json" } : {}),
      ...(csrf ? { "X-CSRF-Token": decodeURIComponent(csrf) } : {}),
      ...init.headers,
    },
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const fallback:Record<number,string>={401:"Your session has expired. Sign in again and retry.",403:"You do not have permission to perform this operation.",404:"The requested record no longer exists. Refresh the page.",409:"The record changed or conflicts with current router state. Refresh and review it before retrying.",422:"Some values are invalid. Review the form and try again.",500:"The server could not confirm this operation. No change should be assumed; review application logs before retrying.",502:"A required upstream service did not respond. Check the router or database connection.",503:"The service is temporarily unavailable. Wait briefly, then retry."};
    throw new Error(payload.error || fallback[response.status] || `The operation could not be completed (HTTP ${response.status}).`);
  }
  return payload.data as T;
}

export function newRequestId() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes=crypto.getRandomValues(new Uint8Array(16));
  bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;
  const hex=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
  return [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join("-");
}
