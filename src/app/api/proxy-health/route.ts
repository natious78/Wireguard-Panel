import { requireUser } from "@/lib/auth";
import { fail, ok } from "@/lib/api";
import { unavailableProxies } from "@/server/proxy-health";

export async function GET() {
  const auth = await requireUser("peer:view");
  if (!auth.user) return fail(auth.error, auth.status);
  return ok(await unavailableProxies(), { headers: { "Cache-Control": "private, no-store" } });
}
