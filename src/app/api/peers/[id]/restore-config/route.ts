import type { NextRequest } from "next/server";
import { z } from "zod";
import { fail,ok } from "@/lib/api";
import { requireUser } from "@/lib/auth";
import { validateCsrf } from "@/lib/csrf";
import { audit } from "@/lib/audit";
import { PeerRestoreError,restorePeerConfig,restorePeerInput } from "@/server/peer-restore";

export async function POST(request:NextRequest,context:{params:Promise<{id:string}>}) {
  const auth=await requireUser("peer:rotate_keys");
  if (!auth.user) return fail(auth.error,auth.status);
  if (!await validateCsrf(request)) return fail("Security token expired.",403);
  const {id}=await context.params;
  if (!z.string().uuid().safeParse(id).success) return fail("Invalid peer.",400);
  if (Number(request.headers.get("content-length"))>65_536) return fail("The configuration is too large.",413);
  const input=restorePeerInput.safeParse(await request.json().catch(()=>null));
  if (!input.success) return fail("Choose a configuration file or enter a valid WireGuard key.",422);
  // Never send key material, upstream errors or raw parser input to logs or responses.
  const event={user:auth.user,action:"peer_configuration_restored",peerId:id,details:{source:input.data.source}};
  try {
    const restored=await restorePeerConfig(id,input.data);
    await audit({...event,routerId:restored.routerId,result:"success"});
    return ok({id},{headers:{"Cache-Control":"private, no-store"}});
  } catch (error) {
    await audit({...event,result:"failure"}).catch(()=>undefined);
    if (error instanceof PeerRestoreError) return fail(error.message,409);
    return fail("Could not confirm the saved configuration. Refresh the peer before retrying.",500);
  }
}
