import { NextRequest } from "next/server";
import { requireUser } from "@/lib/auth";
import { validateCsrf } from "@/lib/csrf";
import { audit } from "@/lib/audit";
import { fail, handleApiError, ok } from "@/lib/api";
import { getFairSharing, updateFairSharing, fairSharingSchema } from "@/server/fair-sharing";

type Context = { params: Promise<{id:string}> };

export async function GET(_request:NextRequest, context:Context) {
  const auth = await requireUser("settings");
  if (!auth.user) return fail(auth.error,auth.status);
  try { return ok(await getFairSharing((await context.params).id)); } catch (error) { return handleApiError(error); }
}

export async function PUT(request:NextRequest, context:Context) {
  const auth = await requireUser("settings");
  if (!auth.user) return fail(auth.error,auth.status);
  if (!(await validateCsrf(request))) return fail("Security token expired.",403);
  try {
    const {id} = await context.params;
    const input = fairSharingSchema.parse(await request.json());
    const result = await updateFairSharing(id,input);
    await audit({user:auth.user,action:"settings_updated",routerId:id,result:result.lastError ? "failure" : "success",details:{fairSharing:input}});
    return ok(result);
  } catch (error) { return handleApiError(error); }
}
