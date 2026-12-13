import { NextRequest } from "next/server";
import { z } from "zod";
import { requireUser } from "@/lib/auth";
import { audit } from "@/lib/audit";
import { validateCsrf } from "@/lib/csrf";
import { fail, handleApiError, ok } from "@/lib/api";
import { query } from "@/lib/db";
import { DeviceLimitConflict, accountPolicyInput, editAccountPolicy, resetAccountUsage } from "@/server/account-policy";

type Context={params:Promise<{id:string}>};
export async function GET(req:NextRequest,{params}:Context) {
  const auth=await requireUser("peer:view");
  if (!auth.user) return fail(auth.error,auth.status);
  try {
    const router=z.string().uuid().parse(req.nextUrl.searchParams.get("router"));
    const id=z.string().uuid().parse((await params).id);
    const result=await query(`SELECT s.* FROM vpn_account_policy_status s JOIN vpn_accounts a
      ON a.router_id=s.router_id AND a.id=s.account_id WHERE s.router_id=$1 AND s.account_id=$2`,[router,id]);
    return result.rows[0]?ok(result.rows[0]):fail("Account not found.",404);
  } catch(error) { return handleApiError(error); }
}
async function write(req:NextRequest,{params}:Context,reset:boolean) {
  const auth=await requireUser(reset?"traffic:reset":"peer:update");
  if (!auth.user) return fail(auth.error,auth.status);
  if (!(await validateCsrf(req))) return fail("Security token expired.",403);
  try {
    const body=await req.json();
    const router=z.string().uuid().parse(body.routerId),id=z.string().uuid().parse((await params).id);
    if (reset) z.literal("reset_usage").parse(body.action);
    const result=reset?await resetAccountUsage(router,id):await editAccountPolicy(router,id,accountPolicyInput.parse(body));
    await audit({user:auth.user,routerId:router,action:reset?"account_usage_reset":"account_policy_updated",
      result:"success",details:{accountId:id,connectionLimit:result.connection_limit}});
    return ok(result);
  } catch(error) {
    if (error instanceof DeviceLimitConflict) return fail(error.message,409);
    if (error instanceof Error && error.message==="Account not found.") return fail(error.message,404);
    return handleApiError(error);
  }
}
export const PUT=(req:NextRequest,ctx:Context)=>write(req,ctx,false);
export const POST=(req:NextRequest,ctx:Context)=>write(req,ctx,true);
