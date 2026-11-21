import type { NextRequest } from "next/server";
import { z } from "zod";
import { requireUser } from "@/lib/auth";
import { validateCsrf } from "@/lib/csrf";
import { audit } from "@/lib/audit";
import { fail, ok, handleApiError } from "@/lib/api";
import { hashToken, opaqueToken } from "@/lib/security";
import { query } from "@/lib/db";
import { pppOptions, accessCredential, createGrants, grantInput, reconcilePpp, revokeGrant } from "@/server/vpn-access";

export async function POST(req: NextRequest) {
  const session = await requireUser("read");
  if (!session.user) return fail(session.error,session.status);
  if (!(await validateCsrf(req))) return fail("Refresh and try again.",403);
  try {
    const body = await req.json();
    const action = z.enum(["create","retry","revoke","reveal","pair"]).parse(body.action);
    const auth = await requireUser(({create:"peer:create",retry:"peer:create",revoke:"peer:delete",reveal:"peer:download_config",pair:"router:manage"} as const)[action]);
    if (!auth.user) return fail(auth.error,auth.status);
    let result: Record<string,string> = {};
    if (action === "pair") {
      const routerId = z.string().uuid().parse(body.routerId);
      const host = z.string().trim().toLowerCase().max(253).regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/).parse(body.host);
      const token = opaqueToken();
      await query(`INSERT INTO vpn_agents(router_id,public_host,token_hash) VALUES($1,$2,$3)
        ON CONFLICT(router_id) DO UPDATE SET public_host=excluded.public_host,token_hash=excluded.token_hash,last_seen_at=NULL`,[routerId,host,hashToken(token)]);
      result = {token};
    } else if (action === "create") {
      await createGrants(grantInput.parse(body));
    } else {
      const id = z.string().uuid().parse(body.id);
      if (action === "reveal") result = {credential:await accessCredential(id)};
      if (action === "retry") await reconcilePpp(id);
      if (action === "revoke") await revokeGrant(id);
    }
    await audit({user:auth.user,action:"vpn_access_"+action,result:"success",details:{id:body.id,requestId:body.requestId,routerId:body.routerId}});
    return ok(result,{headers:{"Cache-Control":"private, no-store"}});
  } catch (error) {return handleApiError(error);}
}

export async function GET(req: NextRequest) {
  const auth = await requireUser("peer:create");
  if (!auth.user) return fail(auth.error,auth.status);
  try {
    const id=z.string().uuid().parse(req.nextUrl.searchParams.get("router"));
    const proxy=await query("SELECT 1 FROM vpn_agents WHERE router_id=$1 AND last_seen_at>now()-interval '90 seconds'",[id]);
    const ppp=await pppOptions(id).catch(()=>null);
    return ok({services:[...(ppp?.services??[]),...(proxy.rowCount?["vless","vmess"]:[])],profiles:ppp?.profiles??[],pppReachable:!!ppp},{headers:{"Cache-Control":"no-store"}});
  }catch(error){return handleApiError(error);}
}
