import {z} from "zod";
import {query} from "@/lib/db";
import {hashToken} from "@/lib/security";
import {otherConnections} from "@/server/connection-admission";

const candidate=z.object({grantId:z.string().uuid(),count:z.number().int().min(1).max(1000)}).strict();
const reply=(status:number)=>new Response(null,{status,headers:{"Cache-Control":"no-store"}});
async function policy(tokenHash:string, grantId:string) {
  return (await query<{router_id:string;account_id:string;connection_limit:number|null}>(`
    SELECT p.router_id,p.account_id,p.connection_limit
    FROM vpn_agents a JOIN routers r ON r.id=a.router_id AND r.enabled
    JOIN vpn_grants g ON g.router_id=r.id AND g.id=$2 AND g.protocol IN ('vless','vmess') AND g.state<>'revoking'
    JOIN vpn_account_policy_status p ON p.router_id=g.router_id AND p.account_id=g.request_id
    WHERE a.token_hash=$1 AND a.connection_version=1 AND p.blocked_reason IS NULL AND NOT g.policy_blocked`,
    [tokenHash,grantId])).rows[0];
}

// The companion reserves the candidate slot before asking. Check the router
// directly on first use so the gap between scheduled polls cannot grant a slot.
export async function POST(request:Request) {
  const token=/^Bearer ([\w-]{43})$/.exec(request.headers.get("authorization")??"")?.[1];
  if (!token) return reply(401);
  const input=candidate.safeParse(await request.json().catch(()=>null));
  if(!input.success) return reply(400);
  const {grantId,count}=input.data;
  const hash=hashToken(token);
  try {
    const account=await policy(hash,grantId);
    if (!account) return reply(403);
    if (account.connection_limit!==null && count>account.connection_limit) return reply(409);
    const used=await otherConnections(account.router_id,account.account_id);
    const latest=await policy(hash,grantId);
    if (!latest || latest.router_id!==account.router_id || latest.account_id!==account.account_id) return reply(403);
    return reply(latest.connection_limit===null || count+used<=latest.connection_limit?204:409);
  } catch {return reply(503);}
}
