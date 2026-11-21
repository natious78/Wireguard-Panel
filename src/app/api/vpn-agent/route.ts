import { z } from "zod";
import { withTransaction } from "@/lib/db";
import { decryptSecret, hashToken } from "@/lib/security";

export async function POST(request: Request) {
  const token = /^Bearer ([\w-]{43})$/.exec(request.headers.get("authorization") ?? "")?.[1];
  if (!token) return new Response(null,{status:401});
  const applied = z.array(z.string().uuid()).max(10000).safeParse(await request.json().catch(()=>null));
  if (!applied.success) return new Response(null,{status:400});
  return withTransaction(async db => {
    const agent = (await db.query("UPDATE vpn_agents SET last_seen_at=now() WHERE token_hash=$1 RETURNING router_id",[hashToken(token)])).rows[0];
    if (!agent) return new Response(null,{status:401});
    const scope = "router_id=$1 AND protocol IN ('vless','vmess')";
    await db.query("UPDATE vpn_grants SET state=CASE WHEN id=ANY($2::uuid[]) THEN 'active' ELSE 'pending' END WHERE "+scope+" AND state<>'revoking' AND ((state='active') <> (id=ANY($2::uuid[])))",[agent.router_id,applied.data]);
    await db.query("DELETE FROM vpn_grants WHERE "+scope+" AND state='revoking' AND NOT (id=ANY($2::uuid[]))",[agent.router_id,applied.data]);
    const rows = await db.query("SELECT id, protocol, secret_encrypted FROM vpn_grants WHERE "+scope+" AND state<>'revoking' ORDER BY id",[agent.router_id]);
    return Response.json(rows.rows.map(r=>({id:r.id,protocol:r.protocol,uuid:decryptSecret(r.secret_encrypted)})),{headers:{"Cache-Control":"private, no-store"}});
  });
}
