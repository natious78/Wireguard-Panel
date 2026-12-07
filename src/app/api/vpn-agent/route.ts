import { z } from "zod";
import { withTransaction } from "@/lib/db";
import { decryptSecret, hashToken } from "@/lib/security";
import { getFairEgressAssignments } from "@/server/fair-sharing";

const messages = {
  core:"Xray failed to start. Check the proxy container logs and loopback ports.",
  routing:"Xray rejected the routing rules. Check the companion logs and configured egress addresses.",
  credentials:"Xray rejected the credential update. Check the companion logs.",
  configuration:"The companion could not apply the panel configuration. Check its image version and egress addresses."
};

export async function POST(request: Request) {
  const token = /^Bearer ([\w-]{43})$/.exec(request.headers.get("authorization") ?? "")?.[1];
  if (!token) return new Response(null,{status:401});
  const ids = z.array(z.string().uuid()).max(10000);
  const egress = z.string().ip({version:"v4"});
  const report = z.union([
    ids.transform(applied => ({applied,egressIps:[] as string[],appliedEgress:{} as Record<string,string>,problem:undefined})),
    z.object({applied:ids,egressIps:z.array(egress).max(4096),
      appliedEgress:z.record(z.string().uuid(),egress).default({}),problem:z.enum(["core","routing","credentials","configuration"]).optional()})
  ]).safeParse(await request.json().catch(()=>null));
  if (!report.success) return new Response(null,{status:400});
  return withTransaction(async db => {
    const problem = report.data.problem ? messages[report.data.problem] : null;
    const agent = (await db.query("UPDATE vpn_agents SET last_seen_at=now(),last_problem=$2 WHERE token_hash=$1 RETURNING router_id",[hashToken(token),problem])).rows[0];
    if (!agent) return new Response(null,{status:401});
    const scope = "router_id=$1 AND protocol IN ('vless','vmess')";
    const rows = await db.query("SELECT id, request_id, protocol, secret_encrypted FROM vpn_grants WHERE "+scope+" AND state<>'revoking' ORDER BY id",[agent.router_id]);
    const addresses = await getFairEgressAssignments(agent.router_id,
      [...new Set<string>(rows.rows.map(r => r.request_id))], report.data.egressIps, db, report.data.appliedEgress);
    const desired: {id:string;accountId:string;protocol:string;uuid:string;egressIp:string|null}[] = [];
    const blocked: string[] = [], unreadable: string[] = [];
    for (const row of rows.rows) {
      const egressIp = addresses.get(row.request_id);
      if (egressIp === null) { blocked.push(row.id); continue; }
      try {
        const uuid = z.string().uuid().parse(decryptSecret(row.secret_encrypted));
        desired.push({id:row.id,accountId:row.request_id,protocol:row.protocol,uuid,egressIp:egressIp ?? null});
      } catch {
        unreadable.push(row.id);
      }
    }
    const appliedIds = new Set(report.data.problem === "core" ? [] : report.data.applied);
    const active = desired.filter(r => appliedIds.has(r.id) &&
      (report.data.appliedEgress[r.id] ?? null) === r.egressIp).map(r => r.id);
    await db.query(`WITH observed AS (
      SELECT g.id, CASE WHEN g.id=ANY($2::uuid[]) THEN 'active' ELSE 'pending' END AS status,
        CASE WHEN g.id=ANY($6::uuid[]) THEN 'Stored proxy credential could not be read. Restore the original encryption key or revoke and recreate this service.'
          WHEN g.id=ANY($3::uuid[]) AND a.address IS NULL THEN 'Waiting for an available proxy egress address. Check the addresses advertised by the companion.'
          WHEN g.id=ANY($3::uuid[]) AND NOT (host(a.address)=ANY($5::text[])) THEN 'The companion is missing its reserved egress address ' || host(a.address) || '.'
          WHEN g.id=ANY($3::uuid[]) THEN coalesce(f.last_error,'Waiting for RouterOS to confirm the bandwidth queue for ' || host(a.address) || '.')
          WHEN NOT (g.id=ANY($2::uuid[])) THEN $4::text END AS problem
      FROM vpn_grants g LEFT JOIN vpn_fair_egress a ON a.router_id=g.router_id AND a.account_id=g.request_id
      LEFT JOIN router_fair_sharing f ON f.router_id=g.router_id
      WHERE g.router_id=$1 AND g.protocol IN ('vless','vmess') AND g.state<>'revoking'
    ) UPDATE vpn_grants g SET state=o.status,last_error=o.problem FROM observed o
      WHERE g.id=o.id AND g.state<>'revoking' AND (g.state,g.last_error) IS DISTINCT FROM (o.status,o.problem)`,
      [agent.router_id,active,blocked,problem,report.data.egressIps,unreadable]);
    await db.query("DELETE FROM vpn_grants WHERE "+scope+" AND state='revoking' AND NOT (id=ANY($2::uuid[]))",[agent.router_id,report.data.applied]);
    return Response.json(desired,{headers:{"Cache-Control":"private, no-store"}});
  });
}
