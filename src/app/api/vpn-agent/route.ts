import { z } from "zod";
import { withTransaction } from "@/lib/db";
import { recordAccountCounters } from "@/server/account-policy";
import { decryptSecret, hashToken } from "@/lib/security";
import { getFairEgressAssignments } from "@/server/fair-sharing";

const messages = {
  statistics:"Xray traffic statistics are unavailable. Check the companion logs.",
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
  const counter = z.string().regex(/^\d{1,19}$/).refine(v => BigInt(v)<=9223372036854775807n);
  const samples = z.array(z.object({grantId:z.string().uuid(),epoch:z.string().uuid(),rxBytes:counter,txBytes:counter,
    observedAt:z.string().datetime().refine(v => Date.parse(v)<=Date.now()+60000)})).max(10000);
  const report = z.union([
    ids.transform(applied => ({applied,egressIps:[] as string[],appliedEgress:{} as Record<string,string>,problem:undefined,connectionVersion:0,connectedGrants:undefined,connectedAccounts:{} as Record<string,number>,statsVersion:0,moreUsage:false,usage:[] as z.infer<typeof samples>})),
    z.object({applied:ids,egressIps:z.array(egress).max(4096),
      connectionVersion:z.union([z.literal(0),z.literal(1)]).default(0),
      connectedGrants:z.record(z.string().uuid(),z.number().int().min(0).max(1000)).optional(),
      connectedAccounts:z.record(z.string().uuid(),z.number().int().min(0).max(1000)).default({}),
      statsVersion:z.union([z.literal(0),z.literal(1)]).default(0),usage:samples.default([]),moreUsage:z.boolean().default(false),
      appliedEgress:z.record(z.string().uuid(),egress).default({}),problem:z.enum(["core","routing","credentials","configuration","statistics"]).optional()})
  ]).safeParse(await request.json().catch(()=>null));
  if (!report.success) return new Response(null,{status:400});
  return withTransaction(async db => {
    const problem = report.data.problem ? messages[report.data.problem] : null;
    const agent = (await db.query("UPDATE vpn_agents SET last_seen_at=now(),last_problem=$2,stats_version=$3,connection_version=$4 WHERE token_hash=$1 RETURNING router_id",
      [hashToken(token),problem,report.data.statsVersion,report.data.connectionVersion])).rows[0];
    if (!agent) return new Response(null,{status:401});
    const scope = "router_id=$1 AND protocol IN ('vless','vmess')";
    // Lock grants before their ledgers; accept the last measured bytes of a revoking grant before deleting it.
    const locked = await db.query("SELECT id, request_id FROM vpn_grants WHERE "+scope+" ORDER BY id FOR UPDATE",[agent.router_id]);
    const owners = new Map(locked.rows.map(row => [row.id as string,row.request_id as string]));
    const measured = new Map<string,Date>();
    for (const sample of report.data.usage.sort((a,b)=>a.observedAt.localeCompare(b.observedAt))) {
      const accountId = owners.get(sample.grantId);
      if (!accountId) continue;
      const observedAt = new Date(sample.observedAt);
      await recordAccountCounters(db,{grantId:sample.grantId,routerId:agent.router_id,accountId,streamId:"xray:"+sample.epoch,
        rxBytes:BigInt(sample.rxBytes),txBytes:BigInt(sample.txBytes),observedAt,countFirst:true});
      measured.set(sample.grantId,observedAt);
    }
    if (measured.size) await db.query(`UPDATE vpn_grants g SET stats_updated_at=GREATEST(g.stats_updated_at,v.stamp)
      FROM unnest($1::uuid[],$2::timestamptz[]) v(id,stamp) WHERE g.id=v.id`,[[...measured.keys()],[...measured.values()]]);
    if (report.data.connectionVersion === 1 && owners.size) {
      // Snapshot, not a delta. Missing accounts have no open proxy connections.
      await db.query(`UPDATE vpn_account_policies SET proxy_observed_at=now(),
        proxy_connections=coalesce(($2::jsonb->>account_id::text)::int,0)
        WHERE router_id=$1 AND account_id=ANY($3::uuid[])`,
        [agent.router_id,JSON.stringify(report.data.problem==="core"?{}:report.data.connectedAccounts),[...new Set(owners.values())]]);
    }
    // An older companion knows the account total only. Never attribute that
    // total to every configured protocol. Each new report replaces the snapshot.
    const perGrant=report.data.connectionVersion===1 && report.data.problem!=="core"
      ? report.data.connectedGrants : undefined;
    if (owners.size) {
      await db.query(`UPDATE vpn_grants SET
          active_connections=CASE WHEN $2::jsonb IS NULL THEN NULL ELSE coalesce(($2::jsonb->>id::text)::int,0) END,
          connections_observed_at=CASE WHEN $2::jsonb IS NOT NULL THEN now() END
        WHERE router_id=$1 AND id=ANY($3::uuid[]) AND protocol IN ('vless','vmess')`,
        [agent.router_id,perGrant ? JSON.stringify(perGrant) : null,[...owners.keys()]]);
    }
    const rows = await db.query(`SELECT g.id,g.request_id,g.protocol,g.secret_encrypted,p.blocked_reason,p.expires_at,p.quota_limit_bytes,
      CASE WHEN c.connection_limit IS NOT NULL THEN greatest(0,c.connection_limit-c.wireguard_connections-
        CASE WHEN kind.has_ppp THEN c.ppp_connections ELSE 0 END) END AS proxy_limit,
      c.connection_limit IS NOT NULL AND (c.has_keys OR kind.has_ppp) AS mixed
      FROM vpn_grants g JOIN vpn_account_policy_status p ON p.router_id=g.router_id AND p.account_id=g.request_id
      JOIN vpn_account_connections c ON c.router_id=g.router_id AND c.account_id=g.request_id
      CROSS JOIN LATERAL (SELECT EXISTS(SELECT 1 FROM vpn_grants x WHERE x.router_id=g.router_id AND x.request_id=g.request_id
        AND x.protocol IN ('l2tp','sstp','ovpn')) AS has_ppp) kind
      WHERE g.router_id=$1 AND g.protocol IN ('vless','vmess') AND g.state<>'revoking' ORDER BY g.id`,[agent.router_id]);
    const addresses = await getFairEgressAssignments(agent.router_id,
      [...new Set<string>(rows.rows.map(r => r.request_id))], report.data.egressIps, db, report.data.appliedEgress);
    const desired: {id:string;accountId:string;protocol:string;uuid:string;egressIp:string|null;requiresPolicy:boolean;connectionLimit?:number|null;checkAdmission?:boolean;expiresAt:Date|null}[] = [];
    const policyBlocked:string[]=[],requiresUpgrade:string[]=[];
    const blocked: string[] = [], unreadable: string[] = [];
    for (const row of rows.rows) {
      const requiresPolicy = !!row.quota_limit_bytes || !!row.expires_at;
      if (row.blocked_reason) policyBlocked.push(row.id);
      if (requiresPolicy && report.data.statsVersion < 1) requiresUpgrade.push(row.id);
      if (row.blocked_reason || (requiresPolicy && report.data.statsVersion < 1)) continue;
      const egressIp = addresses.get(row.request_id);
      if (egressIp === null) { blocked.push(row.id); continue; }
      try {
        const uuid = z.string().uuid().parse(decryptSecret(row.secret_encrypted));
        desired.push({id:row.id,accountId:row.request_id,protocol:row.protocol,uuid,egressIp:egressIp ?? null,expiresAt:row.expires_at,requiresPolicy,
          ...(report.data.connectionVersion===1 ? {connectionLimit:row.proxy_limit,checkAdmission:row.mixed} : {})});
      } catch {
        unreadable.push(row.id);
      }
    }
    const appliedIds = new Set(report.data.problem === "core" ? [] : report.data.applied);
    const active = desired.filter(r => appliedIds.has(r.id) &&
      (report.data.appliedEgress[r.id] ?? null) === r.egressIp).map(r => r.id);
    await db.query(`WITH observed AS (
      SELECT g.id, CASE WHEN g.id=ANY($2::uuid[]) THEN 'active' ELSE 'pending' END AS status,
        g.id=ANY($7::uuid[]) AND NOT (g.id=ANY($8::uuid[])) AND $9::boolean AS confirmed,
        CASE WHEN g.id=ANY($10::uuid[]) THEN 'Traffic accounting is unavailable. Use a statistics-capable Xray companion and check its logs.'
          WHEN g.id=ANY($7::uuid[]) AND g.id=ANY($8::uuid[]) THEN 'Waiting for the companion to disconnect this service.'
          WHEN g.id=ANY($6::uuid[]) THEN 'Stored proxy credential could not be read. Restore the original encryption key or revoke and recreate this service.'
          WHEN g.id=ANY($3::uuid[]) AND a.address IS NULL THEN 'Waiting for an available proxy egress address. Check the addresses advertised by the companion.'
          WHEN g.id=ANY($3::uuid[]) AND NOT (host(a.address)=ANY($5::text[])) THEN 'The companion is missing its reserved egress address ' || host(a.address) || '.'
          WHEN g.id=ANY($3::uuid[]) THEN coalesce(f.last_error,'Waiting for RouterOS to confirm the bandwidth queue for ' || host(a.address) || '.')
          WHEN NOT (g.id=ANY($2::uuid[])) THEN $4::text END AS problem
      FROM vpn_grants g LEFT JOIN vpn_fair_egress a ON a.router_id=g.router_id AND a.account_id=g.request_id
      LEFT JOIN router_fair_sharing f ON f.router_id=g.router_id
      WHERE g.router_id=$1 AND g.protocol IN ('vless','vmess') AND g.state<>'revoking'
    ) UPDATE vpn_grants g SET state=o.status,last_error=o.problem,policy_blocked=o.confirmed,
      policy_error=CASE WHEN g.id=ANY($10::uuid[]) THEN o.problem ELSE NULL END FROM observed o
      WHERE g.id=o.id AND g.state<>'revoking' AND (g.state,g.last_error,g.policy_blocked,g.policy_error)
        IS DISTINCT FROM (o.status,o.problem,o.confirmed,CASE WHEN g.id=ANY($10::uuid[]) THEN o.problem ELSE NULL END)`,
      [agent.router_id,active,blocked,problem,report.data.egressIps,unreadable,policyBlocked,[...appliedIds],report.data.statsVersion===1,requiresUpgrade]);
    if (!report.data.moreUsage) await db.query("DELETE FROM vpn_grants WHERE "+scope+" AND state='revoking' AND NOT (id=ANY($2::uuid[]))",
      [agent.router_id,report.data.applied]);
    return Response.json(desired,{headers:{"Cache-Control":"private, no-store","X-VPN-Stats-Version":"1"}});
  });
}
