import { query, withTransaction } from "@/lib/db";
import { capacityFields, pppSlots, type Capacity } from "./ppp-capacity";
import { ownedSecret } from "./ppp-policy";
import { capturePppTail, type MeterGrant } from "./ppp-usage";
import { clientForRouter, type RouterRow } from "./router-repository";
import { parseRouterDurationSeconds, rosBoolean } from "./routeros/normalize";
import type { RouterOsClient } from "./routeros/types";
import { reconcilePpp } from "./vpn-access";

type Row = Record<string,string>;
type Session = { grant:MeterGrant; row:Row; age:number };
const ppp = "('sstp','l2tp','ovpn')";
const ownershipMessage = "Could not verify an active PPP session. Check the managed login and session ID on RouterOS.";
const disconnectMessage = "Could not confirm the PPP connection limit. Check active sessions and router access.";
const unavailable = "PPP sessions could not be read. Check the router connection.";

// A login represents one PPP device. RouterOS only-one=yes also enforces that
// constraint at login time. The shared budget spans all managed PPP services.
export function planPppConnections(
  grants:MeterGrant[], capacity:Capacity, secrets:Row[], sessions:Row[],
) {
  const active:Session[] = [];
  let count = 0;
  let error:string|null = null;
  const seen = new Map<string,string>();
  const byGrant = new Map<string,number|null>();
  for (const grant of grants) {
    const login = sessions.filter(row=>row.name===grant.login);
    const matches = login.filter(row=>row.service===grant.protocol);
    // A login under another service cannot establish this grant's presence.
    // Preserve independently verified siblings when one identity is uncertain.
    byGrant.set(grant.id,login.length===matches.length ? matches.length : null);
    if (!matches.length) continue;
    count += matches.length;
    try {
      if (!ownedSecret(grant,secrets)) { byGrant.set(grant.id,null); error=ownershipMessage; continue; }
    } catch { byGrant.set(grant.id,null); error=ownershipMessage; continue; }
    for (const row of matches) {
      const age = parseRouterDurationSeconds(row.uptime);
      const previousOwner = seen.get(row[".id"]);
      if (!row[".id"] || previousOwner || rosBoolean(row.radius) || row.radius==="1" ||
          !row["session-id"] || age===null || !Number.isFinite(age)) {
        byGrant.set(grant.id,null);
        if (previousOwner) byGrant.set(previousOwner,null);
        error=ownershipMessage;
        continue;
      }
      seen.set(row[".id"],grant.id);
      active.push({grant,row,age});
    }
  }
  const rejected:Session[] = [];
  const held = new Set<string>();
  if (!error && capacity.connection_limit !== null) {
    const slots = pppSlots(capacity);
    const kept = new Set<string>();
    active.sort((a,b)=>b.age-a.age || a.row[".id"].localeCompare(b.row[".id"],"en",{numeric:true}));
    for (const session of active) {
      if (kept.size>=slots || kept.has(session.grant.id)) rejected.push(session);
      else kept.add(session.grant.id);
    }
    rejected.reverse();
    if (count>=slots) {
      const online = new Set(active.map(s=>s.grant.id));
      for (const grant of grants) if (!online.has(grant.id)) held.add(grant.id);
    }
  }
  return {count,error,rejected,held,byGrant};
}

const grantRows = `SELECT g.id,g.login,g.profile,g.protocol,g.created_at,g.router_id,g.request_id,g.state,g.connection_held,
  a.accounting_started_at,a.quota_limit_bytes IS NOT NULL AS metered,${capacityFields}
  FROM vpn_grants g JOIN vpn_account_policies a ON (a.router_id,a.account_id)=(g.router_id,g.request_id)
  JOIN vpn_account_connections c ON (c.router_id,c.account_id)=(g.router_id,g.request_id)
  WHERE g.router_id=$1 AND g.protocol IN ${ppp}`;
type Grant = MeterGrant & Capacity & {metered:boolean;state:string;connection_held:boolean};

function sameSession(previous:Session, current:Session) {
  return previous.grant.id===current.grant.id && previous.row[".id"]===current.row[".id"] &&
    previous.row["session-id"]===current.row["session-id"] && current.age>=previous.age;
}

async function disconnectExcess(client:RouterOsClient, victim:Session) {
  const {router_id,request_id} = victim.grant;
  return withTransaction(async db=>{
    const grants = (await db.query<Grant>(grantRows+" AND g.request_id=$2 ORDER BY g.id FOR UPDATE OF g",
      [router_id,request_id])).rows;
    const grant = grants.find(g=>g.id===victim.grant.id);
    if (!grant) return false;
    await db.query("SELECT 1 FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[router_id,request_id]);
    // Collect final counters before a dynamic interface can disappear. Never
    // remove a recycled RouterOS .id, or a session that now fits the limit.
    await capturePppTail(db,grant,client,true,grant.metered);
    const [secrets,sessions] = await Promise.all([client.listPppSecrets(),client.listPppSessions()]);
    const current = (await db.query<Capacity>(`SELECT ${capacityFields} FROM vpn_account_connections c
      WHERE router_id=$1 AND account_id=$2`,[router_id,request_id])).rows[0];
    const plan = planPppConnections(grants,current,secrets,sessions);
    if (!plan.rejected.some(session=>sameSession(victim,session))) return false;
    await client.disconnectPppSession(victim.row[".id"]);
    return true;
  });
}

async function pollRouter(router:RouterRow) {
  const grants = (await query<Grant>(grantRows,[router.id])).rows;
  const groups = new Map<string,Grant[]>();
  for (const g of grants) {
    const group = groups.get(g.request_id) ?? [];
    group.push(g);
    groups.set(g.request_id,group);
  }
  const client = clientForRouter(router);
  let disconnected = 0;
  const failed = new Set<string>();
  try {
    let [secrets,sessions] = await Promise.all([client.listPppSecrets(),client.listPppSessions()]);
    let observedAt = new Date();
    let verify = false;
    for (const [id,group] of groups) {
      const {rejected} = planPppConnections(group,group[0],secrets,sessions);
      for (const victim of rejected) {
        verify = true;
        try {
          if (await disconnectExcess(client,victim)) disconnected++;
        } catch { failed.add(id); break; }
      }
    }
    if (verify) {
      [secrets,sessions] = await Promise.all([client.listPppSecrets(),client.listPppSessions()]);
      observedAt = new Date();
    }
    const counts:number[] = [], problems:(string|null)[] = [];
    const presence = new Map<string,number|null>();
    for (const [id,group] of groups) {
      const plan = planPppConnections(group,group[0],secrets,sessions);
      for (const [grantId,count] of plan.byGrant) presence.set(grantId,count);
      if (!plan.error) {
        for (const grant of group) {
          if (grant.state!=="active") continue;
          const hold=plan.held.has(grant.id);
          if (!hold && !grant.connection_held) continue;
          try {
            const secret=ownedSecret(grant,secrets);
            if (!secret) { failed.add(id); continue; }
            if (hold===grant.connection_held && rosBoolean(secret.disabled) && secret.comment.endsWith(":policy")) continue;
            // Re-read capacity, secret ownership and account policy before
            // blocking or restoring this login. Never unpause a manual disable.
            await reconcilePpp(grant.id);
          } catch { failed.add(id); }
        }
      }
      const error = plan.error ?? (failed.has(id) || plan.rejected.length ? disconnectMessage : null);
      if (error) failed.add(id);
      counts.push(plan.count);
      problems.push(error);
    }
    // Publish the final post-disconnect snapshot and the account totals together.
    await withTransaction(async db=>{
      await db.query(`UPDATE vpn_grants g SET active_connections=s.n,connections_observed_at=$2
        FROM unnest($3::uuid[],$4::integer[]) s(id,n)
        WHERE g.router_id=$1 AND g.id=s.id AND g.protocol IN ${ppp}
          AND (g.connections_observed_at IS NULL OR g.connections_observed_at<=$2)`,
        [router.id,observedAt,[...presence.keys()],[...presence.values()]]);
      await db.query(`UPDATE vpn_account_policies a SET ppp_connections=s.n,ppp_observed_at=$2,ppp_connection_error=s.problem
        FROM unnest($3::uuid[],$4::integer[],$5::text[]) s(id,n,problem)
        WHERE a.router_id=$1 AND a.account_id=s.id AND (a.ppp_observed_at IS NULL OR a.ppp_observed_at<=$2)`,
        [router.id,observedAt,[...groups.keys()],counts,problems]);
    });
  } finally { await client.close(); }
  return {disconnected,failed:failed.size>0};
}

export async function pollPppConnections(routerId?:string) {
  // Do not continue reserving slots after the last PPP credential is revoked.
  await query(`UPDATE vpn_account_policies a SET ppp_connections=0,ppp_observed_at=NULL,ppp_connection_error=NULL
    WHERE ($1::uuid IS NULL OR a.router_id=$1) AND (a.ppp_connections>0 OR a.ppp_observed_at IS NOT NULL OR a.ppp_connection_error IS NOT NULL)
      AND NOT EXISTS (SELECT 1 FROM vpn_grants g WHERE g.router_id=a.router_id AND g.request_id=a.account_id
        AND g.protocol IN ${ppp})`,[routerId ?? null]);
  const routers = (await query<RouterRow>(`SELECT r.* FROM routers r WHERE r.enabled AND ($1::uuid IS NULL OR r.id=$1)
    AND EXISTS (SELECT 1 FROM vpn_grants g WHERE g.router_id=r.id AND g.protocol IN ${ppp})`,[routerId ?? null])).rows;
  let disconnected = 0, failed = 0;
  for (const router of routers) {
    const start = new Date();
    try {
      const result = await pollRouter(router);
      disconnected += result.disconnected;
      if (result.failed) failed++;
    } catch {
      failed++;
      // A missed poll is unknown, never evidence of a free connection.
      await withTransaction(async db=>{
        await db.query(`UPDATE vpn_grants SET active_connections=NULL,connections_observed_at=$2
          WHERE router_id=$1 AND protocol IN ${ppp} AND (connections_observed_at IS NULL OR connections_observed_at<=$2)`,
          [router.id,start]);
        await db.query(`UPDATE vpn_account_policies a SET ppp_connection_error=$2 WHERE a.router_id=$1
          AND (a.ppp_observed_at IS NULL OR a.ppp_observed_at<=$3) AND EXISTS
          (SELECT 1 FROM vpn_grants g WHERE g.router_id=a.router_id AND g.request_id=a.account_id AND g.protocol IN ${ppp})`,
          [router.id,unavailable,start]);
      });
    }
  }
  return {routers:routers.length,disconnected,failed};
}
