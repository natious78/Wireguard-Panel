import { query, withTransaction } from "@/lib/db";
import type { PppService } from "@/lib/vpn-protocols";
import { inspectPppUsage, persistPppUsage, type MeterGrant } from "./ppp-usage";
import { isPppBandwidthReady } from "./fair-sharing";
import { ownedSecret } from "./ppp-policy";
import { clientForRouter, type RouterRow } from "./router-repository";
import { rosBoolean } from "./routeros/normalize";
import { reconcilePpp } from "./vpn-access";

type RecordRow = Record<string,string>;
type Grant = MeterGrant & {state:string;policy_blocked:boolean;policy_disabled:boolean;connection_held:boolean;policy_error:string|null;
  blocked_reason:string|null; quota_limit_bytes:string|null; accounting_started_at:Date;created_at:Date};
export { pppSamples } from "./ppp-usage";

async function pollRouter(router:RouterRow) {
  const grants = (await query<Grant>(`SELECT g.*,p.accounting_started_at,p.blocked_reason,p.quota_limit_bytes FROM vpn_grants g
    JOIN vpn_account_policy_status p ON p.router_id=g.router_id AND p.account_id=g.request_id
    WHERE g.router_id=$1 AND g.protocol IN ('l2tp','sstp','ovpn') ORDER BY g.id`,[router.id])).rows;
  const client = clientForRouter(router);
  const reconcile = new Set<string>();
  const unmeasured = new Set(grants.filter(g=>g.quota_limit_bytes).map(g=>g.id));
  try {
    const secrets = await client.listPppSecrets();
    const sessions = await client.listPppSessions();
    // Incomplete telemetry must not prevent an independently due suspension or revocation.
    const stats = await client.getInterfaceCounters().catch(()=>null);
    const counters = new Map((stats ?? []).map(row=>[row.name,row]));
    const bindings = new Map<PppService,RecordRow[]|null>();
    for (const service of new Set(grants.map(g=>g.protocol))) bindings.set(service,await client.pppBindings(service).catch(()=>null));
    const observedAt = new Date();
    for (const grant of grants) {
      if (grant.state !== "active" || (grant.policy_disabled && !grant.connection_held) || grant.policy_error || grant.blocked_reason || grant.policy_blocked) reconcile.add(grant.id);
      try {
        const secret = ownedSecret(grant,secrets);
        if (!secret || rosBoolean(secret.disabled)!==grant.connection_held ||
            (grant.connection_held && !secret.comment.endsWith(":policy")) ||
            !await isPppBandwidthReady(router.id,grant.request_id,grant.id)) reconcile.add(grant.id);
        const links = bindings.get(grant.protocol);
        if (!secret || !links || !stats) continue;
        const reading = inspectPppUsage(grant,sessions,links,counters,observedAt);
        if (!reading.persistent && grant.quota_limit_bytes) reading.samples=null;
        await withTransaction(db=>persistPppUsage(db,grant,observedAt,reading,secret["last-logged-out"]));
        if (reading.samples) unmeasured.delete(grant.id);
      } catch {
        reconcile.add(grant.id);
      }
    }
    // A different protocol may have consumed the last bytes after the initial snapshot.
    const blocked = await query<{id:string}>(`SELECT g.id FROM vpn_grants g JOIN vpn_account_policy_status p
      ON p.router_id=g.router_id AND p.account_id=g.request_id WHERE g.router_id=$1 AND g.protocol IN ('l2tp','sstp','ovpn')
      AND (p.blocked_reason IS NOT NULL) <> g.policy_blocked`,[router.id]);
    for (const row of blocked.rows) reconcile.add(row.id);
  } finally { await client.close(); }
  for (const id of unmeasured) reconcile.add(id);
  for (const id of reconcile) await reconcilePpp(id,unmeasured.has(id)).catch(()=>{ /* reconcilePpp persists the scoped error. */ });
}

export async function pollPppUsageAndPolicy(routerId?:string) {
  const routers = await query<RouterRow>(`SELECT r.* FROM routers r WHERE r.enabled AND ($1::uuid IS NULL OR r.id=$1) AND EXISTS
    (SELECT 1 FROM vpn_grants g WHERE g.router_id=r.id AND g.protocol IN ('l2tp','sstp','ovpn'))`,[routerId ?? null]);
  for (const router of routers.rows) {
    try { await pollRouter(router); }
    catch {
      await query(`UPDATE vpn_grants SET policy_error='PPP observation failed. Check router connectivity and API access.'
        WHERE router_id=$1 AND protocol IN ('l2tp','sstp','ovpn')`,[router.id]);
    }
  }
}
