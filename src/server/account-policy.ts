import { z } from "zod";
import type { PoolClient } from "pg";
import { pool, withTransaction } from "@/lib/db";
import { quotaPeriodWindow, type QuotaPeriod } from "./quota";
import { getQuotaPolicy } from "./settings";

const bytes = z.string().refine(v=>/^[1-9]\d{0,18}$/.test(v) && BigInt(v)<=9223372036854775807n,"Enter a positive integer in the supported range.");
export const accountPolicyInput = z.object({
  connectionLimit:z.number().int().min(1).max(1000).optional(),
  quotaLimitBytes:bytes.nullable(), quotaPeriod:z.enum(["one_time","daily","weekly","monthly"]).nullable(),
  expiresAt:z.string().datetime({offset:true}).nullable(),
  bandwidthMode:z.enum(["default","unlimited","custom"]), downloadLimitBps:bytes.nullable(), uploadLimitBps:bytes.nullable(),
}).superRefine((v,ctx)=>{
  if (!!v.quotaPeriod!==!!v.quotaLimitBytes) ctx.addIssue({code:"custom",path:["quotaPeriod"],message:"Choose a period with the traffic allowance."});
  if (v.bandwidthMode==="custom" ? !v.downloadLimitBps || !v.uploadLimitBps : v.downloadLimitBps || v.uploadLimitBps)
    ctx.addIssue({code:"custom",path:["bandwidthMode"],message:"Set both speed limits for a custom bandwidth policy."});
});
export type AccountPolicyInput = z.infer<typeof accountPolicyInput>;
export type PolicyState = {
  router_id:string; account_id:string; connection_limit:number|null; blocked_reason:"expired"|"quota"|null;
  quota_limit_bytes:string|null; quota_period:QuotaPeriod|null; quota_period_started_at:Date|null; quota_period_ends_at:Date|null;
  quota_bypass_until:Date|null; expires_at:Date|null; lifetime_rx_bytes:string; lifetime_tx_bytes:string;
  period_rx_bytes:string;period_tx_bytes:string;bandwidth_mode:"default"|"unlimited"|"custom";
  download_limit_bps:string|null; upload_limit_bps:string|null;
  bandwidth_verified_at:Date|null;bandwidth_error:string|null;bandwidth_bound_grants:string[];
  accounting_started_at:Date; last_usage_poll_at:Date|null; last_activity_at:Date|null;
  partial_protocols:string[]; last_coverage_gap_at:Date|null;
  unmeasured_protocols:string[]; stale_protocols:string[]; enforcement_pending:boolean; enforcement_errors:string[];
};
export async function getAccountPolicyState(db:Pick<PoolClient,"query">,routerId:string,accountId:string) {
  const {rows}=await db.query<PolicyState>("SELECT * FROM vpn_account_policy_status WHERE router_id=$1 AND account_id=$2",[routerId,accountId]);
  if (!rows[0]) throw new Error("Account policy not found.");
  return rows[0];
}
export async function reserveAccountPolicy(routerId:string,accountId:string,input:AccountPolicyInput) {
  const value=accountPolicyInput.parse(input);
  const window=value.quotaPeriod?quotaPeriodWindow(new Date(),value.quotaPeriod,await getQuotaPolicy()):null;
  await pool.query(`INSERT INTO vpn_account_policies(router_id,account_id,quota_limit_bytes,quota_period,quota_period_started_at,
    quota_period_ends_at,expires_at,bandwidth_mode,download_limit_bps,upload_limit_bps,connection_limit)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING`,
    [routerId,accountId,value.quotaLimitBytes,value.quotaPeriod,window?.start,window?.end,value.expiresAt,value.bandwidthMode,
      value.downloadLimitBps,value.uploadLimitBps,value.connectionLimit??1]);
}
async function lockPolicy(db:PoolClient,routerId:string,accountId:string) {
  const {rows}=await db.query<PolicyState>("SELECT * FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[routerId,accountId]);
  if (!rows[0]) throw new Error("Account policy not found.");
  return rows[0];
}
async function archive(db:PoolClient,p:PolicyState,reason:string,end:Date) {
  if (!p.quota_period_started_at) return;
  await db.query(`INSERT INTO vpn_account_period_history(router_id,account_id,quota_period,quota_limit_bytes,
    started_at,ended_at,rx_bytes,tx_bytes,reason) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,[p.router_id,p.account_id,
    p.quota_period,p.quota_limit_bytes,p.quota_period_started_at,end,p.period_rx_bytes,p.period_tx_bytes,reason]);
}
export async function rollAccountPeriod(db:PoolClient,routerId:string,accountId:string,now=new Date()) {
  const p=await lockPolicy(db,routerId,accountId);
  if (!p.quota_period || !p.quota_period_ends_at || p.quota_period_ends_at>now) return;
  await archive(db,p,"scheduled",p.quota_period_ends_at);
  const w=quotaPeriodWindow(now,p.quota_period,await getQuotaPolicy(db));
  await db.query(`UPDATE vpn_account_policies SET period_rx_bytes=0,period_tx_bytes=0,quota_bypass_until=NULL,
    quota_period_started_at=$3,quota_period_ends_at=$4 WHERE router_id=$1 AND account_id=$2`,[routerId,accountId,w.start,w.end]);
}
export async function recordAccountTraffic(db:PoolClient,routerId:string,accountId:string,
  rxDelta:bigint,txDelta:bigint,observedAt=new Date(),lastActivity:Date|null=null,partial=false) {
  if (rxDelta<0n || txDelta<0n) throw new Error("Negative traffic delta.");
  await rollAccountPeriod(db,routerId,accountId);
  // Charge the day of observation, even if a delayed report follows a quota reset.
  await db.query(`WITH charged AS (
    UPDATE vpn_account_policies SET lifetime_rx_bytes=lifetime_rx_bytes+$3,lifetime_tx_bytes=lifetime_tx_bytes+$4,
    period_rx_bytes=period_rx_bytes+CASE WHEN $5>=coalesce(quota_period_started_at,'-infinity') THEN $3 ELSE 0 END,
    period_tx_bytes=period_tx_bytes+CASE WHEN $5>=coalesce(quota_period_started_at,'-infinity') THEN $4 ELSE 0 END,
    last_usage_poll_at=greatest(last_usage_poll_at,$5),last_activity_at=greatest(last_activity_at,$6,
      CASE WHEN $3::bigint>0 OR $4::bigint>0 THEN $5 END)
    WHERE router_id=$1 AND account_id=$2
    RETURNING router_id,account_id
  )
  INSERT INTO vpn_account_daily_usage AS daily
    (router_id,account_id,usage_date,rx_bytes,tx_bytes,sample_count,last_sample_at,is_partial)
  SELECT router_id,account_id,($5::timestamptz AT TIME ZONE 'UTC')::date,$3,$4,1,$5,$7 FROM charged
  ON CONFLICT (router_id,account_id,usage_date) DO UPDATE SET
    rx_bytes=daily.rx_bytes+excluded.rx_bytes, tx_bytes=daily.tx_bytes+excluded.tx_bytes,
    sample_count=daily.sample_count+1, last_sample_at=greatest(daily.last_sample_at,excluded.last_sample_at),
    is_partial=daily.is_partial OR excluded.is_partial`,
    [routerId,accountId,rxDelta.toString(),txDelta.toString(),observedAt,lastActivity,partial]);
}
type CounterSample={routerId:string;accountId:string;grantId:string;streamId:string;rxBytes:bigint;txBytes:bigint;
  observedAt:Date;countFirst?:boolean;allowReset?:boolean};
// Callers own a transaction and lock the grant before applying any samples.
export async function recordAccountCounters(db:PoolClient,s:CounterSample) {
  if (s.rxBytes<0n || s.txBytes<0n || !s.streamId || !Number.isFinite(s.observedAt.getTime())) throw new Error("Invalid account counter sample.");
  await lockPolicy(db,s.routerId,s.accountId);
  const {rows}=await db.query<{rx_bytes:string;tx_bytes:string;observed_at:Date}>(`SELECT rx_bytes,tx_bytes,observed_at
    FROM vpn_account_counter_streams WHERE grant_id=$1 AND stream_id=$2 FOR UPDATE`,[s.grantId,s.streamId]);
  const previous=rows[0];
  if (previous && previous.observed_at>s.observedAt) return;
  const next=(current:bigint,last:string|undefined)=>{
    if (last===undefined) return {delta:s.countFirst?current:0n,value:current};
    const old=BigInt(last);
    if (current>=old) return {delta:current-old,value:current};
    if (s.allowReset && previous.observed_at<s.observedAt) return {delta:current,value:current};
    return {delta:0n,value:old};
  };
  const rx=next(s.rxBytes,previous?.rx_bytes),tx=next(s.txBytes,previous?.tx_bytes);
  if (previous && +previous.observed_at===+s.observedAt && rx.delta===0n && tx.delta===0n) return;
  await db.query(`INSERT INTO vpn_account_counter_streams(grant_id,stream_id,rx_bytes,tx_bytes,observed_at)
    VALUES($1,$2,$3,$4,$5) ON CONFLICT(grant_id,stream_id) DO UPDATE SET rx_bytes=excluded.rx_bytes,
    tx_bytes=excluded.tx_bytes,observed_at=excluded.observed_at`,[s.grantId,s.streamId,rx.value.toString(),tx.value.toString(),s.observedAt]);
  await recordAccountTraffic(db,s.routerId,s.accountId,rx.delta,tx.delta,s.observedAt);
}
async function lockMember(db:PoolClient,routerId:string,accountId:string) {
  // Match traffic ingestion lock order (peer then account). Reservations that
  // never became subscribers cannot be edited or exposed by the account API.
  await db.query("SELECT id FROM peers WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2 ORDER BY parent_peer_id NULLS FIRST,id FOR UPDATE",[routerId,accountId]);
  const member=await db.query("SELECT 1 FROM vpn_accounts WHERE router_id=$1 AND id=$2",[routerId,accountId]);
  if (!member.rowCount) throw new Error("Account not found.");
  await rollAccountPeriod(db,routerId,accountId);
  await db.query("SELECT set_config('wg.policy_mirror','on',true)");
  return lockPolicy(db,routerId,accountId);
}
export class DeviceLimitConflict extends Error {}
export async function editAccountPolicy(routerId:string,accountId:string,input:AccountPolicyInput) {
  const v=accountPolicyInput.parse(input);
  const bindingsChanged=await withTransaction(async db=>{
    const p=await lockMember(db,routerId,accountId);
    const limit=v.connectionLimit ?? p.connection_limit;
    if(limit!==null && (p.connection_limit===null || limit<p.connection_limit)) {
      const conflicts=await db.query<{protocol:string; count:number}>(`
        SELECT protocol, count(*)::int AS count FROM (
          SELECT 'WireGuard' protocol FROM peers WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2
          UNION ALL
          SELECT upper(protocol) FROM vpn_grants WHERE router_id=$1 AND request_id=$2 AND protocol IN ('l2tp','sstp','ovpn')
        ) devices GROUP BY protocol HAVING count(*)>$3 ORDER BY protocol`,[routerId,accountId,limit]);
      if(conflicts.rows.length) throw new DeviceLimitConflict("Remove extra devices first. " +
        conflicts.rows.map(row=>row.protocol+" has "+row.count+" credentials").join(", ")+".");
    }
    const now=new Date(), newPeriod=p.quota_period!==v.quotaPeriod;
    if (newPeriod) await archive(db,p,"configuration_changed",now);
    const w=newPeriod && v.quotaPeriod ? quotaPeriodWindow(now,v.quotaPeriod,await getQuotaPolicy(db)):null;
    const start=newPeriod?w?.start??null:p.quota_period_started_at, end=newPeriod?w?.end??null:p.quota_period_ends_at;
    const speed=p.bandwidth_mode!==v.bandwidthMode || p.download_limit_bps!==v.downloadLimitBps || p.upload_limit_bps!==v.uploadLimitBps;
    await db.query(`UPDATE vpn_account_policies SET quota_limit_bytes=$3,quota_period=$4,expires_at=$5,
      quota_period_started_at=$6,quota_period_ends_at=$7,period_rx_bytes=CASE WHEN $8 THEN 0 ELSE period_rx_bytes END,
      period_tx_bytes=CASE WHEN $8 THEN 0 ELSE period_tx_bytes END,
      quota_bypass_until=CASE WHEN $8 OR quota_limit_bytes IS DISTINCT FROM $3 THEN NULL ELSE quota_bypass_until END,
      connection_limit=$13,bandwidth_mode=$9,download_limit_bps=$10,upload_limit_bps=$11,
      bandwidth_error=CASE WHEN $12 THEN NULL ELSE bandwidth_error END,bandwidth_verified_at=CASE WHEN $12 THEN NULL ELSE bandwidth_verified_at END,
      bandwidth_bound_grants=CASE WHEN $12 THEN '{}'::uuid[] ELSE bandwidth_bound_grants END WHERE router_id=$1 AND account_id=$2`,
      [routerId,accountId,v.quotaLimitBytes,v.quotaPeriod,v.expiresAt,start,end,newPeriod,v.bandwidthMode,v.downloadLimitBps,v.uploadLimitBps,speed,limit]);
    await db.query(`UPDATE peers SET quota_limit_bytes=$3,quota_period=$4,expires_at=$5,quota_period_started_at=$6,quota_period_ends_at=$7,
      period_rx_bytes=CASE WHEN $8 THEN 0 ELSE period_rx_bytes END,period_tx_bytes=CASE WHEN $8 THEN 0 ELSE period_tx_bytes END,
      quota_bypass_until=CASE WHEN $8 OR quota_limit_bytes IS DISTINCT FROM $3 THEN NULL ELSE quota_bypass_until END,
      quota_reached_at=CASE WHEN $8 THEN NULL ELSE quota_reached_at END WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2`,
      [routerId,accountId,v.quotaLimitBytes,v.quotaPeriod,v.expiresAt,start,end,newPeriod]);
    if (speed) {
      await db.query(`UPDATE peers SET bandwidth_mode=$3,bandwidth_profile_id=NULL,download_limit_bps=$4,upload_limit_bps=$5,
        burst_download_bps=NULL,burst_upload_bps=NULL,burst_threshold_download_bps=NULL,burst_threshold_upload_bps=NULL,
        burst_time_seconds=NULL,bandwidth_sync_state='pending' WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2`,[routerId,accountId,v.bandwidthMode,v.downloadLimitBps,v.uploadLimitBps]);
      await db.query("UPDATE vpn_fair_egress SET ready=false WHERE router_id=$1 AND account_id=$2",[routerId,accountId]);
    }
    return speed || Boolean(p.quota_limit_bytes)!==Boolean(v.quotaLimitBytes);
  });
  const {reconcileWireguardPolicy}=await import("./wireguard-policy");
  // The intent is durable even if RouterOS is unavailable. Reconciliation
  // stores the error on the account and the worker retries it.
  await reconcileWireguardPolicy(routerId,accountId).catch(()=>undefined);
  if (bindingsChanged) {
    const {reconcileFairSharing}=await import("./fair-sharing");
    await reconcileFairSharing(routerId);
    await reconcileWireguardPolicy(routerId,accountId).catch(()=>undefined);
  }
  return getAccountPolicyState(pool,routerId,accountId);
}
export async function resetAccountUsage(routerId:string,accountId:string) {
  await withTransaction(async db=>{
    const p=await lockMember(db,routerId,accountId);
    if (!p.quota_period) throw new Error("This account has no traffic allowance to reset.");
    const now=new Date(),w=quotaPeriodWindow(now,p.quota_period,await getQuotaPolicy(db));
    await archive(db,p,"manual",now);
    await db.query(`UPDATE vpn_account_policies SET period_rx_bytes=0,period_tx_bytes=0,quota_period_started_at=$3,quota_period_ends_at=$4,
      quota_bypass_until=NULL WHERE router_id=$1 AND account_id=$2`,[routerId,accountId,now,w.end]);
    await db.query(`UPDATE peers SET period_rx_bytes=0,period_tx_bytes=0,quota_period_started_at=$3,quota_period_ends_at=$4,
      quota_bypass_until=NULL,quota_reached_at=NULL,quota_usage_when_disabled=NULL WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2`,[routerId,accountId,now,w.end]);
  });
  const {reconcileWireguardPolicy}=await import("./wireguard-policy");
  await reconcileWireguardPolicy(routerId,accountId).catch(()=>undefined);
  return getAccountPolicyState(pool,routerId,accountId);
}
