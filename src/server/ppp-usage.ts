import type { PoolClient } from "pg";
import { recordAccountCounters, recordAccountTraffic } from "./account-policy";
import type { PppGrant } from "./ppp-policy";
import { rosBoolean, parseRouterDurationSeconds } from "./routeros/normalize";
import type { RouterOsClient } from "./routeros/types";

type RecordRow = Record<string,string>;
export type MeterGrant = PppGrant & {router_id:string;request_id:string;created_at:Date;accounting_started_at:Date};
type Sample = {streamId:string;rxBytes:bigint;txBytes:bigint;countFirst:boolean};
export function pppSamples(grant:PppGrant, sessions:RecordRow[], bindings:RecordRow[], counters:Map<string,RecordRow>,
  observedAt:Date, startedAt:Date):Sample[] | null {
  const active = sessions.filter(row => row.name === grant.login && row.service === grant.protocol);
  const links = bindings.filter(row => row.user === grant.login);
  if (links.filter(row=>rosBoolean(row.running)).length !== active.length) return null;
  const samples: Sample[] = [];
  const allSessionsNew = active.length > 0 && active.every(row => {
    const age = parseRouterDurationSeconds(row.uptime);
    return age !== null && observedAt.getTime() - (age+1)*1000 >= startedAt.getTime();
  });
  for (const link of links) {
    const row = counters.get(link.name);
    if (!row?.[".id"] || !/^\d+$/.test(row["rx-byte"]) || !/^\d+$/.test(row["tx-byte"])) return null;
    // Dynamic interface IDs are stable for the lifetime of that session, even if a login has several sessions.
    // Static bindings survive disconnect; always sample their final counters and baseline historical values.
    samples.push({streamId:"ppp:"+grant.protocol+":"+row[".id"],rxBytes:BigInt(row["rx-byte"]),txBytes:BigInt(row["tx-byte"]),
      countFirst:rosBoolean(link.dynamic) && allSessionsNew});
  }
  return samples;
}

export function inspectPppUsage(grant:MeterGrant,sessions:RecordRow[],bindings:RecordRow[],counters:Map<string,RecordRow>,
  observedAt:Date) {
  const links=bindings.filter(row=>row.user===grant.login);
  const startedAt=new Date(Math.max(+new Date(grant.created_at),+new Date(grant.accounting_started_at)));
  return {samples:pppSamples(grant,sessions,links,counters,observedAt,startedAt),
    persistent:links.length===1 && !rosBoolean(links[0].dynamic) && !rosBoolean(links[0].disabled)};
}

export async function persistPppUsage(db:PoolClient,g:MeterGrant,observedAt:Date,reading:ReturnType<typeof inspectPppUsage>,
  lastLogout?:string) {
  const grant=(await db.query("SELECT last_ppp_logout,stats_updated_at FROM vpn_grants WHERE id=$1 FOR UPDATE",[g.id])).rows[0];
  if (!grant || (grant.stats_updated_at && +new Date(grant.stats_updated_at)>+observedAt)) return;
  const logout=lastLogout && !/1970|never/i.test(lastLogout) ? lastLogout : null;
  let gap=Boolean(!reading.persistent && logout && grant.last_ppp_logout!==logout);
  // A successful check with no active sessions is a measured idle day.
  if (reading.samples?.length===0 && (!grant.stats_updated_at || +grant.stats_updated_at<+observedAt)) {
    await recordAccountTraffic(db,g.router_id,g.request_id,0n,0n,observedAt);
  }
  for (const sample of reading.samples ?? []) {
    const previous=(await db.query("SELECT rx_bytes,tx_bytes FROM vpn_account_counter_streams WHERE grant_id=$1 AND stream_id=$2",
      [g.id,sample.streamId])).rows[0];
    // After an unsampled reset, the pre-reset tail can no longer be recovered from RouterOS.
    if (previous && (sample.rxBytes<BigInt(previous.rx_bytes) || sample.txBytes<BigInt(previous.tx_bytes))) gap=true;
    if (!previous && !sample.countFirst && (sample.rxBytes>0n || sample.txBytes>0n)) gap=true;
    await recordAccountCounters(db,{...sample,routerId:g.router_id,accountId:g.request_id,grantId:g.id,observedAt,allowReset:true});
  }
  await db.query(`UPDATE vpn_grants SET last_ppp_logout=coalesce($2,last_ppp_logout),
    stats_gap_at=CASE WHEN $3 THEN greatest(stats_gap_at,$4) ELSE stats_gap_at END,
    stats_updated_at=CASE WHEN $5 THEN greatest(stats_updated_at,$4) ELSE stats_updated_at END WHERE id=$1`,
    [g.id,logout,gap,observedAt,reading.samples!==null]);
}

// Called inside the grant transaction, immediately around a user-requested or policy disconnect.
export async function capturePppTail(db:PoolClient,g:MeterGrant,client:RouterOsClient,hadActive:boolean,requiresBinding:boolean,lastLogout?:string) {
  let reading: ReturnType<typeof inspectPppUsage>|undefined;
  const observedAt=new Date();
  try {
    const sessions=await client.listPppSessions(),links=await client.pppBindings(g.protocol),stats=await client.getInterfaceCounters();
    reading=inspectPppUsage(g,sessions,links,new Map(stats.map(row=>[row.name,row])),observedAt);
  } catch { /* Enforce the denial even when the last RouterOS counter read fails. */ }
  if (reading) {
    if (requiresBinding && !reading.persistent) reading.samples=null;
    await persistPppUsage(db,g,observedAt,reading,lastLogout);
  }
  if (!reading?.samples || (hadActive && !reading.persistent))
    await db.query("UPDATE vpn_grants SET stats_gap_at=greatest(stats_gap_at,$2) WHERE id=$1",[g.id,observedAt]);
}
