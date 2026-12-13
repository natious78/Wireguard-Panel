import { query } from "@/lib/db";
import type { AccessProtocol } from "@/lib/vpn-protocols";
import type { QuotaPeriod } from "./quota";

export type AccountFilter = "all" | "active" | "near" | "expiring" | "blocked" | "quota" | "expired";
export type DirectoryParams = { q?: string; filter?: string; sort?: string; page?: string };
export type AccountRecord = {
  id: string; router_id: string; name: string; router: string; peer_id: string | null;
  client_ip: string | null; protocols: AccessProtocol[]; blocked_reason: "quota" | "expired" | null;
  period_rx_bytes: string; period_tx_bytes: string; lifetime_rx_bytes: string; lifetime_tx_bytes: string;
  quota_limit_bytes: string | null; quota_period: QuotaPeriod | null;
  expires_at: Date | null; quota_period_ends_at: Date | null; last_usage_poll_at: Date | null;
  last_activity_at:Date|null; accounting_started_at:Date; unmeasured_protocols:string[]; stale_protocols:string[];
  partial_protocols:string[]; last_coverage_gap_at:Date|null;
  enforcement_pending:boolean; enforcement_errors:string[]; bandwidth_verified_at:Date|null; bandwidth_error:string|null;
  connection_limit:number;
  bandwidth_mode: "default" | "unlimited" | "custom"; download_limit_bps: string | null; upload_limit_bps: string | null;
};
const accountRows = `SELECT a.id,a.router_id,a.name,a.peer_id,a.protocols,r.name AS router,
    host(p.client_ip::inet) AS client_ip, p.description, s.blocked_reason,s.expires_at,
    s.quota_limit_bytes,s.quota_period,s.quota_period_ends_at,s.last_usage_poll_at,
    s.last_activity_at,s.accounting_started_at,s.unmeasured_protocols,s.stale_protocols,
    s.partial_protocols,s.last_coverage_gap_at,s.enforcement_pending,s.enforcement_errors,s.bandwidth_verified_at,s.bandwidth_error,
    s.connection_limit,s.bandwidth_mode,s.download_limit_bps,s.upload_limit_bps,s.period_rx_bytes,s.period_tx_bytes,
    s.lifetime_rx_bytes,s.lifetime_tx_bytes,
    (s.period_rx_bytes::numeric+s.period_tx_bytes) AS used,
    (s.lifetime_rx_bytes::numeric+s.lifetime_tx_bytes) AS lifetime
  FROM vpn_accounts a JOIN routers r ON r.id=a.router_id
  JOIN vpn_account_policy_status s ON s.router_id=a.router_id AND s.account_id=a.id
  LEFT JOIN peers p ON p.id=a.peer_id`;
const filters: Record<AccountFilter,string> = {
  all: "true", active: "blocked_reason IS NULL", blocked: "blocked_reason IS NOT NULL",
  quota: "blocked_reason='quota'", expired: "blocked_reason='expired'",
  near: "blocked_reason IS NULL AND quota_limit_bytes IS NOT NULL AND used*100 >= quota_limit_bytes::numeric*80 AND used < quota_limit_bytes",
  expiring: "blocked_reason IS NULL AND expires_at > now() AND expires_at <= now()+interval '7 days'"
};
const sorts = {name:"lower(name)",router:"lower(router)",usage:"used",quota:"quota_limit_bytes",expiry:"expires_at"};
export const pageSize = 25;
export function parseDirectoryParams(input:DirectoryParams) {
  const match = /^(name|router|usage|quota|expiry)-(asc|desc)$/.exec(input.sort || "");
  const sortBy = match ? match[1] as keyof typeof sorts : "name";
  const direction = match?.[2] === "desc" ? "desc" : "asc";
  return { q:(input.q || "").trim().slice(0,200), filter:Object.hasOwn(filters,input.filter || "") ? input.filter as AccountFilter : "all" as AccountFilter,
    sortBy, direction, sort:sortBy+"-"+direction,
    page:Math.max(1,Math.min(10000000,parseInt(input.page || "1",10)||1)) };
}
export function accountUrl(routerId:string, accountId:string) {
  return `/vpn-access/${routerId}/${accountId}`;
}
export async function listAccounts(params:DirectoryParams) {
  const parsed = parseDirectoryParams(params);
  const scope = `WITH accounts AS (${accountRows})
    SELECT * FROM accounts WHERE ${filters[parsed.filter]} AND
    ($1='' OR strpos(lower(concat_ws(' ', name,router,client_ip,description)),lower($1))>0)`;
  const count = await query<{total:number}>(`SELECT count(*)::int total FROM (${scope}) matched`,[parsed.q]);
  const total = count.rows[0].total;
  const pages = Math.max(1,Math.ceil(total/pageSize));
  const page = Math.min(parsed.page,pages);
  const result = await query<AccountRecord>(`${scope} ORDER BY ${sorts[parsed.sortBy]} ${parsed.direction} NULLS LAST,lower(name),router_id,id LIMIT $2 OFFSET $3`,[parsed.q,pageSize,(page-1)*pageSize]);
  return {rows:result.rows,total,pages,page,params:parsed};
}
export function getAccount(routerId:string, id:string) {
  return query<AccountRecord>(`${accountRows} WHERE a.router_id=$1 AND a.id=$2`,[routerId,id]).then(r=>r.rows[0]);
}
export type AccountTotals = {total:number;active:number;blocked:number;near:number;expiring:number;lifetime:string;sampled:number};
export async function accountTotals():Promise<AccountTotals> {
  const result=await query<AccountTotals>(`WITH accounts AS (${accountRows}) SELECT count(*)::int total,
    count(*) FILTER(WHERE ${filters.active})::int active,count(*) FILTER(WHERE ${filters.blocked})::int blocked,
    count(*) FILTER(WHERE ${filters.near})::int near,count(*) FILTER(WHERE ${filters.expiring})::int expiring,
    coalesce(sum(lifetime),0)::text lifetime,count(last_usage_poll_at)::int sampled FROM accounts`);
  return result.rows[0];
}
