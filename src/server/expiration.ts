import { query, withTransaction } from "@/lib/db";
import { rollAccountPeriod } from "./account-policy";
import { reconcileWireguardPolicy } from "./wireguard-policy";

export async function enforceExpirations() {
  const due=await query<{router_id:string;account_id:string}>("SELECT p.router_id,p.account_id FROM vpn_account_policies p JOIN vpn_accounts a ON a.router_id=p.router_id AND a.id=p.account_id WHERE p.quota_period_ends_at<=now()");
  for (const p of due.rows) await withTransaction(db=>rollAccountPeriod(db,p.router_id,p.account_id));
  const result=await query<{id:string;router_id:string}>(`SELECT DISTINCT s.account_id AS id,p.router_id FROM peers p JOIN vpn_account_policy_status s
    ON s.router_id=p.router_id AND s.account_id=coalesce(p.parent_peer_id,p.id) WHERE p.remote_id IS NOT NULL AND
    ((s.blocked_reason IS NOT NULL AND (p.remote_disabled IS DISTINCT FROM true OR p.disabled_reason IN ('quota','expired') AND p.disabled_reason<>s.blocked_reason))
    OR p.disabled_reason='bandwidth' OR (s.bandwidth_mode='custom' AND s.bandwidth_verified_at IS NULL)
    OR (s.blocked_reason IS NULL AND p.disabled_reason IN ('quota','expired')) OR s.wg_policy_error IS NOT NULL)`);
  let disabled=0,failed=0;
  for (const peer of result.rows) {
    try { disabled+=(await reconcileWireguardPolicy(peer.router_id,peer.id)).disabled; }
    catch { failed++; }
  }
  return {checked:result.rowCount??0,disabled,failed};
}
