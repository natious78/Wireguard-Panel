import { query, withTransaction } from "@/lib/db";
import { redactError } from "@/lib/security";
import { getAccountPolicyState, rollAccountPeriod } from "./account-policy";
import { isWireGuardBandwidthReady } from "./fair-sharing";
import { clientForRouter, getRouter } from "./router-repository";
import { remotePeerFingerprint, type RouterOsClient, type RemoteWireGuardPeer } from "./routeros";

// A failure on one device must not leave the other keys usable after expiry.
// Clear the account warning only once every member has succeeded.
export async function reconcileWireguardPolicy(routerId:string,accountId:string,existing?:RouterOsClient,
  snapshots?:ReadonlyMap<string,RemoteWireGuardPeer>) {
  const {rows}=await query<{id:string}>(`SELECT id FROM peers WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2
    AND remote_id IS NOT NULL AND lifecycle_status<>'pending_cleanup' ORDER BY id`,[routerId,accountId]);
  const totals={disabled:0,reenabled:0};
  let failure:unknown;
  for (const {id} of rows) {
    try {
      const action=await reconcileDevice(routerId,accountId,id,existing,snapshots);
      if (action==="disabled") totals.disabled++;
      if (action==="reenabled") totals.reenabled++;
    } catch (error) { failure??=error; }
  }
  await query(`UPDATE vpn_account_policies SET wg_policy_error=$3 WHERE router_id=$1 AND account_id=$2
    AND wg_policy_error IS DISTINCT FROM $3`,[routerId,accountId,failure?redactError(failure):null]);
  if (failure) throw failure;
  return totals;
}

async function reconcileDevice(routerId:string,accountId:string,id:string,existing?:RouterOsClient,
  snapshots?:ReadonlyMap<string,RemoteWireGuardPeer>) {
  let owned:RouterOsClient|undefined;
  try {
    return await withTransaction(async db=>{
      const {rows}=await db.query<{public_key:string;disabled:boolean;disabled_reason:string|null;remote_id:string|null;client_ip:string|null}>(
        `SELECT public_key,disabled,disabled_reason,remote_id,client_ip FROM peers WHERE router_id=$1 AND id=$2
          AND coalesce(parent_peer_id,id)=$3 AND lifecycle_status<>'pending_cleanup' FOR UPDATE`,[routerId,id,accountId]);
      const p=rows[0];
      if (!p || !p.remote_id) return "none";
      await rollAccountPeriod(db,routerId,accountId);
      const policy=await getAccountPolicyState(db,routerId,accountId);
      const reason=policy.blocked_reason ?? (await isWireGuardBandwidthReady(routerId,accountId,p.client_ip,db) ? null : "bandwidth");
      const managed=p.disabled_reason==="expired" || p.disabled_reason==="quota" || p.disabled_reason==="bandwidth";
      if (!reason && !managed) return "none";
      if (!existing) {
        const router=await getRouter(routerId,db);
        if (!router.enabled) throw new Error("WireGuard enforcement is pending while this router is disabled.");
        owned=clientForRouter(router);
      }
      const client=existing ?? owned!;
      const getCurrent=async()=>(await client.getPeers()).find(r=>r.publicKey===p.public_key);
      let remote=snapshots?.get(p.public_key);
      if (!remote || remote.publicKey!==p.public_key || remote.disabled!==!!reason || (managed && p.disabled_reason!==reason)) remote=await getCurrent();
      if (!remote || remote.publicKey!==p.public_key) throw new Error("WireGuard peer identity could not be verified on the router.");
      const keepManual=p.disabled_reason==="manual" || (!managed && remote.disabled);
      if (reason && keepManual && remote.disabled) {
        await db.query("UPDATE peers SET remote_disabled=true WHERE id=$1",[id]);
        return "none";
      }
      if (reason && managed && p.disabled_reason===reason && p.disabled && remote.disabled) {
        return "none";
      }
      const disabled=!!reason;
      if (remote.disabled!==disabled) {
        await client.updatePeer(remote.id,{disabled});
        remote=await getCurrent();
        if (!remote || remote.disabled!==disabled) throw new Error("RouterOS did not confirm the requested WireGuard state.");
      }
      const usage=BigInt(policy.period_rx_bytes)+BigInt(policy.period_tx_bytes);
      const actualReason=disabled && keepManual ? "manual" : reason;
      await db.query(`UPDATE peers SET disabled=$2,remote_disabled=$2,disabled_reason=$3,expired=$4,
        quota_usage_when_disabled=$5,quota_reached_at=CASE WHEN $3='quota' THEN coalesce(quota_reached_at,now()) ELSE NULL END,
        remote_fingerprint=$6,last_remote_state=$7,last_synced_at=now(),updated_at=now() WHERE id=$1`,
        [id,disabled,actualReason,reason==="expired",reason==="quota"?usage.toString():null,remotePeerFingerprint(remote),
         JSON.stringify({...remote,rxBytes:remote.rxBytes.toString(),txBytes:remote.txBytes.toString()})]);
      await db.query(`INSERT INTO audit_logs(username,action,router_id,peer_id,result,details)
        VALUES('system',$1,$2,$3,'success',$4)`,[disabled?"account_wireguard_suspended":"account_wireguard_restored",routerId,id,JSON.stringify({reason})]);
      return disabled?"disabled":"reenabled";
    });
  } finally { await owned?.close(); }
}
