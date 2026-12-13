import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { pool as database, query, withTransaction } from "@/lib/db";
import { getAccountPolicyState, resetAccountUsage } from "./account-policy";
import { reconcileWireguardPolicy } from "./wireguard-policy";
import { decryptSecret, encryptSecret } from "@/lib/security";
import { clientForRouter, getRouter } from "./router-repository";
import { remotePeerFingerprint } from "./routeros";
import type { RemoteWireGuardPeer, RouterOsClient } from "./routeros";
import { generateClientConfig, generateWireGuardKeys } from "./wireguard";
import { quotaPeriodWindow, type QuotaPeriod } from "./quota";
import { getQuotaPolicy } from "./settings";
import { choosePoolAddress,claimPoolAddress,lockPoolForPeer,releasePeerPoolAddress,type WireGuardPool } from "./pool-service";
import { generateQrAssets,refreshPeerQr } from "./qr-service";
import { applyPeerBandwidth } from "./bandwidth-service";
import { accountNeedsCap, getFairSharing, isWireGuardBandwidthReady, reconcileFairSharing, reconcileRemovedPeerQueues } from "./fair-sharing";
import { failOperation, finishOperation, operationStep, startOperation } from "./operations";

export class ReconciliationConflictError extends Error {
  constructor(message: string, public readonly observed?: unknown) { super(message); this.name = "ReconciliationConflictError"; }
}

export class PeerRequestConflict extends Error {}

export type CreatePeerInput = {
  requestId?: string;
  parentPeerId?: string;
  routerId: string;
  interfaceId: string;
  poolId:string;
  assignmentMode:"automatic"|"manual";
  name: string;
  description?: string;
  requestedIp?: string;
  allowedAddress?: string;
  clientAllowedIps?: string;
  dnsServer?: string;
  persistentKeepalive?: number;
  mtu?: number;
  endpointOverride?: string | null;
  endpointPortOverride?: number | null;
  expiresAt?: Date | null;
  usePresharedKey?: boolean;
  quotaBytes?: bigint | null;
  quotaPeriod?: QuotaPeriod | null;
  profileId?: string | null;
  bandwidthMode?: "default" | "unlimited" | "custom" | "profile";
  bandwidthProfileId?: string | null;
  downloadLimitBps?: bigint | null;
  uploadLimitBps?: bigint | null;
  burstDownloadBps?: bigint | null;
  burstUploadBps?: bigint | null;
  burstTimeSeconds?: number | null;
  userId: string;
};

type InterfaceRow = {
  id: string; router_id: string; name: string; public_key: string; listen_port: number; mtu: number;
  client_pool_start: string | null; client_pool_end: string | null; default_dns: string; default_allowed_ips: string;
};

export async function createPeer(input: CreatePeerInput) {
  const peerId = input.requestId ?? randomUUID();
  const accountId = input.parentPeerId ?? peerId;
  if (input.requestId) {
    if (input.parentPeerId && (await query("SELECT 1 FROM peer_archives WHERE peer_id=$1 LIMIT 1",[peerId])).rowCount)
      throw new PeerRequestConflict("This WireGuard device was revoked. Start a new device request.");
    const existing=(await query("SELECT id, parent_peer_id, name, created_by, router_id, pool_id, client_ip, lifecycle_status FROM peers WHERE id=$1",[peerId])).rows[0];
    if(existing){
      if(existing.parent_peer_id!==(input.parentPeerId??null) || existing.lifecycle_status!=="active" || existing.name!==input.name || existing.router_id!==input.routerId || existing.created_by!==input.userId || existing.pool_id!==input.poolId)
        throw new PeerRequestConflict("Review the existing provisioning request before retrying.");
      return {id:peerId,clientIp:existing.client_ip as string,poolId:existing.pool_id as string};
    }
  }
  const operationId = await startOperation({ type: "peer_create", routerId: input.routerId, userId: input.userId, context: { peerId, name: input.name } });
  const router = await getRouter(input.routerId);
  const interfaceResult = await query<InterfaceRow>("SELECT * FROM wireguard_interfaces WHERE id=$1 AND router_id=$2", [input.interfaceId, input.routerId]);
  const wgInterface = interfaceResult.rows[0];
  if (!wgInterface) throw new Error("WireGuard interface not found on the selected router.");
  const client = clientForRouter(router);
  let remoteId: string | null = null;
  let staged = false;
  const orphan:{ip:string|null;pool:WireGuardPool|null}={ip:null,pool:null};
  try {
    const stagedPeer = await withTransaction(async (db) => {
      const pool=await lockPoolForPeer(db,input.poolId,input.routerId,input.interfaceId);orphan.pool=pool;
      const requested=input.assignmentMode==="manual"?input.requestedIp:undefined;
      const remotePeers=await client.getPeers();
      const clientIp=await choosePoolAddress(db,pool,remotePeers,requested);orphan.ip=clientIp;
      const keys = generateWireGuardKeys(input.usePresharedKey);
      const allowedAddress = `${clientIp}/32`;
      const quotaWindow=input.quotaBytes&&input.quotaPeriod?quotaPeriodWindow(new Date(),input.quotaPeriod,await getQuotaPolicy(db)):null;
      const endpointHost=input.endpointOverride||pool.endpoint_host||router.endpoint_hostname||router.endpoint_ip||router.management_ip;
      const endpointPort=input.endpointPortOverride||pool.endpoint_port||router.wireguard_port||wgInterface.listen_port;
      const dns=input.dnsServer||pool.dns;const clientAllowed=input.clientAllowedIps||pool.client_allowed_ips;
      const keepalive=input.persistentKeepalive??pool.persistent_keepalive;const mtu=input.mtu??pool.mtu;
      const config=generateClientConfig({privateKey:keys.privateKey,clientIp,dns,serverPublicKey:wgInterface.public_key,presharedKey:keys.presharedKey,
        allowedIps:clientAllowed,endpointHost,endpointPort,persistentKeepalive:keepalive,mtu});
      const qr=await generateQrAssets(config);
      await db.query(
        `INSERT INTO peers(id,router_id, interface_id, remote_id, name, description, origin, public_key,
          private_key_encrypted, preshared_key_encrypted, client_ip, allowed_address, client_allowed_ips,
          dns_server, persistent_keepalive, mtu, expires_at, created_by,
          quota_limit_bytes,quota_period,quota_period_started_at,quota_period_ends_at,
          pool_id,endpoint_override,endpoint_port_override,remote_disabled,last_handshake_parse_valid,
          qr_config_hash,qr_png_encrypted,qr_svg_encrypted,qr_generated_at,profile_id,bandwidth_mode,bandwidth_profile_id,
          download_limit_bps,upload_limit_bps,burst_download_bps,burst_upload_bps,burst_time_seconds,
          lifecycle_status,sync_state,desired_state,parent_peer_id)
         VALUES($1,$2,$3,NULL,$4,$5,'managed',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,
          false,true,$24,$25,$26,now(),$27,$28,$29,$30,$31,$32,$33,$34,'creating','pending',$35,$36)`,
        [peerId,router.id, wgInterface.id, input.name, input.description || null, keys.publicKey,
          encryptSecret(keys.privateKey), keys.presharedKey ? encryptSecret(keys.presharedKey) : null,
          clientIp, allowedAddress, clientAllowed,dns,keepalive,mtu,
          input.expiresAt ?? null,input.userId,
          input.quotaBytes?.toString() ?? null, input.quotaBytes ? input.quotaPeriod : null, quotaWindow?.start ?? null, quotaWindow?.end ?? null,
          pool.id,input.endpointOverride||null,input.endpointPortOverride||null,qr.hash,qr.pngEncrypted,qr.svgEncrypted,
          input.profileId??null,input.bandwidthMode??"default",input.bandwidthProfileId??null,input.downloadLimitBps?.toString()??null,
          input.uploadLimitBps?.toString()??null,input.burstDownloadBps?.toString()??null,input.burstUploadBps?.toString()??null,
          input.burstTimeSeconds??null,JSON.stringify({interfaceName:wgInterface.name,allowedAddress,comment:input.description||"",persistentKeepalive:keepalive,disabled:false}),input.parentPeerId??null],
      );
      await claimPoolAddress(db,pool,clientIp,peerId,input.name);
      await db.query("UPDATE management_operations SET peer_id=$2,updated_at=now() WHERE id=$1", [operationId, peerId]);
      return { clientIp, keys, allowedAddress, keepalive };
    });
    staged = true;
    await operationStep(operationId, "database_allocation", "succeeded", { clientIp: stagedPeer.clientIp, poolId: input.poolId });

    // Re-check RouterOS immediately before creation. The database lock prevents application races;
    // this second read also catches peers created directly on the router after the first check.
    const latestRemotePeers = await client.getPeers();
    await withTransaction(async (db) => {
      const pool = await lockPoolForPeer(db, input.poolId, input.routerId, input.interfaceId);
      await choosePoolAddress(db, pool, latestRemotePeers, stagedPeer.clientIp, peerId);
    });
    const preinstalled = await accountNeedsCap(router.id,accountId) ? await applyPeerBandwidth(peerId) : null;
    await withTransaction(async db=>{
      await db.query("SELECT id FROM peers WHERE id=$1 FOR UPDATE",[peerId]);
      await db.query("SELECT 1 FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[router.id,accountId]);
      const {blocked_reason:reason}=await getAccountPolicyState(db,router.id,accountId);
      if (!await isWireGuardBandwidthReady(router.id,accountId,stagedPeer.clientIp,db)) throw new Error("The shared account bandwidth changed. Retry when its queue is verified.");
      remoteId = await client.createPeer({interfaceName:wgInterface.name,publicKey:stagedPeer.keys.publicKey,allowedAddress:stagedPeer.allowedAddress,
        comment:input.description||"",persistentKeepalive:stagedPeer.keepalive,presharedKey:stagedPeer.keys.presharedKey??undefined,disabled:!!reason});
      await db.query(`UPDATE peers SET disabled=$2,disabled_reason=$3,expired=$4,
        desired_state=jsonb_set(desired_state,'{disabled}',to_jsonb($2::boolean)) WHERE id=$1`,[peerId,!!reason,reason,reason==="expired"]);
    });
    const remote=(await client.getPeers()).find(peer=>peer.id===remoteId||peer.publicKey===stagedPeer.keys.publicKey);
    if(!remote)throw new Error("RouterOS created the peer but did not return it during verification.");
    await query(`UPDATE peers SET remote_id=$2,remote_fingerprint=$3,last_remote_state=$4,last_synced_at=now(),
      last_observed_rx_bytes=$5,last_observed_tx_bytes=$6,last_counter_observed_at=now(),remote_disabled=$7,
      last_statistics_poll_at=now(),last_handshake_raw=$8,last_handshake_parse_valid=$9,updated_at=now() WHERE id=$1`,
      [peerId,remote.id,remotePeerFingerprint(remote),JSON.stringify({...remote,rxBytes:remote.rxBytes.toString(),txBytes:remote.txBytes.toString()}),
        remote.rxBytes.toString(),remote.txBytes.toString(),remote.disabled,remote.lastHandshakeRaw,remote.lastHandshakeParseValid]);
    await operationStep(operationId, "router_peer", "succeeded", { remoteId: remote.id });

    const bandwidth = preinstalled ?? await applyPeerBandwidth(peerId);
    await operationStep(operationId, "bandwidth", "succeeded", { action: bandwidth.action, source: bandwidth.policy.source });
    await query("UPDATE peers SET lifecycle_status='active',sync_state='synced',last_applied_state=desired_state,updated_at=now() WHERE id=$1", [peerId]);
    await finishOperation(operationId, "completed", { remoteId: remote.id, clientIp: stagedPeer.clientIp });
    return { id: peerId, clientIp:stagedPeer.clientIp,poolId:input.poolId };
  } catch (error) {
    const cleanupErrors: string[] = [];
    if (remoteId) {
      // Keep classification in place until the remote peer is confirmed gone.
      await client.deletePeer(remoteId).catch((cleanupError) => cleanupErrors.push(`peer: ${cleanupError instanceof Error ? cleanupError.message : "cleanup failed"}`));
      const stillRemote = await client.getPeers().then((peers) => peers.some((peer) => peer.id === remoteId)).catch(() => true);
      if (stillRemote) cleanupErrors.push("peer: deletion could not be verified");
    }
    if (staged && cleanupErrors.length === 0) {
      await query("UPDATE peers SET lifecycle_status='pending_cleanup' WHERE id=$1",[peerId]);
      await reconcileFairSharing(router.id);
      const shapeError = (await getFairSharing(router.id)).lastError;
      if (shapeError) cleanupErrors.push("account queue: " + shapeError);
      else await withTransaction(async (db) => { await releasePeerPoolAddress(db, peerId); await db.query("DELETE FROM peers WHERE id=$1", [peerId]); });
    } else if (staged) {
      await query("UPDATE peers SET lifecycle_status='pending_cleanup',sync_state='error',bandwidth_sync_state='pending_cleanup',updated_at=now() WHERE id=$1", [peerId]).catch(() => undefined);
    }
    await failOperation(operationId,error,cleanupErrors.length?"pending_cleanup":"failed",{peerId,remoteId,clientIp:orphan.ip,cleanupErrors}).catch(()=>undefined);
    throw error;
  } finally {
    await client.close();
  }
}

type ConfigRow = {
  client_address_prefix:number|null; client_keepalive:number|null; client_listen_port:number|null;
  id: string; name: string; private_key_encrypted: string | null; preshared_key_encrypted: string | null;
  client_ip: string | null; dns_server: string; client_allowed_ips: string; persistent_keepalive: number; mtu: number;
  endpoint_override: string | null; endpoint_port_override: number | null; interface_public_key: string; listen_port: number;
  endpoint_hostname: string | null; endpoint_ip: string | null; management_ip: string;
};

export async function getPeerConfig(peerId: string) {
  const result = await query<ConfigRow>(
    `SELECT p.id,p.name,p.private_key_encrypted,p.preshared_key_encrypted,p.client_ip,p.dns_server,
      p.client_allowed_ips,p.persistent_keepalive,p.mtu,p.endpoint_override,p.endpoint_port_override,
      p.client_address_prefix,p.client_keepalive,p.client_listen_port,
      i.public_key interface_public_key,i.listen_port,r.endpoint_hostname,r.endpoint_ip,r.management_ip
     FROM peers p JOIN wireguard_interfaces i ON i.id=p.interface_id JOIN routers r ON r.id=p.router_id WHERE p.id=$1`,
    [peerId],
  );
  const peer = result.rows[0];
  if (!peer) throw new Error("Peer not found.");
  if (!peer.private_key_encrypted || !peer.client_ip) throw new Error("This imported peer has no private key stored by the application, so its client configuration cannot be regenerated.");
  return {
    name: peer.name,
    config: generateClientConfig({
      privateKey: decryptSecret(peer.private_key_encrypted),
      clientIp: peer.client_address_prefix!=null ? peer.client_ip.split("/")[0]+"/"+peer.client_address_prefix : peer.client_ip,
      dns: peer.dns_server, listenPort:peer.client_listen_port,
      serverPublicKey: peer.interface_public_key,
      presharedKey: peer.preshared_key_encrypted ? decryptSecret(peer.preshared_key_encrypted) : null,
      allowedIps: peer.client_allowed_ips,
      endpointHost: peer.endpoint_override || peer.endpoint_hostname || peer.endpoint_ip || peer.management_ip,
      endpointPort: peer.endpoint_port_override || peer.listen_port,
      persistentKeepalive: peer.client_keepalive??peer.persistent_keepalive, mtu: peer.mtu,
    }),
  };
}

export async function setPeerEnabled(peerId: string, enabled: boolean, reason: "manual" | "expired" = "manual") {
  const row = await mutablePeer(peerId);
  const client=clientForRouter(await getRouter(row.router_id));
  try {
    await withTransaction(async db=>{
      const locked=(await db.query<MutablePeerRow>("SELECT * FROM peers WHERE id=$1 FOR UPDATE",[peerId])).rows[0];
      const accountId=locked.parent_peer_id??peerId;
      await db.query("SELECT 1 FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[locked.router_id,accountId]);
      const policy=await getAccountPolicyState(db,locked.router_id,accountId);
      if (enabled && !(await isWireGuardBandwidthReady(locked.router_id,accountId,locked.client_ip,db))) throw new Error("Bandwidth enforcement is pending for this account.");
      if (enabled && policy.blocked_reason) throw new Error(`The account is blocked by its ${policy.blocked_reason} policy.`);
      const remote=await assertCurrentRemote(client,locked);
      await client.updatePeer(remote.id,{disabled:!enabled});
      const updated=(await client.getPeers()).find(v=>v.publicKey===locked.public_key);
      if (!updated || updated.disabled===enabled) throw new Error("RouterOS did not confirm the requested peer state.");
      await db.query(`UPDATE peers SET disabled=$2,remote_disabled=$2,expired=$3,disabled_reason=$4,
        remote_fingerprint=$5,last_remote_state=$6,conflict_type=NULL,conflict_details=NULL,last_synced_at=now(),updated_at=now() WHERE id=$1`,
        [peerId,!enabled,!enabled && policy.blocked_reason==="expired",enabled?null:reason,remotePeerFingerprint(updated),
          JSON.stringify({...updated,rxBytes:updated.rxBytes.toString(),txBytes:updated.txBytes.toString()})]);
    });
  } finally { await client.close(); }
}

async function guardPrimaryPeer(peerId:string,deleting:boolean) {
  await withTransaction(async db=>{
    const locked=await db.query("SELECT lifecycle_status FROM peers WHERE id=$1 FOR UPDATE",[peerId]);
    if (!locked.rowCount || locked.rows[0].lifecycle_status==="pending_cleanup") throw new Error("Peer is missing or already being removed.");
    if ((await db.query("SELECT 1 FROM peers WHERE parent_peer_id=$1 LIMIT 1",[peerId])).rowCount)
      throw new Error("Revoke additional WireGuard devices before deleting or moving the primary peer.");
    if (deleting) await db.query("UPDATE peers SET lifecycle_status='pending_cleanup',updated_at=now() WHERE id=$1",[peerId]);
  });
}

export async function deletePeer(peerId: string, userId?: string) {
  const row = await mutablePeer(peerId);
  const operationId = await startOperation({ type: "peer_delete", routerId: row.router_id, peerId, userId: userId ?? null, context: { name: row.name, clientIp: row.client_ip } });
  const router = await getRouter(row.router_id);
  const client = clientForRouter(router);
  let remoteDeleted = false;
  let marked = false;
  try {
    const remote = await assertCurrentRemote(client, row);
    await guardPrimaryPeer(peerId,true);
    marked = true;
    await client.deletePeer(remote.id);
    remoteDeleted = true;
    const stillExists = (await client.getPeers()).some((peer) => peer.id === remote.id || peer.publicKey === row.public_key);
    if (stillExists) throw new Error("RouterOS reported success but the peer still exists.");
    await operationStep(operationId, "router_peer", "succeeded", { remoteId: remote.id });
    const queuesRemoved = await reconcileRemovedPeerQueues(client,router.id,peerId);
    await operationStep(operationId, "bandwidth_cleanup", "succeeded", { queuesRemoved });
    await withTransaction(async db=>{
      const history = await db.query<{ quota_history: unknown }>(
        "SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY q.period_started_at),'[]'::jsonb) quota_history FROM quota_period_history q WHERE q.peer_id=$1",
        [peerId],
      );
      await db.query(
        `INSERT INTO peer_archives(peer_id,router_id,interface_id,pool_id,name,description,client_ip,created_at,lifetime_rx_bytes,lifetime_tx_bytes,quota_history,deletion_details)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [row.id,row.router_id,row.interface_id,row.pool_id,row.name,row.description,row.client_ip,row.created_at,
          row.lifetime_rx_bytes,row.lifetime_tx_bytes,JSON.stringify(history.rows[0]?.quota_history??[]),JSON.stringify({remoteId:remote.id,queuesRemoved})],
      );
      await releasePeerPoolAddress(db,peerId);
      await db.query("DELETE FROM managed_router_objects WHERE peer_id=$1", [peerId]);
      await db.query("DELETE FROM peers WHERE id=$1",[peerId]);
    });
    await finishOperation(operationId, "completed", { remoteId: remote.id, queuesRemoved });
  } catch (error) {
    if (remoteDeleted) {
      await query("UPDATE peers SET lifecycle_status='pending_cleanup',sync_state='error',bandwidth_sync_state='pending_cleanup',updated_at=now() WHERE id=$1", [peerId]).catch(() => undefined);
      await failOperation(operationId, error, "pending_cleanup", { remotePeerDeleted: true }).catch(() => undefined);
    } else {
      if (marked) await query("UPDATE peers SET lifecycle_status=$2,updated_at=now() WHERE id=$1", [peerId,row.lifecycle_status]).catch(() => undefined);
      await failOperation(operationId, error, "failed").catch(() => undefined);
    }
    throw error;
  } finally { await client.close(); }
}

export type UpdatePeerInput = {
  routerId: string;
  interfaceId: string;
  poolId: string;
  clientIp: string;
  name: string;
  description?: string;
  allowedAddress: string;
  clientAllowedIps: string;
  dnsServer: string;
  persistentKeepalive: number;
  mtu: number;
  expiresAt?: Date | null;
  endpointOverride?: string | null;
  endpointPortOverride?: number | null;
  quotaBytes?: bigint | null;
  quotaPeriod?: QuotaPeriod | null;
  profileId?: string | null;
  bandwidthMode?: "default" | "unlimited" | "custom" | "profile";
  bandwidthProfileId?: string | null;
  downloadLimitBps?: bigint | null;
  uploadLimitBps?: bigint | null;
  burstDownloadBps?: bigint | null;
  burstUploadBps?: bigint | null;
  burstTimeSeconds?: number | null;
  userId?: string;
};

export async function updatePeer(peerId: string, input: UpdatePeerInput) {
  const row = await mutablePeer(peerId);
  if (row.parent_peer_id) throw new Error("Edit the shared policy on the primary account. To change this device’s network, revoke and provision it again.");
  const operationId = await startOperation({ type: "peer_update", routerId: row.router_id, peerId, userId: input.userId ?? null, context: { targetRouterId: input.routerId, targetInterfaceId: input.interfaceId } });
  const targetInterfaceResult = await query<InterfaceRow>("SELECT * FROM wireguard_interfaces WHERE id=$1 AND router_id=$2", [input.interfaceId,input.routerId]);
  const targetInterface = targetInterfaceResult.rows[0];
  if (!targetInterface) throw new Error("The selected WireGuard interface does not belong to the selected router.");
  const sourceRouter = await getRouter(row.router_id);
  const sourceClient = clientForRouter(sourceRouter);
  const changingRouter = row.router_id !== input.routerId;
  if (changingRouter && (await query("SELECT 1 FROM vpn_grants WHERE router_id=$1 AND request_id=$2 LIMIT 1",[row.router_id,peerId])).rowCount)
    throw new Error("A multi-protocol account must stay on the same router.");
  const targetClient = changingRouter ? clientForRouter(await getRouter(input.routerId)) : sourceClient;
  let createdTargetId: string | null = null;
  let sourceDeleted = false;
  let originalRemote:RemoteWireGuardPeer|null=null;
  let sameRouterMutated=false;
  let recoveryTarget:RemoteWireGuardPeer|null=null;
  let recoveryClientIp:string|null=null;
  let databaseCommitted=false;
  try {
    if (changingRouter) await guardPrimaryPeer(peerId,false);
    const remote = await assertCurrentRemote(sourceClient, row);
    originalRemote=remote;
    const targetPeers = await targetClient.getPeers();
    const clientIp = await withTransaction(async db=>{
      const pool=await lockPoolForPeer(db,input.poolId,input.routerId,input.interfaceId);
      return choosePoolAddress(db,pool,targetPeers.filter(peer=>peer.publicKey!==row.public_key),input.clientIp,row.id);
    });
    const allowedAddress = replaceClientAddress(input.allowedAddress,clientIp);
    const holdUntilVerified = changingRouter || allowedAddress !== remote.allowedAddress || targetInterface.name !== remote.interfaceName
      || (input.bandwidthMode !== undefined && input.bandwidthMode !== row.bandwidth_mode)
      || (input.downloadLimitBps !== undefined && String(input.downloadLimitBps) !== String(row.download_limit_bps))
      || (input.uploadLimitBps !== undefined && String(input.uploadLimitBps) !== String(row.upload_limit_bps))
      || (input.bandwidthProfileId !== undefined && input.bandwidthProfileId !== row.bandwidth_profile_id)
      || (input.profileId !== undefined && input.profileId !== row.profile_id);
    let updated;
    if (changingRouter) {
      if (row.origin==="imported" || !row.private_key_encrypted) throw new Error("Imported peers cannot be moved across routers.");
      createdTargetId = await targetClient.createPeer({
        interfaceName:targetInterface.name,publicKey:row.public_key,allowedAddress,comment:input.description||"",
        persistentKeepalive:input.persistentKeepalive,presharedKey:row.preshared_key_encrypted?decryptSecret(row.preshared_key_encrypted):undefined,disabled:true,
      });
      updated=(await targetClient.getPeers()).find(peer=>peer.id===createdTargetId||peer.publicKey===row.public_key);
      if(!updated)throw new Error("The target router created the peer but did not return it during verification.");
      recoveryTarget={...updated,disabled:true};
      recoveryClientIp=clientIp;
      await sourceClient.deletePeer(remote.id);
      sourceDeleted = true;
      await operationStep(operationId, "source_peer", "succeeded", { action: "deleted", remoteId: remote.id });
    } else {
      await sourceClient.updatePeer(remote.id,{interfaceName:targetInterface.name,allowedAddress,comment:input.description||"",persistentKeepalive:input.persistentKeepalive,
        disabled:holdUntilVerified ? true : undefined});
      sameRouterMutated=true;
      updated=(await sourceClient.getPeers()).find(peer=>peer.id===remote.id);
    }
    if (!updated) throw new ReconciliationConflictError("The peer disappeared from the router while it was being updated.");
    // The target stays disabled during a router move until the account policy is verified.
    const finalRemotePeers=(await targetClient.getPeers()).filter(peer=>peer.publicKey!==row.public_key);
    await withTransaction(async (db) => {
      const pool=await lockPoolForPeer(db,input.poolId,input.routerId,input.interfaceId);
      const confirmedClientIp=await choosePoolAddress(db,pool,finalRemotePeers,clientIp,row.id);
      const locked=(await db.query<MutablePeerRow>("SELECT * FROM peers WHERE id=$1 FOR UPDATE",[peerId])).rows[0];
      const quota=await quotaConfiguration(locked,input,db);
      const disabled=holdUntilVerified || locked.disabled;
      const disabledReason=holdUntilVerified && !locked.disabled ? "bandwidth" : locked.disabled_reason;
      const usageWhenDisabled=quota.usageWhenDisabled;
      if (quota.archive) {
        await db.query(
          `INSERT INTO quota_period_history(peer_id,quota_period,configured_limit_bytes,rx_bytes,tx_bytes,
           period_started_at,period_ended_at,quota_reached_at,usage_when_disabled,reset_reason)
           VALUES($1,$2,$3,$4,$5,$6,now(),$7,$8,$9)`,
          [peerId,row.quota_period,row.quota_limit_bytes,row.period_rx_bytes,row.period_tx_bytes,row.quota_period_started_at,
            row.quota_reached_at,row.quota_usage_when_disabled,quota.archive],
        );
      }
      await db.query(
      `UPDATE peers SET name=$2,description=$3,allowed_address=$4,client_allowed_ips=$5,dns_server=$6,
       persistent_keepalive=$7,mtu=$8,expires_at=$9,endpoint_override=$10,endpoint_port_override=$11,
       remote_fingerprint=$12,last_remote_state=$13,conflict_type=NULL,conflict_details=NULL,last_synced_at=now(),updated_at=now(),
       quota_limit_bytes=$14,quota_period=$15,quota_period_started_at=$16,quota_period_ends_at=$17,
       period_rx_bytes=$18,period_tx_bytes=$19,quota_reached_at=$20,quota_usage_when_disabled=$21,quota_bypass_until=$22,
       disabled=$23,disabled_reason=$24,router_id=$25,interface_id=$26,pool_id=$27,client_ip=$28,remote_id=$29,
       last_observed_rx_bytes=CASE WHEN $30 THEN $31 ELSE last_observed_rx_bytes END,
       last_observed_tx_bytes=CASE WHEN $30 THEN $32 ELSE last_observed_tx_bytes END,
       rx_bytes=CASE WHEN $30 THEN $31 ELSE rx_bytes END,tx_bytes=CASE WHEN $30 THEN $32 ELSE tx_bytes END,
       last_counter_observed_at=CASE WHEN $30 THEN now() ELSE last_counter_observed_at END,
       profile_id=$33,bandwidth_mode=$34,bandwidth_profile_id=$35,download_limit_bps=$36,upload_limit_bps=$37,
       burst_download_bps=$38,burst_upload_bps=$39,burst_time_seconds=$40,lifecycle_status='active',sync_state='synced'
       WHERE id=$1`,
      [peerId,input.name,input.description || null,allowedAddress,input.clientAllowedIps,input.dnsServer,
        input.persistentKeepalive,input.mtu,input.expiresAt===undefined?locked.expires_at:input.expiresAt,input.endpointOverride || null,input.endpointPortOverride || null,
        remotePeerFingerprint(updated),JSON.stringify({ ...updated, rxBytes: updated.rxBytes.toString(), txBytes: updated.txBytes.toString() }),
        quota.limit?.toString() ?? null,quota.period,quota.start,quota.end,quota.periodRx.toString(),quota.periodTx.toString(),
        quota.reachedAt,usageWhenDisabled?.toString() ?? null,quota.bypassUntil,disabled,disabledReason,input.routerId,input.interfaceId,input.poolId,confirmedClientIp,updated.id,
        changingRouter,updated.rxBytes.toString(),updated.txBytes.toString(),input.profileId===undefined?locked.profile_id:input.profileId,input.bandwidthMode??locked.bandwidth_mode,
        input.bandwidthProfileId===undefined?locked.bandwidth_profile_id:input.bandwidthProfileId,input.downloadLimitBps===undefined?locked.download_limit_bps:input.downloadLimitBps?.toString()??null,
        input.uploadLimitBps===undefined?locked.upload_limit_bps:input.uploadLimitBps?.toString()??null,input.burstDownloadBps===undefined?locked.burst_download_bps:input.burstDownloadBps?.toString()??null,
        input.burstUploadBps===undefined?locked.burst_upload_bps:input.burstUploadBps?.toString()??null,input.burstTimeSeconds===undefined?locked.burst_time_seconds:input.burstTimeSeconds??null],
      );
      await releasePeerPoolAddress(db,peerId);
      await claimPoolAddress(db,pool,confirmedClientIp,peerId,input.name);
    });
    databaseCommitted=true;
    await operationStep(operationId, "database_state", "succeeded", { routerId: input.routerId, interfaceId: input.interfaceId, clientIp });
    if(changingRouter) await reconcileRemovedPeerQueues(sourceClient,row.router_id,peerId);
    const bandwidth=await applyPeerBandwidth(peerId);
    await reconcileWireguardPolicy(input.routerId,peerId,targetClient);

    await operationStep(operationId,"bandwidth","succeeded",{action:bandwidth.action,source:bandwidth.policy.source});
    if(row.private_key_encrypted)await refreshPeerQr(peerId);
    await finishOperation(operationId,"completed",{routerId:input.routerId,clientIp});
  } catch(error) {
    if(!databaseCommitted&&sameRouterMutated&&originalRemote){
      await sourceClient.updatePeer(originalRemote.id,{interfaceName:originalRemote.interfaceName,allowedAddress:originalRemote.allowedAddress,comment:originalRemote.comment||"",persistentKeepalive:originalRemote.persistentKeepalive,disabled:originalRemote.disabled}).catch(()=>undefined);
    }
    if(!databaseCommitted&&createdTargetId&&!sourceDeleted)await targetClient.deletePeer(createdTargetId).catch(()=>undefined);
    if(!databaseCommitted&&sourceDeleted&&recoveryTarget&&recoveryClientIp){
      const recovery={...recoveryTarget,disabled:true};
      const recoveryIp=recoveryClientIp;
      await targetClient.updatePeer(recovery.id,{disabled:true}).catch(()=>undefined);
      await withTransaction(async db=>{
        const pool=await lockPoolForPeer(db,input.poolId,input.routerId,input.interfaceId);
        await releasePeerPoolAddress(db,row.id);
        await db.query(`UPDATE peers SET router_id=$2,interface_id=$3,pool_id=$4,remote_id=$5,client_ip=$6,allowed_address=$7,
          disabled=true,disabled_reason='manual',remote_fingerprint=$8,last_remote_state=$9,conflict_type=NULL,conflict_details=NULL,updated_at=now() WHERE id=$1`,
        [row.id,input.routerId,input.interfaceId,input.poolId,recovery.id,recoveryIp,recovery.allowedAddress,remotePeerFingerprint(recovery),JSON.stringify({...recovery,rxBytes:recovery.rxBytes.toString(),txBytes:recovery.txBytes.toString()})]);
        await claimPoolAddress(db,pool,recoveryIp,row.id,row.name);
      }).catch(()=>undefined);
    }
    if(databaseCommitted){
      await query("UPDATE peers SET lifecycle_status='needs_reconciliation',sync_state='error',updated_at=now() WHERE id=$1",[peerId]).catch(()=>undefined);
    }
    await failOperation(operationId,error,databaseCommitted||sourceDeleted||sameRouterMutated?"needs_reconciliation":"failed",
      {databaseCommitted,sourceDeleted,createdTargetId,targetRouterId:input.routerId}).catch(()=>undefined);
    throw error;
  } finally {
    await sourceClient.close();
    if(changingRouter)await targetClient.close();
  }
}

export async function regeneratePeerKeys(peerId: string, usePresharedKey: boolean, userId?:string) {
  const row = await mutablePeer(peerId);
  const operationId=await startOperation({type:"peer_key_rotation",routerId:row.router_id,peerId,userId:userId??null});
  const router = await getRouter(row.router_id);
  const client = clientForRouter(router);
  let remoteMutated=false;let databaseCommitted=false;
  try {
    const remote = await assertCurrentRemote(client, row);
    const keys = generateWireGuardKeys(usePresharedKey);
    await client.updatePeer(remote.id, { publicKey: keys.publicKey, presharedKey: keys.presharedKey ?? "" });
    remoteMutated=true;
    const updated = (await client.getPeers()).find((peer) => peer.id === remote.id || peer.publicKey === keys.publicKey);
    if (!updated) throw new Error("RouterOS did not return the regenerated peer during verification.");
    await query(
      `UPDATE peers SET public_key=$2,private_key_encrypted=$3,preshared_key_encrypted=$4,
       remote_fingerprint=$5,last_remote_state=$6,conflict_type=NULL,conflict_details=NULL,last_synced_at=now(),updated_at=now() WHERE id=$1`,
      [peerId,keys.publicKey,encryptSecret(keys.privateKey),keys.presharedKey ? encryptSecret(keys.presharedKey) : null,
        remotePeerFingerprint(updated),JSON.stringify({ ...updated, rxBytes: updated.rxBytes.toString(), txBytes: updated.txBytes.toString() })],
    );
    databaseCommitted=true;await operationStep(operationId,"router_and_database_keys","succeeded");
    await refreshPeerQr(peerId);
    await operationStep(operationId,"credential_material","succeeded",{previousConfigurationInvalidated:true});await finishOperation(operationId,"completed");
  } catch(error) {
    let rollbackFailed=false;
    if(remoteMutated&&!databaseCommitted){try{const current=(await client.getPeers()).find(peer=>peer.id===row.remote_id);if(current)await client.updatePeer(current.id,{publicKey:row.public_key,presharedKey:row.preshared_key_encrypted?decryptSecret(row.preshared_key_encrypted):""})}catch{rollbackFailed=true}}
    if(rollbackFailed)await query("UPDATE peers SET lifecycle_status='needs_reconciliation',sync_state='error',updated_at=now() WHERE id=$1",[peerId]).catch(()=>undefined);
    await failOperation(operationId,error,rollbackFailed||databaseCommitted?"needs_reconciliation":"failed",{remoteMutated,databaseCommitted,rollbackFailed}).catch(()=>undefined);throw error;
  } finally { await client.close(); }
}

type MutablePeerRow = {
  origin:"managed"|"imported";
  parent_peer_id:string|null;lifecycle_status:string;
  id:string;name:string;description:string|null;router_id:string;interface_id:string;pool_id:string|null;remote_id:string|null;public_key:string;private_key_encrypted:string|null;preshared_key_encrypted:string|null;client_ip:string|null;allowed_address:string;remote_fingerprint:string|null;created_at:Date;
  lifetime_rx_bytes:string;lifetime_tx_bytes:string;
  profile_id:string|null;bandwidth_mode:"default"|"unlimited"|"custom"|"profile";bandwidth_profile_id:string|null;download_limit_bps:string|null;upload_limit_bps:string|null;burst_download_bps:string|null;burst_upload_bps:string|null;burst_time_seconds:number|null;
  disabled:boolean;expired:boolean;expires_at:Date|null;disabled_reason:"manual"|"expired"|"quota"|null;
  quota_limit_bytes:string|null;quota_period:QuotaPeriod|null;quota_period_started_at:Date|null;quota_period_ends_at:Date|null;
  period_rx_bytes:string;period_tx_bytes:string;quota_reached_at:Date|null;quota_usage_when_disabled:string|null;quota_bypass_until:Date|null;
};
async function mutablePeer(peerId: string) {
  const result = await query<MutablePeerRow>("SELECT * FROM peers WHERE id=$1", [peerId]);
  if (!result.rows[0]) throw new Error("Peer not found.");
  return result.rows[0];
}
async function assertCurrentRemote(client: RouterOsClient, row: MutablePeerRow) {
  const remote = (await client.getPeers()).find((peer) => peer.id === row.remote_id || peer.publicKey === row.public_key);
  if (!remote) throw new ReconciliationConflictError("This peer was deleted outside the application. Synchronize before making changes.");
  const fingerprint = remotePeerFingerprint(remote);
  if (row.remote_fingerprint && fingerprint !== row.remote_fingerprint) {
    throw new ReconciliationConflictError("This peer changed on the MikroTik after the last synchronization. Review the conflict before overwriting it.", remote);
  }
  return remote;
}

function replaceClientAddress(existing:string,clientIp:string) {
  const addresses=existing.split(",").map(value=>value.trim()).filter(Boolean);
  if(addresses.length===0)return`${clientIp}/32`;
  addresses[0]=`${clientIp}/32`;
  return addresses.join(",");
}

async function quotaConfiguration(row:MutablePeerRow,input:UpdatePeerInput,db:PoolClient) {
  const oldLimit = row.quota_limit_bytes ? BigInt(row.quota_limit_bytes) : null;
  const limit = input.quotaBytes === undefined ? oldLimit : input.quotaBytes;
  const period = limit ? (input.quotaPeriod ?? row.quota_period ?? "monthly") : null;
  const adding = !oldLimit && Boolean(limit);
  const removing = Boolean(oldLimit) && !limit;
  const periodChanged = Boolean(oldLimit && limit && row.quota_period !== period);
  const limitChanged = oldLimit !== limit;
  const reset = adding || periodChanged;
  const archive = row.quota_period_started_at && (removing || periodChanged)
    ? (removing ? "limit_removed" : "configuration_changed") as "limit_removed" | "configuration_changed"
    : null;
  if (!limit || !period) {
    const periodRx=removing?0n:BigInt(row.period_rx_bytes),periodTx=removing?0n:BigInt(row.period_tx_bytes);
    return { limit:null,period:null,start:null,end:null,periodRx,periodTx,used:periodRx+periodTx,reachedAt:null,usageWhenDisabled:null,bypassUntil:null,archive };
  }
  let start = row.quota_period_started_at;
  let end = row.quota_period_ends_at;
  let periodRx = BigInt(row.period_rx_bytes);
  let periodTx = BigInt(row.period_tx_bytes);
  if (reset || !start) {
    const window = quotaPeriodWindow(new Date(), period, await getQuotaPolicy(db));
    start = window.start;
    end = window.end;
    periodRx = 0n;
    periodTx = 0n;
  }
  const used = periodRx + periodTx;
  const reached = used >= limit;
  return {
    limit,period,start,end,periodRx,periodTx,used,
    reachedAt:reached ? row.quota_reached_at ?? new Date() : null,
    usageWhenDisabled:reached && row.disabled_reason === "quota" ? used : null,
    bypassUntil:limitChanged || periodChanged ? null : row.quota_bypass_until,
    archive,
  };
}

export async function resetPeerQuotaUsage(peerId:string) {
  const peer=await mutablePeer(peerId);
  if (peer.parent_peer_id) throw new Error("Reset shared usage on the primary account.");
  const old=await getAccountPolicyState(database,peer.router_id,peerId);
  await resetAccountUsage(peer.router_id,peerId);
  await reconcileWireguardPolicy(peer.router_id,peerId);
  return {previousUsageBytes:(BigInt(old.period_rx_bytes)+BigInt(old.period_tx_bytes)).toString(),newUsageBytes:"0",period:old.quota_period};
}

export async function temporarilyReenablePeer(peerId:string,minutes=60) {
  const peer=await mutablePeer(peerId);
  if (peer.parent_peer_id) throw new Error("Apply the temporary override on the primary account.");
  const result=await withTransaction(async db=>{
    const locked=(await db.query<MutablePeerRow>("SELECT * FROM peers WHERE id=$1 FOR UPDATE",[peerId])).rows[0];
    await db.query("SELECT 1 FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[peer.router_id,peerId]);
    const p=await getAccountPolicyState(db,peer.router_id,peerId);
    if (p.blocked_reason!=="quota" || locked.disabled_reason==="manual") throw new Error("Only an account blocked by quota can receive a temporary override.");
    const until=new Date(Date.now()+minutes*60_000);
    await db.query("UPDATE peers SET quota_bypass_until=$2 WHERE id=$1",[peerId,until]);
    return {until:until.toISOString(),usageBytes:(BigInt(p.period_rx_bytes)+BigInt(p.period_tx_bytes)).toString(),limitBytes:p.quota_limit_bytes};
  });
  await reconcileWireguardPolicy(peer.router_id,peerId);
  return result;
}
