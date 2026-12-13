import { isIPv4 } from "node:net";
import type { PoolClient } from "pg";
import { z } from "zod";
import { query, withTransaction } from "@/lib/db";
import { redactError } from "@/lib/security";
import { isPpp, type AccessProtocol, type PppService } from "@/lib/vpn-protocols";
import { allowedAddressOwnsIp } from "@/lib/ip-cidr";
import { getEffectivePeerBandwidth } from "./bandwidth-service";
import { syncFairQueues, type AccountCap, type LegacyQueueProof, type QueueInventory, type SubscriberTargets } from "./fair-queues";
import { desiredSimpleQueue, type EffectiveBandwidthPolicy } from "./bandwidth";
import { clientForRouter, getRouter } from "./router-repository";
import type { RouterOsClient } from "./routeros";

const rate = z.string().regex(/^[1-9]\d{0,14}$/).nullable().default(null);
export const fairSharingSchema = z.object({enabled:z.boolean(), uploadBps:rate, downloadBps:rate})
  .refine(v => Boolean(v.uploadBps) === Boolean(v.downloadBps), {message:"Provide both link rates or leave both unlimited."});
type FairConfig = z.infer<typeof fairSharingSchema>;
type AccountPolicy = {id:string; router_id:string; peer_id:string|null; bandwidth_mode:"default"|"unlimited"|"custom"|null; upload_limit_bps:string|null; download_limit_bps:string|null};
type WireGuardMember = {peer_id:string|null; public_key:string|null; lifecycle_status:string|null; client_ip:string|null; interface_name:string|null};
type Account = AccountPolicy & WireGuardMember & {name:string; quota_limit_bytes:string|null};
type BandwidthStatus = {id:string; capped:boolean; metered:boolean; problems:string[]; boundGrants:string[]};
const policyFields = "a.router_id,v.bandwidth_mode,v.upload_limit_bps,v.download_limit_bps";
async function accountLimit(account:AccountPolicy, db?:PoolClient, peerPolicy?:EffectiveBandwidthPolicy):Promise<AccountCap|undefined> {
  if (account.bandwidth_mode === "unlimited") return;
  if (account.bandwidth_mode === "custom") {
    if (!account.upload_limit_bps || !account.download_limit_bps) throw new Error("Custom account bandwidth requires both upload and download limits.");
    return {uploadBps:account.upload_limit_bps, downloadBps:account.download_limit_bps};
  }
  if (!account.peer_id) {
    const inherited = (await (db?.query.bind(db) ?? query)<AccountCap>(`SELECT
      CASE WHEN r.default_bandwidth_mode='custom' THEN r.default_upload_bps::text ELSE s.value->>'uploadBps' END AS "uploadBps",
      CASE WHEN r.default_bandwidth_mode='custom' THEN r.default_download_bps::text ELSE s.value->>'downloadBps' END AS "downloadBps"
      FROM routers r LEFT JOIN settings s ON s.key='bandwidth_defaults' WHERE r.id=$1 AND (r.default_bandwidth_mode='custom'
      OR (r.default_bandwidth_mode='global' AND s.value->>'mode'='custom'))`,[account.router_id])).rows[0];
    return inherited?.uploadBps && inherited.downloadBps ? inherited : undefined;
  }
  const peer = peerPolicy ?? await getEffectivePeerBandwidth(account.peer_id, db);
  if (peer.uploadBps && peer.downloadBps) return {uploadBps:peer.uploadBps.toString(),downloadBps:peer.downloadBps.toString()};
}

export async function getAccountCap(routerId:string, accountId:string, db?:PoolClient) {
  const account = (await (db?.query.bind(db) ?? query)<AccountPolicy>(`SELECT a.id,a.peer_id,${policyFields}
    FROM vpn_accounts a LEFT JOIN vpn_account_policies v ON v.router_id=a.router_id AND v.account_id=a.id
    WHERE a.router_id=$1 AND a.id=$2`,[routerId,accountId])).rows[0];
  return account ? accountLimit(account,db) : undefined;
}

export async function accountNeedsCap(routerId:string,accountId:string,db?:PoolClient) {
  return Boolean(await getAccountCap(routerId,accountId,db));
}

async function verifiedCapTarget(routerId:string,accountId:string,cap:AccountCap,db?:PoolClient) {
  const marker = `wg-control:fair:${routerId}:cap-${accountId}`;
  const row = (await (db?.query.bind(db) ?? query)<{shape:{target:string;maxLimit:string}|null}>(`SELECT (j.intended->>$3)::jsonb AS shape FROM router_fair_queue_journals j
    JOIN vpn_account_policies v ON v.router_id=j.router_id WHERE j.router_id=$1 AND v.account_id=$2 AND v.bandwidth_verified_at IS NOT NULL`,
    [routerId,accountId,marker])).rows[0];
  return row?.shape?.maxLimit === cap.uploadBps + "/" + cap.downloadBps ? row.shape.target.split(",") : [];
}

export async function isWireGuardBandwidthReady(routerId:string,accountId:string,ip:string|null,db?:PoolClient) {
  const cap=await getAccountCap(routerId,accountId,db);
  return !cap || Boolean(ip && (await verifiedCapTarget(routerId,accountId,cap,db)).includes(ip.split("/")[0]+"/32"));
}
export async function isPppBandwidthReady(routerId:string,accountId:string,grantId:string,db?:PoolClient) {
  const cap=await getAccountCap(routerId,accountId,db);
  if (cap && !(await verifiedCapTarget(routerId,accountId,cap,db)).length) return false;
  const policy=(await (db?.query.bind(db) ?? query)<{metered:boolean;bound:boolean}>(`SELECT quota_limit_bytes IS NOT NULL AS metered,
    $3::uuid=ANY(bandwidth_bound_grants) AS bound FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2`,[routerId,accountId,grantId])).rows[0];
  return Boolean(policy && ((!cap && !policy.metered) || policy.bound));
}
type Grant = {id:string; request_id:string; protocol:AccessProtocol; profile:string; login:string;connection_held:boolean};
type Result = FairConfig & {accountCount:number;lastAppliedAt:Date|null;lastError:string|null;warnings:string[]};
const disabled:Result = {enabled:false,downloadBps:null,uploadBps:null,accountCount:0,lastAppliedAt:null,lastError:null,warnings:[]};
const statusFields = 'enabled,upload_bps "uploadBps",download_bps "downloadBps",account_count "accountCount",last_applied_at "lastAppliedAt",last_error "lastError",warnings';
const asYes = (value:string | undefined) => ["true","1","yes"].includes(value ?? "");

export async function getFairSharing(routerId:string):Promise<Result> {
  const result = await query<Result>("SELECT " + statusFields + " FROM router_fair_sharing WHERE router_id=$1",[routerId]);
  return result.rows[0] ?? {...disabled};
}

export async function updateFairSharing(routerId:string, config:FairConfig) {
  await getRouter(routerId);
  await withTransaction(async db => {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["fair-queues:" + routerId]);
    await db.query(`INSERT INTO router_fair_sharing(router_id,enabled,upload_bps,download_bps) VALUES ($1,$2,$3,$4)
      ON CONFLICT(router_id) DO UPDATE SET enabled=excluded.enabled,upload_bps=excluded.upload_bps,download_bps=excluded.download_bps`,
      [routerId, config.enabled, config.uploadBps, config.downloadBps]);
  });
  await reconcileFairSharing(routerId);
  return getFairSharing(routerId);
}

// The companion explicitly advertises only operator-reserved, locally bound secondary addresses.
// The per-router allocation lock serializes check-ins without holding a lock on the settings/status row.
export async function getFairEgressAssignments(routerId:string, accountIds:string[], reportedAddresses:string[], db?:PoolClient, appliedEgress?:Record<string,string>):Promise<Map<string,string|null>> {
  if (!db) return withTransaction(tx => getFairEgressAssignments(routerId,accountIds,reportedAddresses,tx,appliedEgress));
  const result = new Map<string,string|null>();
  await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["fair-egress:" + routerId]);
  const config = await db.query("SELECT enabled FROM router_fair_sharing WHERE router_id=$1",[routerId]);
  const fairEnabled = Boolean(config.rows[0]?.enabled);
  const candidates = new Set(reportedAddresses.filter(ip => isIPv4(ip) && !ip.startsWith("127.") && ip !== "0.0.0.0"));
  if (appliedEgress && candidates.size) {
    // Deletion of a revoking grant follows the companion's drained acknowledgement.
    // Wait until the old queue is reconciled away AND the companion no longer reports the address before reuse.
    await db.query(`DELETE FROM vpn_fair_egress a WHERE router_id=$1 AND NOT ready AND NOT (host(address)=ANY($2::text[]))
      AND NOT EXISTS (SELECT 1 FROM vpn_grants g WHERE g.router_id=a.router_id AND g.request_id=a.account_id
      AND g.protocol IN ('vless','vmess'))`,[routerId,Object.values(appliedEgress)]);
  }
  if (!accountIds.length) return result;
  const taken = (await db.query<{account_id:string;ip:string;ready:boolean}>("SELECT account_id,host(address) ip,ready FROM vpn_fair_egress WHERE router_id=$1",[routerId])).rows;
  const byAccount = new Map(taken.map(row => [row.account_id,row]));
  const used = new Set(taken.map(row => row.ip));
  const free = [...candidates].filter(ip => !used.has(ip)).sort();
  const accounts = (await db.query<AccountPolicy>(
    `SELECT a.id,a.peer_id,${policyFields} FROM vpn_accounts a LEFT JOIN vpn_account_policies v ON v.router_id=a.router_id AND v.account_id=a.id
    WHERE a.router_id=$1 AND a.id=ANY($2::uuid[]) ORDER BY a.id`, [routerId,[...new Set(accountIds)]])).rows;
  for (const account of accounts) {
    const cap=await accountLimit(account,db);
    if (!fairEnabled && !cap) continue;
    const existing = byAccount.get(account.id);
    // Keep an existing active alias stable across retries and temporarily missing advertisements.
    if (existing) {
      const confirmed=existing.ready && candidates.has(existing.ip)
        && (!cap || (await verifiedCapTarget(routerId,account.id,cap,db)).includes(existing.ip+"/32"));
      result.set(account.id,confirmed ? existing.ip : null);
      continue;
    }
    const next = free.shift();
    result.set(account.id,null);
    if (next) await db.query("INSERT INTO vpn_fair_egress(router_id,account_id,address) VALUES($1,$2,$3::inet)",[routerId,account.id,next]);
  }
  return result;
}


const bindingName = (id:string) => "wg-ppp-" + id;
const bindingMarker = (routerId:string, id:string) => "wg-control:binding:" + routerId + ":" + id;

async function getAccountTargets(client:RouterOsClient, routerId:string, db:PoolClient, fairEnabled:boolean) {
  const accounts = (await db.query<Account>(`SELECT a.id,a.name,a.peer_id,p.public_key,p.lifecycle_status,
    host(p.client_ip::inet) client_ip,i.name interface_name,v.quota_limit_bytes,${policyFields}
    FROM vpn_accounts a LEFT JOIN peers p ON a.peer_id=p.id LEFT JOIN wireguard_interfaces i ON i.id=p.interface_id
    LEFT JOIN vpn_account_policies v ON v.router_id=a.router_id AND v.account_id=a.id WHERE a.router_id=$1`,[routerId])).rows;
  const devices = (await db.query<WireGuardMember & {parent_peer_id:string}>(`SELECT p.parent_peer_id,p.id peer_id,p.public_key,p.lifecycle_status,
    host(p.client_ip::inet) client_ip,i.name interface_name FROM peers p JOIN wireguard_interfaces i ON i.id=p.interface_id
    WHERE p.router_id=$1 AND p.parent_peer_id IS NOT NULL ORDER BY p.id`,[routerId])).rows;
  const grants = (await db.query<Grant>(`SELECT id,request_id,protocol,profile,login,connection_held FROM vpn_grants WHERE router_id=$1
    AND state IN ('active','pending','revoking')`, [routerId])).rows;
  const aliases = (await db.query<{account_id:string;ip:string}>("SELECT account_id,host(address) ip FROM vpn_fair_egress WHERE router_id=$1",[routerId])).rows;
  const proxyIp = new Map(aliases.map(row => [row.account_id,row.ip]));
  const legacy = (await db.query<LegacyQueueProof>(`SELECT m.ownership_comment AS comment,m.remote_id AS id,m.fingerprint
    FROM managed_router_objects m JOIN peers p ON m.peer_id=p.id
    WHERE m.router_id=$1 AND m.object_type='simple_queue' AND m.ownership_comment='wireguard-control:peer:'||p.id::text
    AND m.fingerprint IS NOT NULL AND m.remote_id IS NOT NULL`,[routerId])).rows;
  // A marker alone never grants permission to replace a queue. Include known peer
  // markers with missing historical proof so an existing queue is reported even on clear.
  for (const account of accounts) {
    if (!account.peer_id) continue;
    const comment = "wireguard-control:peer:" + account.peer_id;
    if (!legacy.some(queue => queue.comment === comment)) legacy.push({comment,id:"",fingerprint:""});
  }
  const remotePeers = await client.getPeers();
  const peers = new Map(remotePeers.map(peer => [peer.publicKey,peer]));
  const routerIps = new Set(aliases.length ? (await client.getAddresses()).map(address => address.address.split("/")[0]) : []);
  const warnings:string[] = [];
  const targets:SubscriberTargets[] = [];
  const readyAliases:string[] = [];
  const statuses:BandwidthStatus[] = [];
  const retainedBindings:string[] = [];
  const ppp = grants.filter(grant => isPpp(grant.protocol));
  const [profiles, secrets] = ppp.length ? await Promise.all([client.pppShapingProfiles(), client.listPppSecrets()]) : [[],[]];
  const services = new Set(ppp.map(grant => grant.protocol as PppService));
  const bindings = new Map(await Promise.all([...services].map(async protocol => [protocol,await client.pppBindings(protocol)] as const)));
  for (const account of accounts) {
    const peerPolicy = account.peer_id ? await getEffectivePeerBandwidth(account.peer_id,db) : undefined;
    const cap = await accountLimit(account,db,peerPolicy);
    const status:BandwidthStatus = {id:account.id,capped:Boolean(cap),metered:Boolean(account.quota_limit_bytes),problems:[],boundGrants:[]};
    statuses.push(status);
    const needsQueue = Boolean(cap) || fairEnabled;
    if (!needsQueue && !status.metered) continue;
    const warn = (message:string) => { warnings.push(account.name + ": " + message); status.problems.push(message); };
    const ids = new Set<string>();
    const interfaces = new Set<string>();
    // Every key contributes targets to the same subscriber, including staged
    // devices whose addresses must be covered before RouterOS enables them.
    for (const device of [account,...devices.filter(d=>d.parent_peer_id===account.id)]) {
      const remote = device.public_key ? peers.get(device.public_key) : undefined;
      if (needsQueue && remote && (cap || !remote.disabled) && ["active","creating","needs_reconciliation"].includes(device.lifecycle_status ?? "")) {
        const addresses = remote.allowedAddress.split(",").map(value => value.trim());
        const hosts = addresses.filter(value => isIPv4(value.replace(/\/32$/, "")));
        for (const value of hosts) ids.add(value);
        if (hosts.length) interfaces.add(remote.interfaceName);
        if (hosts.length !== addresses.length) {
          const message = "Routed WireGuard subnets or IPv6 need a dedicated traffic classifier.";
          if (cap) throw new Error(account.name + ": " + message);
          warn(message);
        }
      } else if (cap && device.lifecycle_status === "creating" && device.client_ip && isIPv4(device.client_ip)) {
        ids.add(device.client_ip);
        if (device.interface_name) interfaces.add(device.interface_name);
      } else if (cap && device.peer_id && device.lifecycle_status === "active" && !remote) {
        warn("The managed WireGuard peer was not present on RouterOS.");
        const index=legacy.findIndex(row=>row.comment==="wireguard-control:peer:"+device.peer_id);
        if (index!==-1) legacy.splice(index,1);
      }
    }
    const accountGrants = grants.filter(grant => grant.request_id === account.id);
    if (needsQueue && accountGrants.some(g => !isPpp(g.protocol))) {
      const ip = proxyIp.get(account.id);
      if (ip) {
        if (routerIps.has(ip) || remotePeers.some(peer => allowedAddressOwnsIp(peer.allowedAddress, ip))) {
          throw new Error("Reserved proxy alias " + ip + " overlaps a router address or an existing WireGuard route.");
        }
        ids.add(ip);
        readyAliases.push(account.id);
      } else {
        warn("Waiting for a reserved proxy egress address.");
      }
    }
    for (const grant of accountGrants) {
      if (!isPpp(grant.protocol)) continue;
      const marker = "wg-control:access:" + grant.id;
      const secret = secrets.find(s => s.name === grant.login && (s.comment === marker || s.comment === marker + ":policy") && s.service === grant.protocol);
      // A full account can free a slot on the next poll. Keep its idle
      // device's persistent interface and queue target ready for login.
      const held = grant.connection_held && secret?.comment === marker + ":policy";
      if (!secret || (!cap && !status.metered && !held && asYes(secret.disabled))) {
        if ((cap || status.metered) && !secret) warn("Waiting for the managed " + grant.protocol + " login on RouterOS.");
        continue;
      }
      const profile = profiles.find(p => p.name === secret.profile);
      const profileLimit = Boolean(profile?.["rate-limit"] && profile["rate-limit"] !== "0/0");
      if (profileLimit && cap) warn("The " + grant.protocol + " profile already has a rate-limit. Choose a dedicated profile with no rate-limit for aggregate account shaping.");
      if (profileLimit && (cap || !status.metered)) continue;
      // A server-side static user binding remains an interface even when the PPP client disconnects.
      // With only-one=yes, simultaneous logins cannot bypass it via additional dynamic interfaces.
      if (!profile || !asYes(profile["only-one"])) {
        warn("Choose a PPP profile with only-one=yes for account shaping or quota accounting on " + grant.protocol + ".");
        continue;
      }
      const rows = bindings.get(grant.protocol)!;
      const bound = rows.filter(row => row.user === grant.login && !asYes(row.dynamic));
      if (bound.length > 1 || bound.some(row => asYes(row.disabled))) {
        warn("Review conflicting or disabled PPP bindings on " + grant.protocol + ".");
        continue;
      }
      let binding = bound[0];
      if (!binding) {
        const name = bindingName(grant.id);
        const comment = bindingMarker(routerId,grant.id);
        if (rows.some(row => row.name === name)) throw new Error("PPP binding name already in use.");
        // Persist intent before creating the external interface so a process restart can clean it up.
        await query("INSERT INTO router_fair_ppp_bindings(router_id,grant_id,protocol) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",[routerId,grant.id,grant.protocol]);
        await client.createPppBinding(grant.protocol, {name,user:grant.login,comment});
        binding = (await client.pppBindings(grant.protocol)).find(row => row.name === name && row.user === grant.login && row.comment === comment)!;
        if (!binding) throw new Error("RouterOS did not confirm the subscriber PPP binding.");
      }
      if (rows.some(row => row.user === grant.login && asYes(row.dynamic) && asYes(row.running))) {
        warn("Reconnect the existing " + grant.protocol + " session to its account queue interface.");
      } else {
        status.boundGrants.push(grant.id);
      }
      retainedBindings.push(grant.id);
      if (needsQueue && !profileLimit) {
        ids.add(binding.name);
        interfaces.add(binding.name);
      }
    }
    if (ids.size) {
      const member:SubscriberTargets = {id:account.id,targets:[...ids],interfaces:[...interfaces],cap};
      if (cap && account.peer_id && account.client_ip && peerPolicy) {
        const wg = desiredSimpleQueue({id:account.peer_id,name:account.name,clientIp:account.client_ip},peerPolicy);
        if (wg && peerPolicy.uploadBps && peerPolicy.downloadBps) {
          if (peerPolicy.uploadBps < BigInt(cap.uploadBps) || peerPolicy.downloadBps < BigInt(cap.downloadBps)) member.peerLimit = wg;
          else if (account.bandwidth_mode === "default" && wg.burstLimit !== "0/0")
            member.inheritedBurst = {burstLimit:wg.burstLimit,burstThreshold:wg.burstThreshold,burstTime:wg.burstTime};
        }
      }
      targets.push(member);
    }
  }

  return {targets,warnings,readyAliases,statuses,retainedBindings,legacy};
}

async function cleanBindings(client:RouterOsClient, routerId:string, db:PoolClient, retained:string[]) {
  const remove = (await db.query<{grant_id:string;protocol:PppService}>(`SELECT grant_id,protocol FROM router_fair_ppp_bindings b
    WHERE router_id=$1 AND NOT (grant_id=ANY($2::uuid[]))`, [routerId,retained])).rows;
  if (!remove.length) return false;
  const queues = await client.getSimpleQueues();
  const byService = new Map(await Promise.all([...new Set(remove.map(b => b.protocol))].map(async protocol => [protocol,await client.pppBindings(protocol)] as const)));
  let pending = false;
  for (const row of remove) {
    const b = byService.get(row.protocol)?.find(r => r.comment === bindingMarker(routerId,row.grant_id));
    if (b) {
      if (b.name !== bindingName(row.grant_id) || b.user !== row.protocol + "-" + row.grant_id.slice(0,12) || asYes(b.dynamic)) {
        throw new Error("Review externally changed PPP binding " + b.name + ".");
      }
      if (asYes(b.running) || queues.some(q => q.target.split(/[;,]/).some(s => s.trim() === b.name))) {
        pending = true;
        continue;
      }
      await client.deletePppBinding(row.protocol,b[".id"]);
    }
    await db.query("DELETE FROM router_fair_ppp_bindings WHERE router_id=$1 AND grant_id=$2",[routerId,row.grant_id]);
  }
  return pending;
}

export async function reconcileFairSharing(routerId:string):Promise<void> {
  await withTransaction(async db => {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["fair-queues:" + routerId]);
    await db.query("INSERT INTO router_fair_sharing(router_id) VALUES ($1) ON CONFLICT DO NOTHING",[routerId]);
    const cfg = (await db.query<Result>("SELECT " + statusFields + " FROM router_fair_sharing WHERE router_id=$1",[routerId])).rows[0];
    let client:RouterOsClient | undefined;
    try {
      const router = await getRouter(routerId);
      if (!router.enabled) throw new Error("Router is disabled.");
      client = clientForRouter(router);
      const {targets,warnings,readyAliases,statuses,retainedBindings,legacy} = await getAccountTargets(client,routerId,db,cfg.enabled);
      const previous = (await db.query<{baseline:QueueInventory;intended:QueueInventory}>(
        "SELECT baseline,intended FROM router_fair_queue_journals WHERE router_id=$1",[routerId])).rows[0];
      await syncFairQueues(client,routerId,targets,cfg,previous ? [previous.baseline,previous.intended] : [],async (baseline,intended) => {
        // Independent commit before network writes. The outer advisory lock serializes journal writers.
        await query(`INSERT INTO router_fair_queue_journals(router_id,baseline,intended) VALUES($1,$2,$3)
          ON CONFLICT(router_id) DO UPDATE SET baseline=excluded.baseline,intended=excluded.intended`,
          [routerId,JSON.stringify(baseline),JSON.stringify(intended)]);
      },legacy);
      for (const status of statuses) {
        const shaped = status.capped && targets.some(target => target.id === status.id);
        await db.query(`UPDATE vpn_account_policies SET bandwidth_verified_at=CASE WHEN $3::boolean THEN now() END,
          bandwidth_error=$4,bandwidth_bound_grants=$5 WHERE router_id=$1 AND account_id=$2`,
          [routerId,status.id,shaped,(status.capped || status.metered) && status.problems.length ? status.problems.join(" ") : null,status.boundGrants]);
      }
      if (legacy.some(row=>row.id)) await db.query(`DELETE FROM managed_router_objects WHERE router_id=$1 AND object_type='simple_queue'
        AND ownership_comment=ANY($2::text[])`,[routerId,legacy.filter(row=>row.id).map(row=>row.comment)]);
      await db.query(`UPDATE vpn_fair_egress SET ready=(account_id=ANY($2::uuid[]))
        WHERE router_id=$1 AND ready IS DISTINCT FROM (account_id=ANY($2::uuid[]))`,[routerId,readyAliases]);
      const cleanupPending = await cleanBindings(client,routerId,db,retainedBindings);
      await db.query(`UPDATE router_fair_sharing SET last_error=NULL,last_applied_at=now(),account_count=$2,warnings=$3,cleanup_pending=$4 WHERE router_id=$1`,
        [routerId,targets.filter(target=>!target.cap).length,warnings,cleanupPending]);
    } catch (error) {
      const message = redactError(error);
      await db.query("UPDATE router_fair_sharing SET last_error=$2 WHERE router_id=$1",[routerId,message]);
      await db.query("UPDATE vpn_account_policies SET bandwidth_verified_at=NULL,bandwidth_error=$2,bandwidth_bound_grants='{}' WHERE router_id=$1",[routerId,message]);
      await db.query("UPDATE vpn_fair_egress SET ready=false WHERE router_id=$1 AND ready",[routerId]);
    } finally { await client?.close(); }
  });
}

export async function reconcileRemovedPeerQueues(client:RouterOsClient,routerId:string,peerId:string) {
  const legacy = "wireguard-control:peer:"+peerId;
  const previous = (await client.getSimpleQueues()).filter(queue=>queue.comment===legacy);
  await reconcileFairSharing(routerId);
  const error = (await getFairSharing(routerId)).lastError;
  if (error) throw new Error(error);
  if ((await client.getSimpleQueues()).some(queue=>queue.comment===legacy)) throw new Error("Review unverified legacy WireGuard queue before releasing the address.");
  return previous.length;
}

export async function reconcileAllFairSharing() {
  const routers = await query<{router_id:string}>(`SELECT r.id AS router_id FROM routers r LEFT JOIN router_fair_sharing f ON r.id=f.router_id
    WHERE r.enabled AND (f.enabled OR f.last_error IS NOT NULL OR f.account_count>0 OR f.cleanup_pending
      OR EXISTS(SELECT 1 FROM vpn_account_policies v WHERE v.router_id=r.id AND (v.bandwidth_mode='custom'
        OR (v.bandwidth_mode='default' AND (r.default_bandwidth_mode='custom' OR (r.default_bandwidth_mode='global' AND
          EXISTS(SELECT 1 FROM settings s WHERE s.key='bandwidth_defaults' AND s.value->>'mode'='custom'))))))
      OR EXISTS(SELECT 1 FROM vpn_account_policies v JOIN vpn_grants g ON g.router_id=v.router_id AND g.request_id=v.account_id
        WHERE v.router_id=r.id AND v.quota_limit_bytes IS NOT NULL AND g.protocol IN ('l2tp','sstp','ovpn'))
      OR EXISTS(SELECT 1 FROM router_fair_ppp_bindings b WHERE b.router_id=r.id)
      OR EXISTS(SELECT 1 FROM managed_router_objects m WHERE m.router_id=r.id AND m.object_type='simple_queue')
      OR EXISTS(SELECT 1 FROM router_fair_queue_journals j WHERE j.router_id=r.id AND j.intended<>'{}'::jsonb)
      OR EXISTS(SELECT 1 FROM peers p LEFT JOIN peer_profiles pp ON p.profile_id=pp.id WHERE p.router_id=r.id
        AND p.bandwidth_mode IN ('custom','profile','default') AND (p.bandwidth_mode<>'default' OR p.bandwidth_profile_id IS NOT NULL
          OR pp.bandwidth_profile_id IS NOT NULL OR r.default_bandwidth_mode='custom' OR (r.default_bandwidth_mode='global'
          AND EXISTS(SELECT 1 FROM settings s WHERE s.key='bandwidth_defaults' AND s.value->>'mode'='custom')))))`);
  let failed=0;
  for (const row of routers.rows) {
    await reconcileFairSharing(row.router_id);
    if ((await getFairSharing(row.router_id)).lastError) failed++;
  }
  return {routers:routers.rowCount,failed};
}
