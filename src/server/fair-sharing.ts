import { isIPv4 } from "node:net";
import type { PoolClient } from "pg";
import { z } from "zod";
import { query, withTransaction } from "@/lib/db";
import { redactError } from "@/lib/security";
import { isPpp, type AccessProtocol, type PppService } from "@/lib/vpn-protocols";
import { allowedAddressOwnsIp } from "@/lib/ip-cidr";
import { getEffectivePeerBandwidth } from "./bandwidth-service";
import { syncFairQueues, type QueueInventory, type SubscriberTargets } from "./fair-queues";
import { clientForRouter, getRouter } from "./router-repository";
import type { RouterOsClient } from "./routeros";

const rate = z.string().regex(/^[1-9]\d{0,14}$/).nullable().default(null);
export const fairSharingSchema = z.object({enabled:z.boolean(), uploadBps:rate, downloadBps:rate})
  .refine(v => Boolean(v.uploadBps) === Boolean(v.downloadBps), {message:"Provide both link rates or leave both unlimited."});
type FairConfig = z.infer<typeof fairSharingSchema>;
type Account = {id:string; name:string; peer_id:string|null; public_key:string|null; lifecycle_status:string|null};
type Grant = {id:string; request_id:string; protocol:AccessProtocol; profile:string; login:string};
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
  if (!config.rows[0]?.enabled) return result;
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
  const accounts = (await db.query<{id:string;peer_id:string|null}>(
    "SELECT id,peer_id FROM vpn_accounts WHERE router_id=$1 AND id=ANY($2::uuid[]) ORDER BY id", [routerId,[...new Set(accountIds)]])).rows;
  for (const account of accounts) {
    if (account.peer_id && (await getEffectivePeerBandwidth(account.peer_id, db)).source !== "unlimited") continue;
    const existing = byAccount.get(account.id);
    // Keep an existing active alias stable across retries and temporarily missing advertisements.
    if (existing) { result.set(account.id, existing.ready && candidates.has(existing.ip) ? existing.ip : null); continue; }
    const next = free.shift();
    result.set(account.id,null);
    if (next) await db.query("INSERT INTO vpn_fair_egress(router_id,account_id,address) VALUES($1,$2,$3::inet)",[routerId,account.id,next]);
  }
  return result;
}


const bindingName = (id:string) => "wg-ppp-" + id;
const bindingMarker = (routerId:string, id:string) => "wg-control:binding:" + routerId + ":" + id;

async function getAccountTargets(client:RouterOsClient, routerId:string, db:PoolClient) {
  const accounts = (await db.query<Account>(`SELECT a.id,a.name,a.peer_id,p.public_key,p.lifecycle_status
    FROM vpn_accounts a LEFT JOIN peers p ON a.peer_id=p.id WHERE a.router_id=$1`,[routerId])).rows;
  const grants = (await db.query<Grant>(`SELECT id,request_id,protocol,profile,login FROM vpn_grants WHERE router_id=$1
    AND (state='active' OR (protocol IN ('vmess','vless') AND state IN ('pending','revoking')))`, [routerId])).rows;
  const aliases = (await db.query<{account_id:string;ip:string}>("SELECT account_id,host(address) ip FROM vpn_fair_egress WHERE router_id=$1",[routerId])).rows;
  const proxyIp = new Map(aliases.map(row => [row.account_id,row.ip]));
  const remotePeers = await client.getPeers();
  const peers = new Map(remotePeers.map(peer => [peer.publicKey,peer]));
  const routerIps = new Set(aliases.length ? (await client.getAddresses()).map(address => address.address.split("/")[0]) : []);
  const warnings:string[] = [];
  const targets:SubscriberTargets[] = [];
  const readyAliases:string[] = [];
  const ppp = grants.filter(grant => isPpp(grant.protocol));
  const [profiles, secrets] = ppp.length ? await Promise.all([client.pppShapingProfiles(), client.listPppSecrets()]) : [[],[]];
  const services = new Set(ppp.map(grant => grant.protocol as PppService));
  const bindings = new Map(await Promise.all([...services].map(async protocol => [protocol,await client.pppBindings(protocol)] as const)));
  for (const account of accounts) {
    if (account.peer_id && (await getEffectivePeerBandwidth(account.peer_id, db)).source !== "unlimited") continue;
    const ids = new Set<string>();
    const interfaces = new Set<string>();
    const remote = account.public_key ? peers.get(account.public_key) : undefined;
    if (remote && !remote.disabled && account.lifecycle_status === "active") {
      const addresses = remote.allowedAddress.split(",").map(value => value.trim());
      const hosts = addresses.filter(value => isIPv4(value.replace(/\/32$/, "")));
      for (const value of hosts) ids.add(value);
      if (hosts.length) interfaces.add(remote.interfaceName);
      if (hosts.length !== addresses.length) warnings.push(account.name + ": routed WireGuard subnets or IPv6 need a dedicated traffic classifier.");
    }
    const accountGrants = grants.filter(grant => grant.request_id === account.id);
    if (accountGrants.some(g => !isPpp(g.protocol))) {
      const ip = proxyIp.get(account.id);
      if (ip) {
        if (routerIps.has(ip) || remotePeers.some(peer => allowedAddressOwnsIp(peer.allowedAddress, ip))) {
          throw new Error("Reserved proxy alias " + ip + " overlaps a router address or an existing WireGuard route.");
        }
        ids.add(ip);
        readyAliases.push(account.id);
      } else {
        warnings.push(account.name + ": waiting for a reserved proxy egress address.");
      }
    }
    for (const grant of accountGrants) {
      if (!isPpp(grant.protocol)) continue;
      const secret = secrets.find(s => s.name === grant.login && s.comment === "wg-control:access:" + grant.id && s.service === grant.protocol);
      if (!secret || asYes(secret.disabled)) continue;
      const profile = profiles.find(p => p.name === secret.profile);
      if (profile?.["rate-limit"] && profile["rate-limit"] !== "0/0") continue;
      // A server-side static user binding remains an interface even when the PPP client disconnects.
      // With only-one=yes, simultaneous logins cannot bypass it via additional dynamic interfaces.
      if (!profile || !asYes(profile["only-one"])) {
        warnings.push(account.name + ": choose a PPP profile with only-one=yes for fair sharing on " + grant.protocol + ".");
        continue;
      }
      const rows = bindings.get(grant.protocol)!;
      const bound = rows.filter(row => row.user === grant.login && !asYes(row.dynamic));
      if (bound.length > 1 || bound.some(row => asYes(row.disabled))) {
        warnings.push(account.name + ": review conflicting or disabled PPP bindings on " + grant.protocol + ".");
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
        warnings.push(account.name + ": reconnect the existing " + grant.protocol + " session to its fair-sharing interface.");
      }
      ids.add(binding.name);
      interfaces.add(binding.name);
    }
    if (ids.size) targets.push({id:account.id,targets:[...ids],interfaces:[...interfaces]});
  }

  return {targets,warnings,readyAliases};
}

async function cleanBindings(client:RouterOsClient, routerId:string, db:PoolClient, enabled:boolean) {
  const remove = (await db.query<{grant_id:string;protocol:PppService}>(`SELECT grant_id,protocol FROM router_fair_ppp_bindings b
    WHERE router_id=$1 AND (NOT $2::boolean OR NOT EXISTS (SELECT 1 FROM vpn_grants g WHERE g.router_id=b.router_id AND g.id=b.grant_id))`,
    [routerId,enabled])).rows;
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
    const cfg = (await db.query<Result>("SELECT " + statusFields + " FROM router_fair_sharing WHERE router_id=$1",[routerId])).rows[0];
    if (!cfg) return;
    let client:RouterOsClient | undefined;
    try {
      const router = await getRouter(routerId);
      if (!router.enabled) throw new Error("Router is disabled.");
      client = clientForRouter(router);
      const {targets,warnings,readyAliases} = cfg.enabled ? await getAccountTargets(client,routerId,db) : {targets:[],warnings:[],readyAliases:[]};
      const previous = (await db.query<{baseline:QueueInventory;intended:QueueInventory}>(
        "SELECT baseline,intended FROM router_fair_queue_journals WHERE router_id=$1",[routerId])).rows[0];
      await syncFairQueues(client,routerId,targets,cfg,previous ? [previous.baseline,previous.intended] : [],async (baseline,intended) => {
        // Independent commit before network writes. The outer advisory lock serializes journal writers.
        await query(`INSERT INTO router_fair_queue_journals(router_id,baseline,intended) VALUES($1,$2,$3)
          ON CONFLICT(router_id) DO UPDATE SET baseline=excluded.baseline,intended=excluded.intended`,
          [routerId,JSON.stringify(baseline),JSON.stringify(intended)]);
      });
      await db.query(`UPDATE vpn_fair_egress SET ready=(account_id=ANY($2::uuid[]))
        WHERE router_id=$1 AND ready IS DISTINCT FROM (account_id=ANY($2::uuid[]))`,[routerId,readyAliases]);
      const cleanupPending = await cleanBindings(client,routerId,db,cfg.enabled);
      await db.query(`UPDATE router_fair_sharing SET last_error=NULL,last_applied_at=now(),account_count=$2,warnings=$3,cleanup_pending=$4 WHERE router_id=$1`,
        [routerId,targets.length,warnings,cleanupPending]);
    } catch (error) {
      await db.query("UPDATE router_fair_sharing SET last_error=$2 WHERE router_id=$1",[routerId,redactError(error)]);
    } finally { await client?.close(); }
  });
}

export async function reconcileAllFairSharing() {
  const routers = await query<{router_id:string}>(`SELECT f.router_id FROM router_fair_sharing f JOIN routers r ON r.id=f.router_id
    WHERE r.enabled AND (f.enabled OR f.last_error IS NOT NULL OR f.account_count>0 OR f.cleanup_pending)`);
  let failed=0;
  for (const row of routers.rows) {
    await reconcileFairSharing(row.router_id);
    if ((await getFairSharing(row.router_id)).lastError) failed++;
  }
  return {routers:routers.rowCount,failed};
}
