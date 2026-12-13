import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { applyPppPolicy, ownedSecret } from "./ppp-policy";
import { shouldHoldPppLogin } from "./ppp-capacity";
import { capturePppTail } from "./ppp-usage";
import { getAccountPolicyState } from "./account-policy";
import { isPppBandwidthReady } from "./fair-sharing";
import { z } from "zod";
import { query, withTransaction } from "@/lib/db";
import { decryptSecret, encryptSecret, opaqueToken, redactError } from "@/lib/security";
import { extraProtocols, isPpp, type AccessProtocol, type PppService } from "@/lib/vpn-protocols";
import { clientForRouter, getRouter, routerEndpoint, type RouterRow } from "./router-repository";

export const grantInput = z.object({
  requestId: z.string().uuid(), routerId: z.string().uuid(), name: z.string().trim().min(1).max(100),
  protocols: z.array(z.enum(extraProtocols)).min(1).max(5),
  profile: z.string().trim().min(1).max(100).default("default-encryption")
});
type Grant = {id:string; router_id:string; name:string; protocol:AccessProtocol; login:string; profile:string; secret_encrypted:string; state:string};
export class UnavailableServiceError extends Error {}

export async function pppOptions(routerId:string) {
  const router=await getRouter(routerId);
  if(!router.enabled) throw new Error("Router disabled.");
  const client=clientForRouter(router);
  try {
    const services:PppService[]=["l2tp","sstp","ovpn"];
    const [profiles,...active]=await Promise.all([client.pppProfiles(), ...services.map(async service=>{
      const rows=await client.pppServerSettings(service).catch(() => []);
      const on = rows.some(r=>r.enabled !== undefined
        ? ["true","yes","1"].includes(String(r.enabled))
        : ["false","no","0"].includes(String(r.disabled)));
      return on ? [service] : [];
    })]);
    return {profiles,services:active.flat()};
  }finally{await client.close();}
}

export async function createGrants(input: z.infer<typeof grantInput>) {
  const router = await getRouter(input.routerId);
  if (!router.enabled) throw new Error("Enable this router before provisioning access.");
  const protocols = [...new Set(input.protocols)];
  if (protocols.some(isPpp)) {
    const available = await pppOptions(router.id);
    if (!available.profiles.includes(input.profile)) throw new UnavailableServiceError("The selected PPP profile is unavailable on this router.");
    const unavailable = protocols.filter(p=>isPpp(p)&&!available.services.includes(p));
    if (unavailable.length) throw new UnavailableServiceError("Enable these PPP services on the router first: "+unavailable.join(", ")+".");
  }
  // The companion consumes durable desired state on its next successful check-in.
  // Saving an account must also work during a restart or before initial pairing.
  const ids = await withTransaction(async db => {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["vpn-account:" + input.requestId]);
    const accounts = await db.query("SELECT router_id, name FROM vpn_accounts WHERE id=$1", [input.requestId]);
    if (accounts.rows.some(account => account.router_id !== input.routerId || account.name !== input.name)) {
      throw new Error("This account has changed. Reopen it under VPN access before adding services.");
    }
    const result: string[] = [];
    for (const protocol of protocols) {
      // Replaying the original service request after device 1 was revoked
      // must not create another login alongside the remaining devices.
      if (isPpp(protocol)) {
        const existing = (await db.query<Grant>(`SELECT id,state,profile FROM vpn_grants
          WHERE router_id=$1 AND request_id=$2 AND protocol=$3 ORDER BY device_slot LIMIT 1 FOR UPDATE`,
          [router.id,input.requestId,protocol])).rows[0];
        if (existing) {
          if (existing.profile !== input.profile || existing.state === "revoking")
            throw new UnavailableServiceError("This service is being revoked or already has a different PPP profile.");
          result.push(existing.id);
          continue;
        }
      }
      const id = randomUUID();
      const login = protocol + "-" + id.slice(0, 12);
      const row = await db.query<{id:string}>(`INSERT INTO vpn_grants(id,request_id,router_id,name,protocol,login,profile,secret_encrypted)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(request_id,protocol,device_slot) DO UPDATE SET request_id=excluded.request_id
        WHERE vpn_grants.router_id=excluded.router_id AND vpn_grants.state<>'revoking'
          AND (vpn_grants.protocol IN ('vless','vmess') OR vpn_grants.profile=excluded.profile)
        RETURNING id`, [id,input.requestId,router.id,input.name,protocol,login,input.profile,encryptSecret(isPpp(protocol) ? opaqueToken(24) : randomUUID())]);
      if (!row.rows[0]) throw new Error("This service is being revoked or already has a different PPP profile.");
      if (isPpp(protocol)) result.push(row.rows[0].id);
    }
    return result;
  });
  const pendingPpp: string[] = [];
  for (const id of ids) {
    try { await reconcilePpp(id); }
    catch { pendingPpp.push(id); }
  }
  return {pendingPpp};
}

export async function addPppDevice(routerId:string, accountId:string, grantId:string, requestId:string) {
  const router = await getRouter(routerId);
  if (!router.enabled) throw new UnavailableServiceError("Enable this router before adding a device.");
  const source = (await query<Grant>(`SELECT id,name,protocol,login,profile FROM vpn_grants
    WHERE router_id=$1 AND request_id=$2 AND id=$3 AND state<>'revoking'`, [routerId,accountId,grantId])).rows[0];
  if (!source || !isPpp(source.protocol)) throw new UnavailableServiceError("Select an existing PPP service on this account.");
  const client = clientForRouter(router);
  try {
    const [profiles,secrets] = await Promise.all([client.pppShapingProfiles(),client.listPppSecrets()]);
    const profile = profiles.find(row => row.name === source.profile);
    if (!profile || !ownedSecret({...source,protocol:source.protocol},secrets))
      throw new UnavailableServiceError("Confirm the original PPP login and profile on the router first.");
    if (isIP(profile["remote-address"] ?? ""))
      throw new UnavailableServiceError("This PPP profile assigns a fixed address. Use a profile with an address pool for multiple devices.");
  } finally { await client.close(); }

  const device = await withTransaction(async db => {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", ["vpn-account:" + accountId]);
    // Lock grants before the policy, in the same order as accounting.
    const devices = (await db.query<{id:string;device_slot:number;state:string}>(`SELECT id,device_slot,state FROM vpn_grants
      WHERE router_id=$1 AND request_id=$2 AND protocol=$3 ORDER BY id FOR UPDATE`,[routerId,accountId,source.protocol])).rows;
    if (!devices.some(g=>g.id===source.id && g.state!=="revoking"))
      throw new UnavailableServiceError("The original login was revoked. Refresh the account.");
    const replay = (await db.query<{source_id:string;grant_id:string}>(`SELECT source_id,grant_id FROM vpn_ppp_device_requests
      WHERE router_id=$1 AND account_id=$2 AND request_id=$3`,[routerId,accountId,requestId])).rows[0];
    if (replay) {
      const previous = devices.find(g=>g.id===replay.grant_id && g.state!=="revoking");
      if (!previous || replay.source_id!==source.id) throw new UnavailableServiceError("This request was already used. Refresh the account.");
      return {id:previous.id,deviceSlot:previous.device_slot};
    }
    const policy = (await db.query<{connection_limit:number|null}>(`SELECT connection_limit FROM vpn_account_policies
      WHERE router_id=$1 AND account_id=$2 FOR UPDATE`,[routerId,accountId])).rows[0];
    if (!policy || (policy.connection_limit !== null && devices.length >= policy.connection_limit))
      throw new UnavailableServiceError("Device limit reached for this service. Increase the connection limit or revoke an unused login.");
    const slots = new Set(devices.map(g=>g.device_slot));
    let deviceSlot = 1;
    while (slots.has(deviceSlot)) deviceSlot++;
    const id = randomUUID();
    await db.query(`INSERT INTO vpn_grants(id,request_id,router_id,name,protocol,login,profile,secret_encrypted,device_slot)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,[id,accountId,routerId,source.name,source.protocol,source.protocol+"-"+id.slice(0,12),
      source.profile,encryptSecret(opaqueToken(24)),deviceSlot]);
    await db.query(`INSERT INTO vpn_ppp_device_requests(router_id,account_id,request_id,source_id,grant_id)
      VALUES($1,$2,$3,$4,$5)`,[routerId,accountId,requestId,source.id,id]);
    return {id,deviceSlot};
  });
  const pendingPpp:string[] = [];
  try { await reconcilePpp(device.id); } catch { pendingPpp.push(device.id); }
  return {...device,pendingPpp};
}

export async function reconcilePpp(id: string, telemetryUnavailable=false) {
  await withTransaction(async db => {
    const g = (await db.query<Grant & {request_id:string;created_at:Date;missing_usage:boolean}>(`SELECT *,
      stats_updated_at IS NULL OR stats_updated_at < now() - make_interval(secs=>GREATEST(90,
        3 * COALESCE((SELECT (value->>'trafficPollSeconds')::int FROM settings WHERE key='performance_policy'),30))) AS missing_usage
      FROM vpn_grants WHERE id=$1 FOR UPDATE`,[id])).rows[0];
    if (!g || !isPpp(g.protocol)) return;
    const router = (await db.query<RouterRow>("SELECT * FROM routers WHERE id=$1",[g.router_id])).rows[0];
    if (!router.enabled && g.state !== "revoking") throw new Error("Enable this router before provisioning access.");
    await db.query("SELECT 1 FROM vpn_account_policies WHERE router_id=$1 AND account_id=$2 FOR UPDATE",[g.router_id,g.request_id]);
    const policy = await getAccountPolicyState(db,g.router_id,g.request_id);
    const shapingPending = g.state !== "revoking" &&
      !(await isPppBandwidthReady(g.router_id,g.request_id,g.id,db));
    const awaitingStats = !!policy.quota_limit_bytes && (telemetryUnavailable || g.missing_usage);
    const suspend = !!policy.blocked_reason || shapingPending || awaitingStats;
    const client = clientForRouter(router);
    try {
      const meteredGrant={...g,protocol:g.protocol,accounting_started_at:policy.accounting_started_at};
      const holdLogin=!suspend && g.state!=="revoking" && await shouldHoldPppLogin(db,meteredGrant,client);
      const result = await applyPppPolicy(client,meteredGrant,()=>decryptSecret(g.secret_encrypted),suspend,g.state === "revoking",
        (hadActive,lastLogout)=>capturePppTail(db,meteredGrant,client,hadActive,!!policy.quota_limit_bytes,lastLogout),holdLogin);
      if (g.state === "revoking") {
        await db.query("DELETE FROM vpn_grants WHERE id=$1",[id]);
      } else {
        const held = holdLogin && result.policyOwned && result.disabled;
        const problem = shapingPending ? "Waiting for RouterOS to verify the persistent PPP binding and any bandwidth limit. Use a single-session PPP profile." :
          awaitingStats ? "Waiting for a successful PPP traffic measurement." :
          !suspend && !held && result.disabled ? "PPP secret was disabled on the router." : null;
        await db.query(`UPDATE vpn_grants SET state=$2,last_error=$3,policy_error=$6,
          policy_disabled=$4,policy_blocked=$5,connection_held=$7 WHERE id=$1`,
          [id,result.disabled && !held ? "pending" : "active",problem,result.policyOwned,!!policy.blocked_reason && result.disabled,
            awaitingStats && !policy.blocked_reason ? problem : null,held]);
      }
    } finally { await client.close(); }
  }).catch(async error => {
    await query("UPDATE vpn_grants SET last_error=$2,policy_error=$2 WHERE id=$1",[id,redactError(error)]);
    throw error;
  });
}

export async function revokeGrant(id:string) {
  const row = (await query<Grant>("UPDATE vpn_grants SET state='revoking' WHERE id=$1 RETURNING protocol",[id])).rows[0];
  if (row && isPpp(row.protocol)) await reconcilePpp(id);
}

export async function accessCredential(id:string) {
  const g = (await query<Grant>(`SELECT g.* FROM vpn_grants g JOIN vpn_account_policy_status p
    ON p.router_id=g.router_id AND p.account_id=g.request_id
    WHERE g.id=$1 AND g.state='active' AND NOT g.policy_blocked AND p.blocked_reason IS NULL`,[id])).rows[0];
  if (!g) throw new Error("This credential is unavailable until provisioning is confirmed.");
  const secret = decryptSecret(g.secret_encrypted);
  if (isPpp(g.protocol)) return ["Server " + routerEndpoint(await getRouter(g.router_id)), "Service " + g.protocol.toUpperCase(), "Username " + g.login, "Password " + secret].join("\n");
  const host = (await query<{public_host:string}>("SELECT public_host FROM vpn_agents WHERE router_id=$1",[g.router_id])).rows[0].public_host;
  return proxyLink(g.protocol, host, secret, g.name);
}

export function proxyLink(protocol:"vless"|"vmess", host:string, uuid:string, name:string) {
  const path = "/vpn/" + protocol;
  if (protocol === "vless") {
    const params = new URLSearchParams({encryption:"none",security:"tls",type:"ws",host,sni:host,path});
    return `vless://${uuid}@${host}:443?${params}#${encodeURIComponent(name)}`;
  }
  return "vmess://" + Buffer.from(JSON.stringify({v:"2",ps:name,add:host,port:"443",id:uuid,aid:"0",scy:"auto",net:"ws",type:"none",host,path,tls:"tls",sni:host})).toString("base64");
}
