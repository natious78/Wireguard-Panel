import { randomUUID } from "node:crypto";
import { applyPppPolicy } from "./ppp-policy";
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
      const id = randomUUID();
      const login = protocol + "-" + id.slice(0, 12);
      const row = await db.query<{id:string}>(`INSERT INTO vpn_grants(id,request_id,router_id,name,protocol,login,profile,secret_encrypted)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(request_id,protocol) DO UPDATE SET request_id=excluded.request_id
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

export async function reconcilePpp(id: string, telemetryUnavailable=false) {
  await withTransaction(async db => {
    const g = (await db.query<Grant & {request_id:string;created_at:Date}>("SELECT * FROM vpn_grants WHERE id=$1 FOR UPDATE",[id])).rows[0];
    if (!g || !isPpp(g.protocol)) return;
    const router = (await db.query<RouterRow>("SELECT * FROM routers WHERE id=$1",[g.router_id])).rows[0];
    if (!router.enabled && g.state !== "revoking") throw new Error("Enable this router before provisioning access.");
    const policy = await getAccountPolicyState(db,g.router_id,g.request_id);
    const shapingPending = g.state !== "revoking" &&
      !(await isPppBandwidthReady(g.router_id,g.request_id,g.id,db));
    const awaitingStats = !!policy.quota_limit_bytes && (telemetryUnavailable ||
      policy.unmeasured_protocols.includes(g.protocol) || policy.stale_protocols.includes(g.protocol));
    const suspend = !!policy.blocked_reason || shapingPending || awaitingStats;
    const client = clientForRouter(router);
    try {
      const meteredGrant={...g,protocol:g.protocol,accounting_started_at:policy.accounting_started_at};
      const result = await applyPppPolicy(client,meteredGrant,()=>decryptSecret(g.secret_encrypted),suspend,g.state === "revoking",
        (hadActive,lastLogout)=>capturePppTail(db,meteredGrant,client,hadActive,!!policy.quota_limit_bytes,lastLogout));
      if (g.state === "revoking") {
        await db.query("DELETE FROM vpn_grants WHERE id=$1",[id]);
      } else {
        const problem = shapingPending ? "Waiting for RouterOS to verify the persistent PPP binding and any bandwidth limit. Use a single-session PPP profile." :
          awaitingStats ? "Waiting for a successful PPP traffic measurement." :
          !suspend && result.disabled ? "PPP secret was disabled on the router." : null;
        await db.query(`UPDATE vpn_grants SET state=$2,last_error=$3,policy_error=$6,
          policy_disabled=$4,policy_blocked=$5 WHERE id=$1`,
          [id,result.disabled ? "pending" : "active",problem,result.policyOwned,!!policy.blocked_reason && result.disabled,
            awaitingStats && !policy.blocked_reason ? problem : null]);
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
