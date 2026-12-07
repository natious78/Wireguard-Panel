import { randomUUID } from "node:crypto";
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

export async function reconcilePpp(id: string) {
  await withTransaction(async db => {
    const g = (await db.query<Grant>("SELECT * FROM vpn_grants WHERE id=$1 FOR UPDATE",[id])).rows[0];
    if (!g || !isPpp(g.protocol)) return;
    const router = (await db.query<RouterRow>("SELECT * FROM routers WHERE id=$1", [g.router_id])).rows[0];
    if (!router.enabled && g.state !== "revoking") throw new Error("Enable this router before provisioning access.");
    const client = clientForRouter(router);
    const marker = "wg-control:access:" + id;
    try {
      const matches = (rows: Record<string,string>[]) => rows.filter(r=>r.name === g.login || r.comment === marker);
      const verify = (r: Record<string,string>) => r.comment === marker && r.name === g.login && r.service === g.protocol && r.profile === g.profile;
      const remote = matches(await client.listPppSecrets());
      if (remote.length > 1 || remote.some(r => !verify(r))) throw new Error("PPP ownership conflict. Review the secret on the router.");
      if (g.state === "revoking") {
        if (remote[0]) await client.deletePppSecret(remote[0][".id"]);
        if (matches(await client.listPppSecrets()).length) throw new Error("RouterOS still has the PPP secret.");
        const sessions = async () => (await client.listPppSessions()).filter(s => s.name === g.login && s.service === g.protocol);
        for (const session of await sessions()) await client.disconnectPppSession(session[".id"]);
        if ((await sessions()).length) throw new Error("RouterOS still has an active session for this credential.");
        await db.query("DELETE FROM vpn_grants WHERE id=$1",[id]);
      } else {
        if (!remote.length) await client.createPppSecret({name:g.login, password:decryptSecret(g.secret_encrypted), service:g.protocol, profile:g.profile, comment:marker});
        const confirmed = matches(await client.listPppSecrets());
        if (confirmed.length !== 1 || !verify(confirmed[0]) || ["yes","true"].includes(String(confirmed[0].disabled))) throw new Error("PPP secret could not be verified. Retry in VPN access.");
        await db.query("UPDATE vpn_grants SET state='active',last_error=NULL WHERE id=$1",[id]);
      }
    } finally { await client.close(); }
  }).catch(async error => {
    await query("UPDATE vpn_grants SET last_error=$2 WHERE id=$1 AND state<>'active'",[id,redactError(error)]);
    throw error;
  });
}

export async function revokeGrant(id:string) {
  const row = (await query<Grant>("UPDATE vpn_grants SET state='revoking' WHERE id=$1 RETURNING protocol",[id])).rows[0];
  if (row && isPpp(row.protocol)) await reconcilePpp(id);
}

export async function accessCredential(id:string) {
  const g = (await query<Grant>("SELECT * FROM vpn_grants WHERE id=$1 AND state='active'",[id])).rows[0];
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
