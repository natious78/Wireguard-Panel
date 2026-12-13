import type { PppService } from "@/lib/vpn-protocols";
import { rosBoolean } from "./routeros/normalize";
import type { RouterOsClient } from "./routeros/types";

export interface PppGrant {
  id:string; login:string; protocol:PppService; profile:string;
}

export function ownedSecret(grant:PppGrant, secrets:Record<string,string>[]) {
  const marker = "wg-control:access:" + grant.id;
  const rows = secrets.filter(row => row.name === grant.login || row.comment === marker || row.comment === marker + ":policy");
  if (rows.length > 1 || rows.some(row => row.name !== grant.login || row.service !== grant.protocol ||
    row.profile !== grant.profile || ![marker,marker + ":policy"].includes(row.comment))) {
    throw new Error("PPP ownership conflict. Review the secret on the router.");
  }
  return rows[0];
}

export async function applyPppPolicy(client:RouterOsClient, grant:PppGrant, password:()=>string,
  suspend:boolean, revoke:boolean, captureTail?:(hadActive:boolean,lastLogout?:string)=>Promise<void>,holdLogin=false) {
  const marker = "wg-control:access:" + grant.id;
  const policyMarker = marker + ":policy";
  const blockLogin = suspend || holdLogin;
  const read = async () => ownedSecret(grant,await client.listPppSecrets());
  let secret = await read();
  if (revoke) {
    if (secret) await client.deletePppSecret(secret[".id"]);
    if (await read()) throw new Error("RouterOS still has the PPP secret.");
  } else {
    if (!secret) await client.createPppSecret({name:grant.login,profile:grant.profile,service:grant.protocol,
      password:password(),disabled:blockLogin,comment:blockLogin ? policyMarker : marker});
    else if (blockLogin && !rosBoolean(secret.disabled)) {
      await client.setPppSecretPolicy(secret[".id"],true,policyMarker);
    } else if (!blockLogin && secret.comment === policyMarker) {
      await client.setPppSecretPolicy(secret[".id"],false,marker);
    }
    secret = await read();
    if (!secret || (blockLogin && !rosBoolean(secret.disabled)) || (!blockLogin && secret.comment === policyMarker))
      throw new Error("RouterOS did not confirm the requested PPP secret state.");
  }
  if (revoke || suspend) {
    const sessions = async () => (await client.listPppSessions()).filter(s => s.name === grant.login && s.service === grant.protocol);
    const active = await sessions();
    if (active.length || (revoke && secret)) await captureTail?.(active.length>0,secret?.["last-logged-out"]);
    for (const session of active) await client.disconnectPppSession(session[".id"]);
    if ((await sessions()).length) throw new Error("RouterOS still has an active session for this credential.");
    if (active.length) await captureTail?.(true,secret?.["last-logged-out"]);
  }
  return {disabled:secret ? rosBoolean(secret.disabled) : false,policyOwned:secret?.comment === policyMarker};
}
