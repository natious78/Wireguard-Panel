import type { PoolClient } from "pg";
import type { MeterGrant } from "./ppp-usage";
import type { RouterOsClient } from "./routeros/types";

export type Capacity = {connection_limit:number|null; wireguard_connections:number; proxy_connections:number};
export const capacityFields = `c.connection_limit,c.wireguard_connections,
  CASE WHEN c.proxy_observed_at>=now()-interval '30 seconds' THEN c.proxy_connections ELSE 0 END AS proxy_connections`;

export function pppSlots(capacity:Capacity) {
  return capacity.connection_limit===null ? Infinity :
    Math.max(0, capacity.connection_limit-capacity.wireguard_connections-capacity.proxy_connections);
}

// Check fresh sessions before provisioning or restoring a login. Only an
// idle login is held here. Removing active sessions requires identity checks.
export async function shouldHoldPppLogin(db:PoolClient,grant:MeterGrant,client:RouterOsClient) {
  const members=(await db.query<Capacity & {id:string;login:string;protocol:string}>(`SELECT g.id,g.login,g.protocol,${capacityFields}
    FROM vpn_grants g JOIN vpn_account_connections c ON (c.router_id,c.account_id)=(g.router_id,g.request_id)
    WHERE g.router_id=$1 AND g.request_id=$2 AND g.protocol IN ('l2tp','sstp','ovpn')`,
    [grant.router_id,grant.request_id])).rows;
  const slots=pppSlots(members[0]);
  if (slots===Infinity) return false;
  const sessions=await client.listPppSessions();
  let active=0;
  for (const session of sessions) {
    const member=members.find(g=>session.name===g.login && session.service===g.protocol);
    if (!member) continue;
    if (member.id===grant.id) return false;
    active++;
  }
  return active>=slots;
}
