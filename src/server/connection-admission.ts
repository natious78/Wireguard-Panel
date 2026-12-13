import { query } from "@/lib/db";
import { clientForRouter, getRouter } from "./router-repository";
import { rosBoolean } from "./routeros/normalize";
import { getStatusThresholds } from "./settings";

type Member = {protocol:string; identity:string; interface_name:string|null};
const unknown = "Could not verify the current RouterOS connection count.";

// Called only after the companion and account are authenticated. Proxy-only
// accounts have no RouterOS sessions to check. For mixed accounts the regular
// statistics poll can be stale by the time a new proxy connection arrives.
export async function otherConnections(routerId:string, accountId:string):Promise<number> {
  const members=(await query<Member>(`SELECT 'wireguard' AS protocol,p.public_key AS identity,i.name AS interface_name
    FROM peers p JOIN wireguard_interfaces i ON i.id=p.interface_id
    WHERE p.router_id=$1 AND coalesce(p.parent_peer_id,p.id)=$2
    UNION ALL SELECT protocol,login,NULL FROM vpn_grants
    WHERE router_id=$1 AND request_id=$2 AND protocol IN ('sstp','l2tp','ovpn')`,[routerId,accountId])).rows;
  if (!members.length) return 0;
  const keys=members.filter(m=>m.protocol==="wireguard");
  const ppp=new Map(members.filter(m=>m.protocol!=="wireguard").map(m=>[m.identity,m.protocol]));
  const router=await getRouter(routerId);
  if (!router.enabled) throw new Error(unknown);
  const client=clientForRouter(router);
  try {
    const [peers,sessions,thresholds]=await Promise.all([
      keys.length ? client.getPeers() : [],
      ppp.size ? client.listPppSessions() : [],
      keys.length ? getStatusThresholds() : null,
    ]);
    let count=0;
    const now=Date.now();
    for (const key of keys) {
      const match=peers.filter(p=>p.publicKey===key.identity);
      if (match.length!==1 || match[0].interfaceName!==key.interface_name) throw new Error(unknown);
      const peer=match[0];
      if (peer.disabled || peer.lastHandshakeRaw==="never") continue;
      if (!peer.lastHandshakeParseValid || (peer.lastHandshakeRaw && !peer.lastHandshakeAt)) throw new Error(unknown);
      if (!peer.lastHandshakeAt) continue;
      const age=now-peer.lastHandshakeAt.getTime();
      if (!Number.isFinite(age) || age<0 || !thresholds) throw new Error(unknown);
      if (age<=thresholds.onlineSeconds*1000) count++;
    }
    for (const row of sessions) {
      if (!row.name) throw new Error(unknown);
      const service=ppp.get(row.name);
      if (!service) continue;
      if (row.service!==service || rosBoolean(row.radius) || row.radius==="1") throw new Error(unknown);
      // Count all sessions, including duplicates awaiting removal by the worker.
      count++;
    }
    return count;
  } finally { await client.close(); }
}

// Catch a new WireGuard handshake between accounting polls. One read per
// mixed router, no counter updates, no writes to the router, no release
// based on missing data. The ordinary poll remains authoritative for RX/TX.
export async function refreshMixedHandshakes() {
  const routers=await query<{id:string}>(`SELECT r.id FROM routers r WHERE r.enabled AND EXISTS(
    SELECT 1 FROM peers p JOIN vpn_grants g ON g.router_id=p.router_id AND g.request_id=coalesce(p.parent_peer_id,p.id)
    WHERE p.router_id=r.id AND NOT p.disabled AND g.state<>'revoking')`);
  let failed=0;
  if (!routers.rows.length) return {failed};
  const {onlineSeconds}=await getStatusThresholds();
  for (const {id} of routers.rows) {
    try {
      const router=await getRouter(id);
      if (!router.enabled) continue;
      const client=clientForRouter(router);
      try {
        const peers=await client.getPeers();
        const now=new Date();
        const online=peers.filter(p=>!p.disabled && p.lastHandshakeParseValid && p.lastHandshakeAt &&
          p.lastHandshakeAt<=now && now.getTime()-p.lastHandshakeAt.getTime()<=onlineSeconds*1000);
        if (!online.length) continue;
        await query(`UPDATE peers p SET last_handshake_at=v.at,last_seen_at=greatest(p.last_seen_at,v.at),
            last_handshake_parse_valid=true,last_handshake_raw=v.raw,last_online_at=$2
          FROM unnest($3::text[],$4::text[],$5::timestamptz[],$6::text[]) v(key,iface,at,raw), wireguard_interfaces i
          WHERE p.router_id=$1 AND p.public_key=v.key AND p.interface_id=i.id AND i.name=v.iface
            AND NOT p.disabled AND (p.last_statistics_poll_at IS NULL OR p.last_statistics_poll_at<=$2)
            AND (p.last_handshake_at IS NULL OR v.at>p.last_handshake_at+interval '1 second')
            AND EXISTS (SELECT 1 FROM vpn_grants g WHERE g.router_id=p.router_id
              AND g.request_id=coalesce(p.parent_peer_id,p.id) AND g.state<>'revoking')`,
          [id,now,online.map(p=>p.publicKey),online.map(p=>p.interfaceName),online.map(p=>p.lastHandshakeAt),online.map(p=>p.lastHandshakeRaw)]);
      } finally {await client.close();}
    } catch {failed++;}
  }
  return {failed};
}
