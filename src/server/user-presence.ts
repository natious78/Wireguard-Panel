import {query} from "@/lib/db";
import type {AccessProtocol} from "@/lib/vpn-protocols";
import {getPerformancePolicy, getStatusThresholds} from "./settings";

export type UserPresence = {
  id:string;
  routerId:string;
  name:string;
  router:string;
  protocols:("wireguard"|AccessProtocol)[];
  status:"online"|"offline"|"unknown"|"disabled"|"expired"|"quota";
  partial:boolean;
  activity:"recent"|"never"|null;
  unreachable:boolean;
  expiringSoon:boolean;
  expiresAt:string|null;
  nearQuota:boolean;
  quotaPercent:number|null;
};

// Shared by dashboard peer totals and subscriber status. Queries use the same
// aliases (p for peers, r for routers) and windows in seconds.
// A failed management operation can still need review after RouterOS sync has
// confirmed the peer again. Keep the warning independent of live handshakes.
export const wireGuardStatusSql = `CASE
  WHEN p.disabled OR p.remote_disabled OR p.expired OR p.quota_reached_at IS NOT NULL THEN 'disabled'
  WHEN NOT r.enabled OR r.stats_poll_status IS DISTINCT FROM 'reachable'
    OR (p.lifecycle_status<>'active' AND NOT (p.lifecycle_status='needs_reconciliation' AND p.sync_state='synced'))
    OR p.last_statistics_poll_at IS NULL OR p.last_statistics_poll_at<now()-make_interval(secs=>$2)
    OR NOT p.last_handshake_parse_valid OR p.last_handshake_at>now() THEN 'unknown'
  WHEN p.last_handshake_at>=now()-make_interval(secs=>$1) THEN 'online'
  WHEN p.last_handshake_at>=now()-make_interval(secs=>$3) THEN 'recent'
  WHEN p.last_handshake_at IS NULL AND p.last_online_at IS NULL AND p.last_seen_at IS NULL THEN 'never'
  ELSE 'offline'
END`;

type PresenceWindows = [onlineSeconds:number, staleSeconds:number, recentSeconds:number];

export async function presenceWindows():Promise<PresenceWindows> {
  const [thresholds,performance]=await Promise.all([getStatusThresholds(),getPerformancePolicy()]);
  return [thresholds.onlineSeconds,Math.max(90,performance.trafficPollSeconds*3),thresholds.recentSeconds];
}

// Only confirmed connections contribute protocol labels. The router and account
// together identify a subscriber. Several keys or logins can share that identity.
export async function userPresence(windows?:PresenceWindows):Promise<UserPresence[]> {
  const {rows}=await query<Omit<UserPresence,"expiresAt"> & {expiresAt:Date|null}>(`
    WITH services AS (
      SELECT p.router_id, coalesce(p.parent_peer_id,p.id) AS account_id, 'wireguard' AS protocol,
        ${wireGuardStatusSql} AS status
      FROM peers p JOIN routers r ON r.id=p.router_id
      UNION ALL
      SELECT g.router_id,g.request_id,g.protocol,
        CASE
          WHEN g.policy_blocked OR g.state='revoking' THEN 'disabled'
          WHEN NOT r.enabled OR g.state<>'active' OR g.active_connections IS NULL
            OR g.connections_observed_at IS NULL OR g.connections_observed_at<now()-interval '30 seconds' THEN 'unknown'
          WHEN g.protocol IN ('vless','vmess') AND (agent.connection_version IS DISTINCT FROM 1
            OR agent.last_seen_at IS NULL OR agent.last_seen_at<now()-interval '30 seconds'
            OR agent.last_problem IS NOT NULL) THEN 'unknown'
          WHEN g.active_connections>0 THEN 'online'
          ELSE 'offline'
        END
      FROM vpn_grants g JOIN routers r ON r.id=g.router_id
      LEFT JOIN vpn_agents agent ON agent.router_id=g.router_id
    ), summary AS (
      SELECT router_id,account_id,
        coalesce(array_agg(DISTINCT protocol ORDER BY protocol) FILTER (WHERE status='online'),'{}') AS protocols,
        bool_or(status='unknown') AS uncertain, bool_and(status='disabled') AS disabled,
        bool_or(status='unknown' AND protocol NOT IN ('vless','vmess')) AS router_unknown,
        bool_or(status='recent') AS recent, bool_and(status='never') AS never
      FROM services GROUP BY router_id,account_id
    )
    SELECT a.id,a.router_id AS "routerId",a.name,r.name AS router,
      CASE WHEN p.blocked_reason IS NULL THEN s.protocols ELSE '{}' END AS protocols,
      CASE WHEN p.blocked_reason IS NOT NULL THEN p.blocked_reason
        WHEN cardinality(s.protocols)>0 THEN 'online'
        WHEN s.uncertain THEN 'unknown' WHEN s.disabled THEN 'disabled' ELSE 'offline' END AS status,
      (s.uncertain AND cardinality(s.protocols)>0 AND p.blocked_reason IS NULL) AS partial,
      (s.router_unknown AND r.enabled AND r.stats_poll_status='unreachable') AS unreachable,
      -- Idle proxy and PPP snapshots carry no historical proof of never connecting.
      CASE WHEN s.recent THEN 'recent'
        WHEN s.never AND p.last_activity_at IS NULL AND p.lifetime_rx_bytes=0 AND p.lifetime_tx_bytes=0 THEN 'never'
      END AS activity,
      p.expires_at AS "expiresAt",
      (p.blocked_reason IS NULL AND p.expires_at IS NOT NULL AND p.expires_at>now()
        AND p.expires_at<=now()+interval '7 days') AS "expiringSoon",
      (p.blocked_reason IS NULL AND p.quota_limit_bytes IS NOT NULL
        AND usage.used*100>=p.quota_limit_bytes::numeric*80 AND usage.used<p.quota_limit_bytes) AS "nearQuota",
      (usage.used*100/p.quota_limit_bytes)::double precision AS "quotaPercent"
    FROM vpn_accounts a JOIN routers r ON r.id=a.router_id
    JOIN summary s ON (s.router_id,s.account_id)=(a.router_id,a.id)
    JOIN vpn_account_policy_status p ON (p.router_id,p.account_id)=(a.router_id,a.id)
    CROSS JOIN LATERAL (SELECT p.period_rx_bytes::numeric+p.period_tx_bytes AS used) usage
    ORDER BY lower(a.name),lower(r.name),a.router_id,a.id
  `,windows ?? await presenceWindows());
  return rows.map(row=>({
    ...row,
    expiresAt:row.expiresAt?.toISOString() ?? null,
    activity:row.status==="offline" ? row.activity : null,
    unreachable:row.status==="unknown" && row.unreachable,
  }));
}
