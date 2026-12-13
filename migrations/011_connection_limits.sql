ALTER TABLE peers ADD COLUMN parent_peer_id uuid REFERENCES peers(id) ON DELETE RESTRICT;
ALTER TABLE vpn_account_policies
  ADD COLUMN connection_limit integer DEFAULT 1 CHECK(connection_limit BETWEEN 1 AND 1000),
  ADD COLUMN ppp_connections integer NOT NULL DEFAULT 0 CHECK(ppp_connections>=0),
  ADD COLUMN ppp_observed_at timestamptz,
  ADD COLUMN ppp_connection_error text,
  ADD COLUMN proxy_connections integer NOT NULL DEFAULT 0 CHECK(proxy_connections>=0),
  ADD COLUMN proxy_observed_at timestamptz;
ALTER TABLE vpn_agents ADD COLUMN connection_version integer NOT NULL DEFAULT 0;

-- Keep the existing status columns in place for rolling updates. One service
-- may have multiple independently metered credentials on the same account.
CREATE OR REPLACE VIEW vpn_account_policy_status AS
SELECT a.router_id,a.account_id,a.quota_limit_bytes,a.quota_period,
    a.quota_period_started_at,a.quota_period_ends_at,a.quota_bypass_until,a.lifetime_rx_bytes,
    a.lifetime_tx_bytes,a.period_rx_bytes,a.period_tx_bytes,a.expires_at,
    a.bandwidth_mode,a.download_limit_bps,a.upload_limit_bps,a.bandwidth_verified_at,
    a.bandwidth_error,a.bandwidth_bound_grants,a.wg_policy_error,a.accounting_started_at,
    a.last_usage_poll_at,a.last_activity_at,a.partial_protocols,a.last_coverage_gap_at, reason.blocked_reason,
  COALESCE(s.unmeasured,'{}') AS unmeasured_protocols, COALESCE(s.stale,'{}') AS stale_protocols,
  COALESCE(s.pending,false) OR a.ppp_connection_error IS NOT NULL OR a.wg_policy_error IS NOT NULL OR a.bandwidth_error IS NOT NULL
    OR (a.bandwidth_mode='custom' AND a.bandwidth_verified_at IS NULL) AS enforcement_pending,
  array_remove(ARRAY[a.wg_policy_error,a.bandwidth_error,a.ppp_connection_error] || COALESCE(s.errors,'{}'),NULL) AS enforcement_errors,
  a.connection_limit
FROM vpn_account_policies a
CROSS JOIN LATERAL (SELECT CASE WHEN a.expires_at<=now() THEN 'expired'
  WHEN a.quota_limit_bytes IS NOT NULL AND a.period_rx_bytes::numeric+a.period_tx_bytes >= a.quota_limit_bytes
    AND (a.quota_period_ends_at IS NULL OR a.quota_period_ends_at>now())
    AND (a.quota_bypass_until IS NULL OR a.quota_bypass_until<=now()) THEN 'quota' END AS blocked_reason) reason
LEFT JOIN LATERAL (
  SELECT array_agg(DISTINCT protocol ORDER BY protocol) FILTER (WHERE polled IS NULL) AS unmeasured,
    array_agg(DISTINCT protocol ORDER BY protocol) FILTER (WHERE polled < now() - make_interval(secs=>GREATEST(90,
      3 * COALESCE((SELECT (value->>'trafficPollSeconds')::int FROM settings WHERE key='performance_policy'),30)))) AS stale,
    array_agg(error) FILTER (WHERE error IS NOT NULL) AS errors, bool_or(pending) AS pending
  FROM (
    SELECT 'wireguard' AS protocol, p.last_counter_observed_at AS polled, NULL::text AS error,
      CASE WHEN reason.blocked_reason IS NOT NULL THEN p.remote_disabled IS DISTINCT FROM true
        ELSE p.disabled_reason IN ('quota','expired','bandwidth') END AS pending
    FROM peers p WHERE p.router_id=a.router_id AND coalesce(p.parent_peer_id,p.id)=a.account_id
    UNION ALL SELECT g.protocol,g.stats_updated_at,g.policy_error,
      CASE WHEN g.state='revoking' THEN false WHEN reason.blocked_reason IS NOT NULL THEN NOT g.policy_blocked
        ELSE g.policy_blocked END FROM vpn_grants g WHERE g.router_id=a.router_id AND g.request_id=a.account_id
  ) services
) s ON true;

-- Counts only. The companion retains address identities in memory.
CREATE VIEW vpn_account_connections AS
SELECT a.router_id,a.account_id,a.connection_limit,w.n AS wireguard_connections,
   a.ppp_connections,a.ppp_observed_at,a.ppp_connection_error,a.proxy_connections,a.proxy_observed_at,
   w.has_keys,w.wg_last_poll
FROM vpn_account_policies a
LEFT JOIN LATERAL (
  SELECT count(*) FILTER(WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false)
    AND p.last_handshake_parse_valid AND p.last_handshake_at IS NOT NULL
    AND p.last_handshake_at>=now()-make_interval(secs=>coalesce(
      (SELECT (value->>'onlineSeconds')::int FROM settings WHERE key='status_thresholds'),180)))::int AS n,
    count(*)>0 AS has_keys,min(p.last_statistics_poll_at) AS wg_last_poll
  FROM peers p WHERE p.router_id=a.router_id AND coalesce(p.parent_peer_id,p.id)=a.account_id
) w ON true;
