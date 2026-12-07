-- The original provisioning form already used the WireGuard peer UUID as the
-- request UUID for all of the subscriber's other protocols. Keep those IDs.
ALTER TABLE vpn_grants ADD COLUMN last_error text;
ALTER TABLE vpn_agents ADD COLUMN last_problem text;

CREATE VIEW vpn_accounts AS
WITH grants AS (
  SELECT request_id, router_id, min(name) AS name,
         array_agg(protocol ORDER BY protocol) AS protocols
  FROM vpn_grants
  GROUP BY request_id, router_id
)
SELECT coalesce(p.id, g.request_id) AS id,
       coalesce(p.router_id, g.router_id) AS router_id,
       coalesce(p.name, g.name) AS name,
       p.id AS peer_id,
       coalesce(g.protocols, ARRAY[]::text[]) AS protocols
FROM peers p
FULL JOIN grants g ON p.id = g.request_id AND p.router_id = g.router_id;
