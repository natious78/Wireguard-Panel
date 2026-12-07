import { query } from "@/lib/db";

export async function unavailableProxies() {
  const result = await query<{ id: string; name: string; last_seen_at: Date | null; last_problem: string | null }>(`
    SELECT r.id, r.name, a.last_seen_at, a.last_problem
    FROM vpn_agents a JOIN routers r ON r.id = a.router_id
    WHERE r.enabled AND (a.last_problem IS NOT NULL OR a.last_seen_at IS NULL OR a.last_seen_at <= now() - interval '90 seconds')
    ORDER BY r.name, r.id`);
  return result.rows.map(row => ({ id: row.id, name: row.name, lastSeen: row.last_seen_at?.toISOString() ?? null, problem: row.last_problem }));
}
