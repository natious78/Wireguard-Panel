import Link from "next/link";
import {redirect} from "next/navigation";
import {query} from "@/lib/db";
import {can,requireUser} from "@/lib/auth";
import {PageHeader} from "@/components/ui";
import {VpnAccessList, type AccountSummary, type AgentSummary} from "@/components/vpn-access-list";

export default async function VpnAccessPage() {
  const {user}=await requireUser("peer:view");
  if (!user) redirect("/login");
  const [accounts,routers]=await Promise.all([
    query<AccountSummary>(`SELECT a.id,a.name,a.router_id,a.peer_id,r.name AS router,
      coalesce(json_agg(json_build_object('id',g.id,'protocol',g.protocol,'state',g.state,'lastError',g.last_error)
        ORDER BY g.protocol) FILTER (WHERE g.id IS NOT NULL),'[]'::json) AS grants
      FROM vpn_accounts a JOIN routers r ON r.id=a.router_id
      LEFT JOIN vpn_grants g ON g.request_id=a.id AND g.router_id=a.router_id
      GROUP BY a.id,a.name,a.router_id,a.peer_id,r.name ORDER BY a.name,r.name,a.id`),
    query<AgentSummary>("SELECT r.id,r.name,a.public_host,a.last_problem,coalesce(a.last_seen_at>now()-interval '90 seconds',false) online FROM routers r LEFT JOIN vpn_agents a ON r.id=a.router_id WHERE r.enabled ORDER BY r.name")
  ]);
  return <><PageHeader title="VPN access" description="Manage WireGuard, PPP and V2Ray configurations for each subscriber."
    actions={can(user,"peer:create")?<Link className="button button-primary" href="/peers?create=1">Create VPN user</Link>:undefined}/>
    <VpnAccessList accounts={accounts.rows} routers={routers.rows} canManage={can(user,"peer:create")} canPair={can(user,"router:manage")}/></>;
}
