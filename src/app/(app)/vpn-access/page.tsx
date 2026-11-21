import Link from "next/link";
import {redirect} from "next/navigation";
import {query} from "@/lib/db";
import {can,requireUser} from "@/lib/auth";
import {PageHeader} from "@/components/ui";
import {VpnAccessList, type GrantSummary, type AgentSummary} from "@/components/vpn-access-list";

export default async function VpnAccessPage() {
  const {user}=await requireUser("peer:view");
  if (!user) redirect("/login");
  const [grants,routers]=await Promise.all([
    query<GrantSummary>("SELECT g.id,g.name,g.protocol,g.state,r.name router FROM vpn_grants g JOIN routers r ON r.id=g.router_id ORDER BY g.name,r.name,g.protocol"),
    query<AgentSummary>("SELECT r.id,r.name,a.public_host,coalesce(a.last_seen_at>now()-interval '90 seconds',false) online FROM routers r LEFT JOIN vpn_agents a ON r.id=a.router_id WHERE r.enabled ORDER BY r.name")
  ]);
  return <><PageHeader title="VPN access" description="Subscriber credentials for PPP and proxy services. WireGuard tunnels are listed under Peers."
    actions={can(user,"peer:create")?<Link className="button button-primary" href="/peers?create=1">Create VPN user</Link>:undefined}/>
    <VpnAccessList grants={grants.rows} routers={routers.rows} canManage={can(user,"peer:create")} canPair={can(user,"router:manage")}/></>;
}
