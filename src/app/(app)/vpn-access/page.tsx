import Link from "next/link";
import {redirect} from "next/navigation";
import {CalendarClock, CirclePause, Gauge, Plus, UsersRound} from "lucide-react";
import {query} from "@/lib/db";
import {can,requireUser} from "@/lib/auth";
import {AccountDirectory} from "@/components/account-directory";
import {AccountRefresh} from "@/components/account-refresh";
import {ProxyPairing,type AgentSummary} from "@/components/vpn-access-list";
import {accountTotals,listAccounts,type DirectoryParams} from "@/server/account-directory";
import {AccountMetrics} from "@/components/account-metrics";

export const metadata={title:"Subscriber accounts"};
export default async function VpnAccessPage({searchParams}:{searchParams:Promise<DirectoryParams>}) {
  const {user}=await requireUser("peer:view");if(!user)redirect("/login");
  const [directory,totals,routers]=await Promise.all([listAccounts(await searchParams),accountTotals(),
    can(user,"router:manage")?query<AgentSummary>(`SELECT r.id,r.name,a.public_host,a.last_problem,coalesce(a.last_seen_at>now()-interval '90 seconds',false) online FROM routers r LEFT JOIN vpn_agents a ON r.id=a.router_id WHERE r.enabled ORDER BY r.name`):{rows:[]}]);
  return <div className="account-layout"><header className="page-header account-header"><div><h1 className="page-title">Subscriber accounts</h1></div>
    <div className="actions"><AccountRefresh/>{can(user,"peer:create")&&<Link className="button button-primary" href="/peers?create=1&from=accounts"><Plus/>Create account</Link>}</div></header>
    <AccountMetrics cards={[
      {label:"Total accounts",value:totals.total,icon:UsersRound,href:"/vpn-access",tone:"teal"},
      {label:"Near quota",value:totals.near,note:"80% or more used",icon:Gauge,href:"/vpn-access?filter=near",tone:"blue"},
      {label:"Expiring soon",value:totals.expiring,note:"Next 7 days",icon:CalendarClock,href:"/vpn-access?filter=expiring",tone:"amber"},
      {label:"Policy blocked",value:totals.blocked,icon:CirclePause,href:"/vpn-access?filter=blocked",tone:"red"}
    ]}/>
    <AccountDirectory result={directory}/>{routers.rows.length>0&&<ProxyPairing routers={routers.rows}/>}</div>;
}
