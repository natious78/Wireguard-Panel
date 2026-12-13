import Link from "next/link";
import {notFound,redirect} from "next/navigation";
import {ArrowDownToLine,ArrowLeft,ArrowUpFromLine,CalendarRange,Clock3} from "lucide-react";
import {z} from "zod";
import {query} from "@/lib/db";
import {can,requireUser} from "@/lib/auth";
import {formatBytes} from "@/server/status";
import {getAccount} from "@/server/account-directory";
import {getAccountCap} from "@/server/fair-sharing";
import {periodLabel} from "@/server/quota";
import {AccountDate,AccountState,AccountUsage} from "@/components/account-directory";
import {AccountPolicyEditor} from "@/components/account-policy-editor";
import {AccountServices,type AgentSummary,type GrantSummary} from "@/components/vpn-access-list";
import {AccountRefresh} from "@/components/account-refresh";

export const metadata={title:"Account details"};
const rate=(bps:string|null)=>bps ? Number(bps)/1e6+" Mbps" : "Unlimited";
export default async function AccountPage({params}:{params:Promise<{routerId:string;id:string}>}) {
  const {user}=await requireUser("peer:view"); if(!user)redirect("/login");
  const {routerId,id}=await params;
  if(![routerId,id].every(v=>z.string().uuid().safeParse(v).success))notFound();
  const [a,effectiveCap,grants,agent]=await Promise.all([getAccount(routerId,id),getAccountCap(routerId,id),
    query<GrantSummary>(`SELECT id,protocol,state,last_error AS "lastError", policy_blocked AS "policyDisabled" FROM vpn_grants WHERE router_id=$1 AND request_id=$2 ORDER BY protocol`,[routerId,id]),
    query<AgentSummary>(`SELECT r.id,r.name,a.public_host,a.last_problem,coalesce(a.last_seen_at>now()-interval '90 seconds',false) online FROM routers r LEFT JOIN vpn_agents a ON a.router_id=r.id WHERE r.id=$1 AND r.enabled`,[routerId])]);
  if(!a)notFound();
  const initial={quotaLimitBytes:a.quota_limit_bytes,quotaPeriod:a.quota_period,expiresAt:a.expires_at?.toISOString()||null,bandwidthMode:a.bandwidth_mode,downloadLimitBps:a.download_limit_bps,uploadLimitBps:a.upload_limit_bps};
  const sampled=!!a.last_usage_poll_at||BigInt(a.lifetime_rx_bytes)+BigInt(a.lifetime_tx_bytes)>0n;
  const missing=a.unmeasured_protocols||[];const stale=a.stale_protocols||[];
  return <div className="account-layout"><Link className="account-back" href="/vpn-access"><ArrowLeft/>Subscriber accounts</Link>
    <header className="page-header account-header"><div><h1 className="page-title">{a.name}</h1><p className="page-subtitle">{a.router}{a.client_ip && " · "+a.client_ip}</p></div><div className="actions"><AccountState row={a}/><AccountRefresh/></div></header>
    {(a.enforcement_pending||a.bandwidth_error||a.enforcement_errors?.length>0)&&<div className="card account-warning" role="status"><strong>{a.enforcement_pending?"Waiting for policy enforcement":"Policy needs attention"}</strong>{[...new Set([a.bandwidth_error,...(a.enforcement_errors||[])].filter(Boolean))].map(msg=><p key={msg}>{msg}</p>)}</div>}
    <div className="account-detail-grid"><section className="card"><div className="card-header"><h2>Account usage</h2>
      {can(user,"traffic:view") && <Link className="button button-small" href={`/vpn-access/${routerId}/${id}/traffic`}><CalendarRange aria-hidden/>Traffic history</Link>}
    </div><div className="card-body">
      <div className="account-usage-hero"><span>Current usage</span><AccountUsage row={a}/></div>
      <dl className="account-facts"><div><dt><ArrowUpFromLine/>Lifetime upload</dt><dd>{sampled?formatBytes(a.lifetime_rx_bytes):"Awaiting sample"}</dd></div><div><dt><ArrowDownToLine/>Lifetime download</dt><dd>{sampled?formatBytes(a.lifetime_tx_bytes):"Awaiting sample"}</dd></div>
        <div><dt><Clock3/>Latest usage reading</dt><dd>{a.last_usage_poll_at?<AccountDate date={a.last_usage_poll_at} withTime/>:"Awaiting sample"}</dd></div></dl>
      {a.partial_protocols?.length>0&&<p className="text-warning">Incomplete traffic history · {a.partial_protocols.join(", ")}{a.last_coverage_gap_at&&<> · latest gap <AccountDate date={a.last_coverage_gap_at} withTime/></>}</p>}{missing.length>0&&<p className="cell-sub">Awaiting first reading · {missing.join(", ")}</p>}{stale.length>0&&<p className="text-warning">Stale readings · {stale.join(", ")}</p>}
    </div></section><section className="card"><div className="card-header"><h2>Limits and expiration</h2></div><div className="card-body">
      <dl className="account-facts"><div><dt>Traffic allowance</dt><dd>{a.quota_limit_bytes?formatBytes(a.quota_limit_bytes)+" · "+periodLabel(a.quota_period):"Unlimited"}</dd></div>
      {a.quota_period_ends_at&&<div><dt>Next quota reset</dt><dd><AccountDate date={a.quota_period_ends_at} withTime/></dd></div>}
      <div><dt>Account speed limit</dt><dd>{effectiveCap ? rate(effectiveCap.downloadBps)+" ↓ / "+rate(effectiveCap.uploadBps)+" ↑" : "Unlimited"}{a.bandwidth_mode==="default" && " · Inherited"}</dd></div>
      <div><dt>Expiration</dt><dd><AccountDate date={a.expires_at} withTime/></dd></div></dl>
      <AccountPolicyEditor id={id} routerId={routerId} initial={initial} canEdit={can(user,"peer:update")} canReset={can(user,"traffic:reset")}/>
    </div></section></div>
    <AccountServices id={id} name={a.name} routerId={routerId} peerId={a.peer_id} grants={grants.rows} agent={agent.rows[0]} permissions={{create:can(user,"peer:create"),download:can(user,"peer:download_config"),remove:can(user,"peer:delete")}} blocked={!!a.blocked_reason}/>
  </div>;
}
