import Link from "next/link";
import {notFound,redirect} from "next/navigation";
import {ArrowDownToLine,ArrowLeft,ArrowUpFromLine,CalendarRange,Clock3} from "lucide-react";
import {z} from "zod";
import {query} from "@/lib/db";
import {can,requireUser} from "@/lib/auth";
import {formatBytes} from "@/server/status";
import {getStatusThresholds} from "@/server/settings";
import {isPpp} from "@/lib/vpn-protocols";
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
  const [a,effectiveCap,grants,agent,devices,pools,observations,thresholds]=await Promise.all([getAccount(routerId,id),getAccountCap(routerId,id),
    query<GrantSummary>(`SELECT id,protocol,state,device_slot AS slot,connection_held AS held,last_error AS "lastError", policy_blocked AS "policyDisabled" FROM vpn_grants WHERE router_id=$1 AND request_id=$2 ORDER BY protocol,device_slot`,[routerId,id]),
    query<AgentSummary>(`SELECT r.id,r.name,a.public_host,a.connection_version,a.last_problem,coalesce(a.last_seen_at>now()-interval '90 seconds',false) online FROM routers r LEFT JOIN vpn_agents a ON a.router_id=r.id WHERE r.id=$1 AND r.enabled`,[routerId]),
    query<{id:string;name:string;ip:string|null;pool:string|null}>(`SELECT id,name,host(client_ip::inet) ip,pool_id AS pool FROM peers
      WHERE router_id=$1 AND coalesce(parent_peer_id,id)=$2 ORDER BY parent_peer_id NULLS FIRST,created_at`,[routerId,id]),
    query<{id:string;name:string}>(`SELECT w.id,w.name||' · '||i.name AS name FROM wireguard_pools w JOIN wireguard_interfaces i ON w.interface_id=i.id
      WHERE w.router_id=$1 AND w.enabled ORDER BY w.name`,[routerId]),
    query<{wg:number|null;ppp:number|null;proxy:number|null}>(`SELECT
      CASE WHEN c.wg_last_poll>now()-make_interval(secs=>greatest(90,3*coalesce((SELECT (value->>'trafficPollSeconds')::int FROM settings WHERE key='performance_policy'),30)))
        AND NOT EXISTS (SELECT 1 FROM peers p WHERE p.router_id=c.router_id AND coalesce(p.parent_peer_id,p.id)=c.account_id
          AND (p.last_statistics_poll_at IS NULL OR NOT p.last_handshake_parse_valid)) THEN c.wireguard_connections END wg,
      CASE WHEN c.ppp_observed_at>now()-interval '30 seconds' AND c.ppp_connection_error IS NULL THEN c.ppp_connections END ppp,
      CASE WHEN c.proxy_observed_at>now()-interval '30 seconds' THEN c.proxy_connections END proxy
      FROM vpn_account_connections c WHERE router_id=$1 AND account_id=$2`,[routerId,id]),getStatusThresholds()]);

  if(!a)notFound();
  const gateway=agent.rows[0];
  const hasProxy=a.protocols.some(p=>!isPpp(p)),hasPpp=a.protocols.some(isPpp);
  const oldGateway=hasProxy && gateway?.online && !gateway.connection_version;
  const snapshot=observations.rows[0];
  const counts=[
    ...(a.peer_id?[{name:"WireGuard",count:snapshot?.wg}]:[]),
    ...(hasPpp?[{name:"PPP",count:snapshot?.ppp}]:[]),
    ...(hasProxy?[{name:"VLESS / VMess",count:gateway?.online&&!oldGateway?snapshot?.proxy:null}]:[])
  ];
  const unknown=counts.some(c=>c.count==null);
  const used=counts.reduce((sum,c)=>sum+(c.count??0),0);
  const initial={connectionLimit:a.connection_limit,quotaLimitBytes:a.quota_limit_bytes,quotaPeriod:a.quota_period,expiresAt:a.expires_at?.toISOString()||null,bandwidthMode:a.bandwidth_mode,downloadLimitBps:a.download_limit_bps,uploadLimitBps:a.upload_limit_bps};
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
      <div><dt>Simultaneous users</dt><dd>{a.connection_limit}</dd></div>
      <div><dt>Account speed limit</dt><dd>{effectiveCap ? rate(effectiveCap.downloadBps)+" ↓ / "+rate(effectiveCap.uploadBps)+" ↑" : "Unlimited"}{a.bandwidth_mode==="default" && " · Inherited"}</dd></div>
      <div><dt>Expiration</dt><dd><AccountDate date={a.expires_at} withTime/></dd></div></dl>
      <AccountPolicyEditor id={id} routerId={routerId} initial={initial} canEdit={can(user,"peer:update")} canReset={can(user,"traffic:reset")}/>
    </div></section></div>
    <section className="card connection-panel" aria-label="Shared connections">
      <div className="connection-totals">
        <div><h2>Shared connections</h2><strong>{unknown?"Unknown":used} <span>/ {a.connection_limit} in use</span></strong></div>
        <dl>{counts.map(c=><div key={c.name}><dt>{c.name}</dt><dd>{c.count??"Unknown"}</dd></div>)}</dl>
      </div>
      {oldGateway?<p className="text-warning">Update the proxy companion to enforce the connection limit.</p>:
        unknown?<p className="text-warning">Waiting for current connection counts.</p>:
        used>a.connection_limit?<p className="text-warning">Over the limit. Waiting for the router and proxy to reconcile.</p>:null}
      <details><summary>How connections are counted</summary>
        <p>All services draw from one limit. Changes can take a polling interval to appear.</p>
        {a.peer_id&&<p>Each WireGuard device needs a separate key. A handshake holds a slot for {thresholds.onlineSeconds} seconds and takes priority over other services.</p>}
        {hasPpp&&<p>Each active PPP session counts once. Add a login for each additional device.</p>}
        {hasProxy&&<p>VLESS and VMess each count one connection per public IP. Devices behind the same NAT using the same protocol can share one slot.</p>}
      </details>
    </section>
    <AccountServices devices={devices.rows} pools={pools.rows} limit={a.connection_limit} id={id} name={a.name} routerId={routerId} peerId={a.peer_id} grants={grants.rows} agent={agent.rows[0]} permissions={{create:can(user,"peer:create"),download:can(user,"peer:download_config"),remove:can(user,"peer:delete")}} blocked={!!a.blocked_reason}/>
  </div>;
}
