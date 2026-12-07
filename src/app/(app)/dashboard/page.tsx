import { Activity, CalendarClock, CirclePause, Gauge, Plus, Search, UsersRound } from "lucide-react";
import { AccountMetrics } from "@/components/account-metrics";
import { AccountRefresh } from "@/components/account-refresh";
import { AccountDate } from "@/components/account-directory";
import { accountTotals,accountUrl } from "@/server/account-directory";
import {can,requireUser} from "@/lib/auth";
import Link from "next/link";
import { StatusBadge } from "@/components/ui";
import { query } from "@/lib/db";
import { getStatusThresholds } from "@/server/settings";
import { formatBytes } from "@/server/status";
import { unavailableProxies } from "@/server/proxy-health";
import { ProxyHealthWarning } from "@/components/proxy-health-warning";

type Counts = { routers:string;connected:string;interfaces:string;peers:string;online:string;recent:string;offline:string;never:string;unreachable:string;disabled:string;expired:string; };
type RouterCard = { id:string;name:string;management_ip:string;connection_status:string;stats_poll_status:string;routeros_version:string|null;identity:string|null;interfaces:string;peers:string;online:string;last_synced_at:Date|null;last_stats_success_at:Date|null };

export const metadata = { title: "Dashboard" };

export default async function DashboardPage() {
  const thresholds = await getStatusThresholds();
  const [countsResult, routersResult, proxies, totals, watchlist, session] = await Promise.all([
    query<Counts>(`SELECT
      (SELECT count(*) FROM routers)::text routers,(SELECT count(*) FROM routers WHERE connection_status='connected')::text connected,
      (SELECT count(*) FROM wireguard_interfaces)::text interfaces,(SELECT count(*) FROM peers)::text peers,
      (SELECT count(*) FROM peers p JOIN routers r ON r.id=p.router_id WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status='reachable' AND p.last_handshake_at>now()-make_interval(secs=>$1))::text online,
      (SELECT count(*) FROM peers p JOIN routers r ON r.id=p.router_id WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status='reachable' AND p.last_handshake_at<=now()-make_interval(secs=>$1) AND p.last_handshake_at>now()-make_interval(secs=>$2))::text recent,
      (SELECT count(*) FROM peers p JOIN routers r ON r.id=p.router_id WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status='reachable' AND p.last_handshake_at<=now()-make_interval(secs=>$2))::text offline,
      (SELECT count(*) FROM peers p JOIN routers r ON r.id=p.router_id WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status<>'unreachable' AND p.last_handshake_at IS NULL)::text never,
      (SELECT count(*) FROM peers p JOIN routers r ON r.id=p.router_id WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status='unreachable')::text unreachable,
      (SELECT count(*) FROM peers WHERE (disabled OR coalesce(remote_disabled,false)) AND NOT expired AND quota_reached_at IS NULL)::text disabled,
      (SELECT count(*) FROM peers WHERE expired)::text expired`, [thresholds.onlineSeconds, thresholds.recentSeconds]),
    query<RouterCard>(`SELECT r.id,r.name,r.management_ip,r.connection_status,r.stats_poll_status,r.routeros_version,r.identity,r.last_synced_at,r.last_stats_success_at,
      count(DISTINCT i.id)::text interfaces,count(DISTINCT p.id)::text peers,count(DISTINCT p.id) FILTER(WHERE NOT p.disabled AND NOT coalesce(p.remote_disabled,false) AND NOT p.expired AND p.quota_reached_at IS NULL AND r.stats_poll_status='reachable' AND p.last_handshake_at>now()-make_interval(secs=>$1))::text online
      FROM routers r LEFT JOIN wireguard_interfaces i ON i.router_id=r.id LEFT JOIN peers p ON p.router_id=r.id GROUP BY r.id ORDER BY r.name`, [thresholds.onlineSeconds]),
    unavailableProxies(),accountTotals(),
    query<{id:string;router_id:string;name:string;router:string;expires_at:Date|null;reason:string}>(`SELECT a.id,a.router_id,a.name,r.name router,s.expires_at,
      CASE WHEN s.blocked_reason='expired' THEN 'Expired' WHEN s.blocked_reason='quota' THEN 'Quota reached'
      WHEN s.expires_at BETWEEN now() AND now()+interval '7 days' THEN 'Expiring soon' ELSE 'Near quota' END reason
      FROM vpn_accounts a JOIN vpn_account_policy_status s ON s.account_id=a.id AND s.router_id=a.router_id JOIN routers r ON r.id=a.router_id
      WHERE s.blocked_reason IS NOT NULL OR s.expires_at BETWEEN now() AND now()+interval '7 days' OR
      (s.quota_limit_bytes IS NOT NULL AND (s.period_rx_bytes::numeric+s.period_tx_bytes)*100>=s.quota_limit_bytes::numeric*80)
      ORDER BY (s.blocked_reason IS NOT NULL) DESC,s.expires_at ASC NULLS LAST,lower(a.name),a.router_id,a.id LIMIT 6`),requireUser("peer:view"),
  ]);
  const c = countsResult.rows[0];
  const disconnected = Number(c.routers) - Number(c.connected);
  const presence = [
    { label: "Online", status: "online", value: c.online, href: "/peers?status=online" },
    { label: "Recently active", status: "recent", value: c.recent, href: "/peers?status=recent" },
    { label: "Offline", status: "offline", value: c.offline, href: "/peers?status=offline" },
    { label: "Never connected", status: "never", value: c.never, href: "/peers?status=never" },
    { label: "Router unreachable", status: "router_unreachable", value: c.unreachable, href: "/peers?status=router_unreachable" },
    { label: "Disabled", status: "disabled", value: c.disabled, href: "/peers?status=disabled" },
    { label: "Expired", status: "expired", value: c.expired, href: "/peers?status=expired" },
  ];

  return <div className="account-layout dashboard-accounts">
    <header className="page-header account-header"><div><h1 className="page-title">Operations overview</h1></div><div className="actions"><AccountRefresh/>{session.user&&can(session.user,"peer:create")&&<Link className="button button-primary" href="/peers?create=1&from=accounts"><Plus/>Create account</Link>}</div></header>
    <ProxyHealthWarning initial={proxies}/>
    <AccountMetrics cards={[
      {label:"Subscriber accounts",value:totals.total,note:totals.active+" within policy",href:"/vpn-access",icon:UsersRound,tone:"teal"},
      {label:"Account traffic",value:totals.sampled?formatBytes(totals.lifetime):"Awaiting data",note:"Recorded lifetime usage",href:"/vpn-access?sort=usage-desc",icon:Activity,tone:"blue"},
      {label:"Expiring in 7 days",value:totals.expiring,href:"/vpn-access?filter=expiring",icon:CalendarClock,tone:"amber"},
      {label:"Blocked accounts",value:totals.blocked,href:"/vpn-access?filter=blocked",icon:CirclePause,tone:"red"}
    ]}/>
    <div className="dashboard-focus">
      <section className="card account-watch"><div className="card-header"><h2>Accounts needing attention</h2><Link className="button button-small" href="/vpn-access">All accounts</Link></div>
        <form action="/vpn-access" className="dashboard-search"><Search aria-hidden/><label className="acct-sr" htmlFor="dashboard-search">Search subscriber accounts</label><input id="dashboard-search" type="search" name="q" placeholder="Find an account" maxLength={200}/><button type="submit" className="button button-small">Search</button></form>
        {watchlist.rows.length ? <ul className="watch-list">{watchlist.rows.map(a=><li key={a.router_id+a.id}><div><Link className="account-name" href={accountUrl(a.router_id,a.id)}>{a.name}</Link><small>{a.router}</small></div>
        <div><span className={a.reason==="Expired"||a.reason==="Quota reached"?"text-danger":"text-warning"}>{a.reason}</span>{a.reason==="Expiring soon"&&<small><AccountDate date={a.expires_at}/></small>}</div></li>)}</ul>:
        <div className="quiet-state"><Gauge aria-hidden/><p>No accounts are near quota, expiring soon, or blocked.</p></div>}
      </section>
      <section className="card"><div className="card-header"><h2>WireGuard presence</h2><Link href="/peers" className="button button-small">View peers</Link></div>
        <div className="presence-summary-head"><strong>{c.online}</strong><span>online of {c.peers} peers</span></div>
        <div className="account-presence">{presence.map(item=><Link key={item.label} href={item.href}><StatusBadge status={item.status}>{item.label}</StatusBadge><strong>{item.value}</strong></Link>)}</div>
      </section>
    </div>
    <section className="card router-estate">
      <div className="card-header"><h2>Router health</h2><Link className="button button-small" href="/routers">Manage routers</Link></div>
      <div className="card-body"><p className="router-rollup">{c.connected} connected · {disconnected} unavailable · {c.interfaces} WireGuard interfaces</p><div className="router-grid">{routersResult.rows.map((router) => <article className="card router-card" key={router.id}>
        <div className="router-card-top"><div><h3><Link href={`/routers/${router.id}`}>{router.name}</Link></h3><div className="router-meta">{router.identity || router.management_ip}<br />RouterOS {router.routeros_version || "—"}</div></div><StatusBadge status={router.stats_poll_status === "unreachable" ? "router_unreachable" : router.connection_status} /></div>
        <div className="router-facts"><div className="router-fact"><strong>{router.interfaces}</strong><span>interfaces</span></div><div className="router-fact"><strong>{router.online}/{router.peers}</strong><span>online peers</span></div></div>
        <div className="cell-sub">Statistics confirmed {router.last_stats_success_at ? new Date(router.last_stats_success_at).toLocaleString() : "never"}</div>
      </article>)}</div></div>
    </section>
  </div>;
}
