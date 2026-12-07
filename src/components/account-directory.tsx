import Link from "next/link";
import { ArrowDown, ArrowDownUp, ArrowUp, ChevronLeft, ChevronRight, Search, UsersRound } from "lucide-react";
import { accountUrl, pageSize, type AccountRecord, type DirectoryParams, type listAccounts } from "@/server/account-directory";
import { formatBytes } from "@/server/status";
import { protocolLabels } from "@/lib/vpn-protocols";
import { periodLabel, quotaState } from "@/server/quota";

export function directoryUrl(params:DirectoryParams={}) {
  const values = new URLSearchParams(Object.entries(params).filter(([,v])=>!!v && v!=="all") as [string,string][]);
  return "/vpn-access"+(values.size?"?"+values:"");
}
const dateLabel = new Intl.DateTimeFormat("en-GB",{day:"2-digit",month:"short",year:"numeric",timeZone:"UTC"});
export function AccountDate({date,withTime=false}:{date:Date|null;withTime?:boolean}) {
  if(!date)return <>Never</>;
  return <time dateTime={date.toISOString()} title={date.toUTCString()}>{dateLabel.format(date)}{withTime && " · "+date.toISOString().slice(11,16)+" UTC"}</time>;
}
export function AccountState({row}:{row:AccountRecord}) {
  const blocked=row.blocked_reason;
  return <span className={"account-state "+(blocked?"is-blocked":"is-active")}><i aria-hidden/>{blocked==="expired"?"Expired":blocked==="quota"?"Quota reached":"Within policy"}</span>;
}
export function Protocols({row}:{row:AccountRecord}) {
  const labels=[...(row.peer_id?["WireGuard"]:[]),...row.protocols.map(p=>protocolLabels[p])];
  return <div className="protocol-list">{labels.map(label=><span key={label}>{label}</span>)}</div>;
}
export function AccountUsage({row}:{row:AccountRecord}) {
  const period=BigInt(row.period_rx_bytes)+BigInt(row.period_tx_bytes);
  const known=!!row.last_usage_poll_at || period>0n;
  const pct=quotaState(period,row.quota_limit_bytes ? BigInt(row.quota_limit_bytes):null).percentage;
  return <div className="account-usage"><strong>{known?formatBytes(period):"Awaiting sample"}</strong>
    {known && (!!row.unmeasured_protocols?.length || !!row.stale_protocols?.length || !!row.partial_protocols?.length) && <small>Partial readings</small>}
    {row.quota_limit_bytes && known && <progress aria-label="Quota used" max="100" value={Math.min(100,pct||0)} className={(pct||0)>=80?"near-limit":""}/>}</div>;
}
type Results = Awaited<ReturnType<typeof listAccounts>>;
export function AccountDirectory({result}:{result:Results}) {
  const {rows,total,page,pages,params}=result;
  const current={q:params.q,filter:params.filter,sort:params.sort};
  function sortable(label:string,key:"name"|"usage"|"quota"|"expiry"|"router") {
    const active=params.sortBy===key;
    const Icon=active ? params.direction==="asc"?ArrowUp:ArrowDown : ArrowDownUp;
    const next=active ? params.direction==="asc"?"desc":"asc" : ["usage","quota"].includes(key)?"desc":"asc";
    return <th scope="col" aria-sort={active?(params.direction==="asc"?"ascending":"descending"):undefined}><Link href={directoryUrl({...current,sort:key+"-"+next})} className="sort-link">{label}<Icon aria-hidden/></Link></th>;
  }
  return <section className="card account-directory" aria-label="Subscriber directory">
    <div className="directory-tools"><form className="directory-search" action="/vpn-access" role="search">
      <label className="acct-sr" htmlFor="account-query">Search accounts</label><Search aria-hidden/>
      <input id="account-query" name="q" type="search" defaultValue={params.q} key={params.q} maxLength={200} placeholder="Search name, router, IP or comment"/>
      <input type="hidden" name="filter" value={params.filter}/><input type="hidden" name="sort" value={params.sort}/>
      <button className="button button-small" type="submit">Search</button>
    </form>{params.q && <Link className="button button-small" href={directoryUrl({...current,q:""})}>Clear search</Link>}
    <span className="result-count" aria-live="polite">{total.toLocaleString("en")} {total===1?"account":"accounts"}</span></div>
    <nav className="directory-tabs" aria-label="Account filters">{([["all","All accounts"],["near","Near quota"],["expiring","Expiring in 7 days"],["blocked","Blocked"]] as const).map(([key,label])=><Link aria-current={params.filter===key?"page":undefined} key={key} href={directoryUrl({...current,filter:key})}>{label}</Link>)}</nav>
    {total>0&&<form className="directory-mobile-sort" action="/vpn-access"><input type="hidden" name="q" value={params.q}/><input type="hidden" name="filter" value={params.filter}/><label>Sort by <select name="sort" defaultValue={params.sort} key={params.sort}>{Object.entries({name:"Subscriber",router:"Router",usage:"Usage",quota:"Allowance",expiry:"Expiration"}).flatMap(([key,label])=>["asc","desc"].map(dir=><option key={key+dir} value={key+"-"+dir}>{label} {dir==="asc"?"↑":"↓"}</option>))}</select></label><button className="button button-small">Apply</button></form>}
    {rows.length ? <div className="table-wrap directory-results"><table><thead><tr>{sortable("Subscriber","name")}{sortable("Router","router")}<th scope="col">Services</th>{sortable("Current usage","usage")}{sortable("Allowance","quota")}{sortable("Expiration","expiry")}<th scope="col">Account policy</th></tr></thead>
      <tbody>{rows.map(row=><tr key={row.router_id+row.id}>
        <td data-label="Subscriber"><Link className="account-name" href={accountUrl(row.router_id,row.id)}>{row.name}</Link>{row.client_ip && <span className="cell-sub directory-ip">{row.client_ip}</span>}</td>
        <td data-label="Router">{row.router}</td><td data-label="Services"><Protocols row={row}/></td><td data-label="Current usage"><AccountUsage row={row}/></td>
        <td data-label="Allowance">{row.quota_limit_bytes?<>{formatBytes(row.quota_limit_bytes)}<small>{periodLabel(row.quota_period)}</small></>:"Unlimited"}</td>
        <td data-label="Expiration"><AccountDate date={row.expires_at}/></td><td data-label="Account policy"><AccountState row={row}/></td>
      </tr>)}</tbody></table></div>:<div className="acct-empty"><UsersRound aria-hidden/><h3>{params.q || params.filter!=="all"?"No matching accounts":"No subscriber accounts yet"}</h3>
      {(params.q || params.filter!=="all") && <Link className="button" href="/vpn-access">Clear filters</Link>}</div>}
    {total>0&&<div className="directory-pager"><span>{(page-1)*pageSize+1}–{Math.min(page*pageSize,total)} of {total}</span><nav aria-label="Account pages">
      {page>1&&<Link className="button button-small" href={directoryUrl({...current,page:String(page-1)})}><ChevronLeft/>Previous</Link>}
      <span>Page {page} of {pages}</span>
      {page<pages&&<Link className="button button-small" href={directoryUrl({...current,page:String(page+1)})}>Next<ChevronRight/></Link>}
    </nav></div>}
  </section>;
}
