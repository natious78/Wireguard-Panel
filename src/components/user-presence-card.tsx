"use client";

import {useEffect,useRef,useState} from "react";
import Link from "next/link";
import {useRouter} from "next/navigation";
import {ArrowDown,ArrowRight,ArrowUp,ArrowUpDown,CalendarClock,CalendarX2,ChevronRight,
  CircleDashed,CircleHelp,CirclePause,Clock3,Gauge,Search,ServerOff,ShieldAlert,UsersRound,Wifi,WifiOff,X} from "lucide-react";
import {protocolLabels} from "@/lib/vpn-protocols";
import type {UserPresence} from "@/server/user-presence";
import {connectionState,labels,matchesFilter,userCounts,type UserFilter} from "./user-presence-filters";
import "./user-presence.css";

type Protocol=UserPresence["protocols"][number];
const protocols=Object.keys(protocolLabels) as Protocol[];
const indicators = {
  online: [Wifi,"success"], recent:[Clock3,"blue"], offline:[WifiOff,"muted"],
  never:[CircleDashed,"muted"], unreachable:[ServerOff,"warning"], unknown:[CircleHelp,"warning"],
  expiring:[CalendarClock,"warning"], expired:[CalendarX2,"danger"], near:[Gauge,"warning"],
  quota:[ShieldAlert,"danger"], disabled:[CirclePause,"muted"]
} as const;
const groups=[
  {name:"Connections",keys:["online","recent","offline","never","unreachable","unknown"]},
  {name:"Account alerts",keys:["expiring","expired","near","quota","disabled"]}
] as const;
const explanations:Partial<Record<UserFilter,string>>={
  expiring:"Accounts expiring in the next 7 days", near:"Accounts using 80% to under 100% of their quota",
  recent:"Recent WireGuard handshake, currently offline", never:"No recorded connection on any WireGuard key",
  unreachable:"The router could not be reached", unknown:"Current connection data is unavailable",
  offline:"No active connection or recent handshake"
};
const sortKeys={name:"User",router:"Router",protocol:"Connection",expiresAt:"Expires",quotaPercent:"Quota used"};
type SortKey=keyof typeof sortKeys;
const userKey=(user:UserPresence)=>user.routerId+"/"+user.id;
const dateFormat=new Intl.DateTimeFormat("en-GB",{day:"numeric",month:"short",year:"numeric",timeZone:"UTC"});

function Connection({user}:{user:UserPresence}) {
  const state=connectionState(user);
  if (state!=="online") return <span className={"presence-status tone-"+indicators[state][1]}>{labels[state]}</span>;
  return <span className="presence-tags">
    {user.protocols.map(p=><span key={p}>{protocolLabels[p]}</span>)}
    {user.partial&&<small>Partial data</small>}
  </span>;
}

export function UserPresenceCard({users}:{users:UserPresence[]}) {
  const router=useRouter();
  const dialog=useRef<HTMLDialogElement>(null);
  const [opened,setOpened]=useState(false);
  const [filter,setFilter]=useState<UserFilter>("online");
  const [search,setSearch]=useState("");
  const [protocol,setProtocol]=useState<Protocol|"">("");
  const [sort,setSort]=useState<SortKey>("name");
  const [descending,setDescending]=useState(false);
  const counts=userCounts(users);
  const percent=users.length ? Math.round(counts.online/users.length*100) : 0;
  const activeProtocols=protocols.map(id=>({id,count:users.filter(u=>u.protocols.includes(id)).length}))
    .filter(p=>p.count>0).sort((a,b)=>b.count-a.count);
  const showDates=filter==="expiring"||filter==="expired";
  const showQuota=filter==="near"||filter==="quota";
  const hasProtocols=filter==="all"||filter==="online"||filter==="expiring"||filter==="near";
  const columns:SortKey[]=["name",showDates?"expiresAt":showQuota?"quotaPercent":"router","protocol"];

  function changeFilter(next:UserFilter, active:Protocol|""="") {
    setFilter(next);
    setProtocol(active);
    setSort(next==="expiring"||next==="expired"?"expiresAt":next==="near"||next==="quota"?"quotaPercent":"name");
    setDescending(next==="expired"||next==="near"||next==="quota");
  }
  function open(next:UserFilter, active:Protocol|""="") {
    setSearch("");
    changeFilter(next,active);
    setOpened(true);
    router.refresh();
  }
  useEffect(()=>{
    if(!opened) return;
    if(dialog.current&&!dialog.current.open) dialog.current.showModal();
    const onVisible=()=>{if(!document.hidden) router.refresh();};
    document.addEventListener("visibilitychange",onVisible);
    return ()=>document.removeEventListener("visibilitychange",onVisible);
  },[opened,router]);

  function changeSort(key:SortKey) {
    setDescending(key===sort&&!descending);
    setSort(key);
  }
  const normalized=search.trim().toLowerCase();
  const matching=opened ? users.filter(user=>matchesFilter(user,filter) &&
    (!protocol||user.protocols.includes(protocol)) &&
    [user.name,user.router,...user.protocols.map(p=>protocolLabels[p])].some(value=>value.toLowerCase().includes(normalized))) : [];
  function value(user:UserPresence) {
    if(sort==="protocol") return user.protocols.map(p=>protocolLabels[p]).join(", ")||labels[connectionState(user)];
    return user[sort] ?? "";
  }
  matching.sort((a,b)=>{
    const left=value(a),right=value(b);
    const order=typeof left==="number"&&typeof right==="number" ? left-right :
      String(left).localeCompare(String(right),"en",{sensitivity:"base",numeric:true});
    return (descending?-order:order)||a.name.localeCompare(b.name,"en");
  });

  return <>
    <section className="card presence-card" aria-labelledby="presence-heading">
      <div className="card-header">
        <h2 id="presence-heading"><UsersRound aria-hidden/>Users</h2>
        <button type="button" className="button button-small" aria-haspopup="dialog" onClick={()=>open("all")}>
          View users <ArrowRight aria-hidden/>
        </button>
      </div>
      <button type="button" className="presence-overview" aria-haspopup="dialog" onClick={()=>open("online")}>
        <span className="presence-total">
          <strong>{counts.online}</strong>
          <span>online of {counts.all} {counts.all===1?"user":"users"}</span>
          <b aria-hidden>{counts.all?percent+"%":"—"}</b>
        </span>
        <span className="presence-meter" aria-hidden><span style={{width:percent+"%"}}/></span>
      </button>
      <div className="presence-groups">
        {groups.map(group=><div key={group.name}>
          <h3>{group.name}</h3>
          {group.keys.map(key=>{
            if (key==="unknown"&&!counts.unknown) return null;
            const [Icon,tone]=indicators[key];
            return <button type="button" key={key} className={"presence-row tone-"+tone} aria-haspopup="dialog"
              onClick={()=>open(key)} title={explanations[key]}>
              <Icon aria-hidden/>
              <span>{key==="unreachable"?<><span className="presence-prefix">Router </span>unreachable</>:labels[key]}</span>
              <strong className={counts[key]?"":"is-zero"}>{counts[key]}</strong>
              <ChevronRight className="presence-arrow" aria-hidden/>
            </button>;
          })}
        </div>)}
      </div>
      {activeProtocols.length>0&&<div className="presence-active">
        <div className="presence-active-heading">
          <h3>Active protocols</h3>
          {users.some(u=>u.protocols.length>1)&&<small>Some users have multiple protocols</small>}
        </div>
        <div>{activeProtocols.map(({id,count})=>
          <button key={id} type="button" aria-haspopup="dialog" onClick={()=>open("online",id)}>
            <span>{protocolLabels[id]}</span><strong>{count}</strong>
          </button>)}</div>
      </div>}
    </section>
    <dialog className="presence-dialog" aria-labelledby="presence-title" ref={dialog} onClose={()=>setOpened(false)}
      onClick={e=>{if(e.target===e.currentTarget) dialog.current?.close();}}>
      {opened&&<div className="presence-sheet">
        <header className="dialog-header">
          <div><h2 id="presence-title">Users</h2>
            <p>{explanations[filter] ?? (counts.online+" online of "+counts.all+" users")}</p></div>
          <button type="button" className="button button-ghost icon-button" aria-label="Close users" onClick={()=>dialog.current?.close()}><X aria-hidden/></button>
        </header>
        <div className={"presence-controls"+(hasProtocols?"":" no-protocol")}>
          <select className="field" aria-label="User status" value={filter}
            onChange={e=>changeFilter(e.target.value as UserFilter)}>
            <option value="all">All users ({counts.all})</option>
            {groups.map(group=><optgroup label={group.name} key={group.name}>
              {group.keys.map(key=><option key={key} value={key}>{labels[key]} ({counts[key]})</option>)}
            </optgroup>)}
          </select>
          <label className="presence-search"><Search aria-hidden/><input className="field" type="search" aria-label="Find a user or router" placeholder="Find a user or router" value={search} onChange={e=>setSearch(e.target.value)}/></label>
          {hasProtocols&&<select aria-label="Active protocol" value={protocol} className="field" onChange={e=>setProtocol(e.target.value as Protocol|"")}>
            <option value="">All protocols</option>
            {protocols.map(p=><option key={p} value={p}>{protocolLabels[p]}</option>)}
          </select>}
        </div>
        <div className="presence-results" key={filter+protocol+search}>
          {matching.length ? <table>
            <thead><tr>{columns.map(key=>{
              const Icon=sort!==key?ArrowUpDown:descending?ArrowDown:ArrowUp;
              return <th scope="col" key={key} aria-sort={sort!==key?"none":descending?"descending":"ascending"}>
                <button type="button" onClick={()=>changeSort(key)}>{sortKeys[key]}<Icon aria-hidden/></button>
              </th>;
            })}</tr></thead>
            <tbody>{matching.map(user=><tr key={userKey(user)}>
              <td><Link href={"/vpn-access/"+userKey(user)} prefetch={false} onClick={()=>dialog.current?.close()}>
                {user.status==="online"&&<><span className="presence-dot"/><span className="sr-only">Online · </span></>}
                <span>{user.name}{(showDates||showQuota)&&<small>{user.router}</small>}</span>
              </Link></td>
              <td>{showDates && user.expiresAt ?
                <time dateTime={user.expiresAt} title={new Date(user.expiresAt).toUTCString()}>{dateFormat.format(new Date(user.expiresAt))}</time> :
                showQuota && user.quotaPercent!==null ? (user.nearQuota&&user.quotaPercent>=99.95?"<100":user.quotaPercent.toFixed(1))+"%" : user.router}</td>
              <td><div className="presence-protocols"><Connection user={user}/><ChevronRight aria-hidden/></div></td>
            </tr>)}</tbody>
          </table>:
          <div className="quiet-state"><UsersRound aria-hidden/><p>{search||protocol?"No users match these filters.":!counts.all?"No users yet.":"No users in this group."}</p>
            {(search||protocol)&&<button type="button" className="button button-small" onClick={()=>{setSearch("");setProtocol("");}}>Clear filters</button>}</div>}
        </div>
        <footer><span role="status">{matching.length} {matching.length===1?"user":"users"}</span>
          <span>{showDates?"Dates in UTC · ":""}Refreshes every 30 seconds</span></footer>
      </div>}
    </dialog>
  </>;
}
