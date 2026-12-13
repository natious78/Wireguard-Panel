"use client";

import {useEffect,useRef,useState} from "react";
import Link from "next/link";
import {useRouter} from "next/navigation";
import {ArrowDown,ArrowRight,ArrowUp,ArrowUpDown,ChevronRight,Search,UsersRound,X} from "lucide-react";
import {protocolLabels} from "@/lib/vpn-protocols";
import type {UserPresence} from "@/server/user-presence";
import "./user-presence.css";

type Protocol=UserPresence["protocols"][number];
const names:Record<UserPresence["status"],string>={
  online:"Online",offline:"Offline",unknown:"Unknown",disabled:"Disabled",expired:"Expired",quota:"Quota reached"
};
const protocols=Object.keys(protocolLabels) as Protocol[];
const sortKeys={name:"User",router:"Router",protocol:"Active protocols"};
type SortKey=keyof typeof sortKeys;
const userKey=(user:UserPresence)=>user.routerId+"/"+user.id;
function Badges({user}:{user:UserPresence}) {
  if(!user.protocols.length) return <span className={"presence-status is-"+user.status}>{names[user.status]}</span>;
  return <span className="presence-tags">
    {user.protocols.map(p=><span key={p}>{protocolLabels[p]}</span>)}
    {user.partial&&<small>Partial data</small>}
  </span>;
}

export function UserPresenceCard({users}:{users:UserPresence[]}) {
  const router=useRouter();
  const dialog=useRef<HTMLDialogElement>(null);
  const [opened,setOpened]=useState(false);
  const [all,setAll]=useState(false);
  const [search,setSearch]=useState("");
  const [protocol,setProtocol]=useState<Protocol|"">("");
  const [sort,setSort]=useState<SortKey>("name");
  const [descending,setDescending]=useState(false);
  const online=users.filter(u=>u.status==="online");
  const uncertain=users.filter(u=>u.status==="unknown").length;
  const normalized=search.trim().toLowerCase();
  const matching=(all ? users : online).filter(user=>
    (!protocol||user.protocols.includes(protocol)) &&
    [user.name,user.router,...user.protocols.map(p=>protocolLabels[p])].some(value=>value.toLowerCase().includes(normalized)));
  const value=(user:UserPresence)=>sort==="protocol"?user.protocols.map(p=>protocolLabels[p]).join(", ")||names[user.status]:user[sort];
  matching.sort((a,b)=>(descending?-1:1)*value(a).localeCompare(value(b),"en",{sensitivity:"base",numeric:true}) || a.name.localeCompare(b.name,"en"));
  function open() {
    setSearch("");setProtocol("");setAll(false);setSort("name");setDescending(false);
    setOpened(true);router.refresh();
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
  return <>
    <section className="card presence-card" aria-labelledby="presence-heading">
      <div className="card-header">
        <h2 id="presence-heading">Users</h2>
        <button type="button" className="button button-small" aria-haspopup="dialog" onClick={open}>
          View users <ArrowRight aria-hidden/>
        </button>
      </div>
      <div className="presence-summary">
        <strong>{online.length}</strong><span>online of {users.length} {users.length===1?"user":"users"}</span>
        {uncertain>0&&<span className="presence-unknown">{uncertain} unknown</span>}
      </div>
      {online.length ? <ul className="presence-preview">
        {online.slice(0,4).map(user=><li key={userKey(user)}>
          <span className="presence-name"><span className="presence-dot"/>{user.name}</span>
          <Badges user={user}/>
        </li>)}
      </ul> : <div className="quiet-state"><UsersRound aria-hidden/><p>{!users.length?"No users yet.":uncertain?"No confirmed online users.":"No users online."}</p></div>}
      {online.length>4&&<p className="presence-more">+{online.length-4} more online</p>}
    </section>
    <dialog className="presence-dialog" aria-labelledby="presence-title" ref={dialog} onClose={()=>setOpened(false)}
      onClick={e=>{if(e.target===e.currentTarget) dialog.current?.close();}}>
      {opened&&<div className="presence-sheet">
        <header className="dialog-header">
          <div><h2 id="presence-title">Users</h2>
            <p>{online.length} online of {users.length}{uncertain>0&&" · "+uncertain+" unknown"}</p></div>
          <button type="button" aria-label="Close users" className="button button-ghost icon-button" onClick={()=>dialog.current?.close()}><X aria-hidden/></button>
        </header>
        <div className="presence-controls">
          <div role="group" aria-label="User status">
            <button type="button" aria-pressed={!all} onClick={()=>setAll(false)}>Online ({online.length})</button>
            <button type="button" aria-pressed={all} onClick={()=>setAll(true)}>All users ({users.length})</button>
          </div>
          <label className="presence-search"><Search aria-hidden/><input className="field" type="search" aria-label="Find a user or router" placeholder="Find a user or router" value={search} onChange={e=>setSearch(e.target.value)}/></label>
          <select aria-label="Active protocol" value={protocol} className="field" onChange={e=>setProtocol(e.target.value as Protocol|"")}>
            <option value="">All protocols</option>
            {protocols.map(p=><option key={p} value={p}>{protocolLabels[p]}</option>)}
          </select>
        </div>
        <div className="presence-results" key={String(all)+protocol+search}>
          {matching.length ? <table>
            <thead><tr>{(Object.keys(sortKeys) as SortKey[]).map(key=>{
              const Icon=sort!==key?ArrowUpDown:descending?ArrowDown:ArrowUp;
              return <th scope="col" key={key} aria-sort={sort!==key?"none":descending?"descending":"ascending"}>
                <button type="button" onClick={()=>changeSort(key)}>{sortKeys[key]}<Icon aria-hidden/></button>
              </th>;
            })}</tr></thead>
            <tbody>{matching.map(user=><tr key={userKey(user)}>
              <td><Link href={"/vpn-access/"+userKey(user)} prefetch={false} onClick={()=>dialog.current?.close()}>
                {user.status==="online"&&<><span className="presence-dot"/><span className="sr-only">Online · </span></>}
                <span>{user.name}</span>
              </Link></td>
              <td>{user.router}</td>
              <td><div className="presence-protocols"><Badges user={user}/><ChevronRight aria-hidden/></div></td>
            </tr>)}</tbody>
          </table>:
          <div className="quiet-state"><UsersRound aria-hidden/><p>{search||protocol?"No users match these filters.":all?"No users yet.":"No confirmed online users."}</p>
            {(search||protocol)&&<button type="button" className="button button-small" onClick={()=>{setSearch("");setProtocol("");}}>Clear filters</button>}</div>}
        </div>
        <footer><span role="status">{matching.length} {matching.length===1?"user":"users"}</span>
          <span>Refreshes every 30 seconds</span></footer>
      </div>}
    </dialog>
  </>;
}
