"use client";

import {useEffect,useState} from "react";
import {useRouter} from "next/navigation";
import {api} from "@/lib/client-api";
import {protocolLabels, isPpp, type AccessProtocol} from "@/lib/vpn-protocols";
export type GrantSummary={id:string; name:string; protocol:AccessProtocol; state:string; router:string};
export type AgentSummary={id:string;name:string;public_host:string|null;online:boolean};

export function VpnAccessList({grants,routers,canManage,canPair}:{grants:GrantSummary[]; routers:AgentSummary[];canManage:boolean;canPair:boolean}) {
  const router=useRouter();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [secret,setSecret]=useState<{label:string;value:string}|null>(null);
  const [routerId,setRouterId]=useState(routers[0]?.id??"");
  const waiting = grants.some(g => !isPpp(g.protocol) && g.state !== "active") || routers.some(r => r.public_host && !r.online);
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => { if (!document.hidden) router.refresh(); }, 7000);
    return () => window.clearInterval(timer);
  }, [router, waiting]);
  const selected=routers.find(r=>r.id===routerId);
  async function run(payload:Record<string,string>, label:string) {
    setBusy(true);setError("");setSecret(null);
    try {
      const result=await api<{credential?:string;token?:string}>("/api/vpn-access",{method:"POST",body:JSON.stringify(payload)});
      const value=result.credential??result.token;
      if(value)setSecret({label,value});
      router.refresh();
    } catch(e){setError(e instanceof Error?e.message:"Request failed.");}
    finally{setBusy(false);}
  }
  return <div className="form">
    {error&&<div className="form-message form-message-error" role="alert">{error}</div>}
    {secret&&<section className="card card-body"><h2>{secret.label}</h2><pre className="code-block">{secret.value}</pre>
      <button type="button" className="button" onClick={()=>setSecret(null)}>Hide credential</button></section>}
    <section className="card"><div className="card-header"><h2>Subscriber services</h2><button className="button" onClick={()=>router.refresh()}>Refresh status</button></div>
      <div className="card-body">{grants.length===0?<p>No PPP or proxy credentials have been created.</p>:grants.map(g=>
        <div className="card-body" key={g.id}><strong>{g.name} · {protocolLabels[g.protocol]}</strong>
          <p>{g.router} · {g.state}</p>{canManage&&<div className="actions">
          {g.state==="active" && <button className="button" disabled={busy} onClick={()=>run({action:"reveal",id:g.id},g.name+" · "+protocolLabels[g.protocol])}>Show credential</button>}
          {isPpp(g.protocol)&&g.state!=="active" && <button className="button" disabled={busy} onClick={()=>run({action:"retry",id:g.id},g.name)}>Retry</button>}
          {g.state!=="revoking" && <button className="button" disabled={busy} onClick={()=>{if(window.confirm("Revoke "+protocolLabels[g.protocol]+" access for "+g.name+"?"))void run({action:"revoke",id:g.id},g.name);}}>Revoke</button>}</div>}
        </div>)}</div></section>
    {canPair&&routers.length>0&&<details className="card card-body"><summary>Proxy container pairing</summary>
      <form className="form" onSubmit={e=>{e.preventDefault();const host=String(new FormData(e.currentTarget).get("host"));
        if(selected?.public_host&&!window.confirm("Replace the pairing token? Update the token on this router's container."))return;
        void run({action:"pair",routerId,host},"Container pairing token");}}>
      <label className="form-group">Router<select className="field" value={routerId} onChange={e=>setRouterId(e.target.value)}>{routers.map(r=><option key={r.id} value={r.id}>{r.name}</option>)}</select></label>
      <label className="form-group">Public TLS hostname<input key={routerId} className="field" name="host" required defaultValue={selected?.public_host??""} placeholder="vpn.example.com"/></label>
      <span role="status">{selected?.online?"Container connected":selected?.public_host?"Waiting for container":"Awaiting pairing"}</span>
      <button className="button" disabled={busy}>{selected?.public_host?"Replace pairing token":"Generate pairing token"}</button></form></details>}
  </div>;
}
