"use client";

import {useEffect,useRef,useState} from "react";
import {useRouter} from "next/navigation";
import Link from "next/link";
import Image from "next/image";
import {api} from "@/lib/client-api";
import {protocolLabels, isPpp, type AccessProtocol} from "@/lib/vpn-protocols";
type GrantSummary={id:string; protocol:AccessProtocol; state:string; lastError:string|null};
export type AccountSummary={id:string;name:string;router_id:string;router:string;peer_id:string|null;grants:GrantSummary[]};
export type AgentSummary={id:string;name:string;public_host:string|null;online:boolean;last_problem:string|null};

export function VpnAccessList({accounts,routers,canManage,canPair}:{accounts:AccountSummary[]; routers:AgentSummary[];canManage:boolean;canPair:boolean}) {
  const router=useRouter();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [secret,setSecret]=useState<{label:string;value:string;qr?:string}|null>(null);
  const [copied,setCopied]=useState(false);
  const revealed=useRef<HTMLElement>(null);
  useEffect(()=>{ if(secret) revealed.current?.scrollIntoView({block:"start"}); },[secret]);
  const [routerId,setRouterId]=useState(routers[0]?.id??"");
  const waiting = accounts.some(a => a.grants.some(g => !isPpp(g.protocol))) || routers.some(r => r.public_host && !r.online);
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setInterval(() => { if (!document.hidden) router.refresh(); }, 7000);
    return () => window.clearInterval(timer);
  }, [router, waiting]);
  const selected=routers.find(r=>r.id===routerId);
  async function run(payload:Record<string,string>, label:string) {
    setBusy(true);setError("");setSecret(null);setCopied(false);
    try {
      const result=await api<{credential?:string;token?:string;qr?:string}>("/api/vpn-access",{method:"POST",body:JSON.stringify(payload)});
      const value=result.credential??result.token;
      if(value)setSecret({label,value,qr:result.qr});
      router.refresh();
    } catch(e){setError(e instanceof Error?e.message:"Request failed.");}
    finally{setBusy(false);}
  }
  return <div className="form">
    {error&&<div className="form-message form-message-error" role="alert">{error}</div>}
    {secret&&<section ref={revealed} className="card card-body" role="region" aria-label="Credential"><h2>{secret.label}</h2>
      {secret.qr && <Image src={secret.qr} width={280} height={280} unoptimized alt="Scan to import this VPN configuration"/>}
      <pre className="code-block" tabIndex={0}>{secret.value}</pre><div className="actions">
        <button type="button" className="button" onClick={async()=>{
          try { await navigator.clipboard.writeText(secret.value); setCopied(true); }
          catch { setError("Select the credential above and copy it manually."); }
        }}>{copied ? "Copied" : "Copy"}</button>
        <button type="button" className="button" onClick={()=>setSecret(null)}>Hide credential</button></div></section>}
    <section className="card"><div className="card-header"><h2>Subscriber accounts</h2><button className="button" onClick={()=>router.refresh()}>Refresh status</button></div>
      <div className="card-body">{!accounts.length && <p>No subscriber accounts yet.</p>}
        {accounts.map(account=>{
          const agent = routers.find(r=>r.id===account.router_id);
          return <section className="card card-body" key={account.router_id+account.id}>
            <div className="card-header"><div><h3>{account.name}</h3><span>{account.router}</span></div>
              {canManage && agent && (!account.peer_id || account.grants.length < 5) &&
                <Link className="button" href={`/peers?create=1&account=${account.id}&accountRouter=${account.router_id}`}>Add services</Link>}
            </div>
            {account.peer_id && <p><Link href={`/peers/${account.peer_id}`}>WireGuard peer</Link></p>}
            {account.grants.map(g=><div key={g.id}><strong>{protocolLabels[g.protocol]}</strong>
              <p>{g.state === "pending" && !isPpp(g.protocol)
                ? (!agent?.public_host ? "Waiting for proxy pairing" : !agent.online ? "Waiting for proxy to reconnect" : "Waiting for proxy to apply configuration")
                : g.state === "active" && !isPpp(g.protocol) && !agent?.online ? "Last applied · proxy offline" : g.state}</p>{g.lastError && <p className="form-message form-message-error">{g.lastError}</p>}{canManage&&<div className="actions">
              {g.state==="active" && <button className="button" disabled={busy} onClick={()=>run({action:"reveal",id:g.id},account.name+" · "+protocolLabels[g.protocol])}>{isPpp(g.protocol) ? "Show credential" : "Show link and QR"}</button>}
              {isPpp(g.protocol)&&g.state!=="active" && <button className="button" disabled={busy} onClick={()=>run({action:"retry",id:g.id},account.name)}>Retry</button>}
              {g.state!=="revoking" && <button className="button" disabled={busy} onClick={()=>{if(window.confirm("Revoke "+protocolLabels[g.protocol]+" access for "+account.name+"?"))void run({action:"revoke",id:g.id},account.name);}}>Revoke</button>}</div>}
            </div>)}
          </section>;
        })}
      </div></section>
    {canPair&&routers.length>0&&<details className="card card-body"><summary>Proxy container pairing</summary>
      <form className="form" onSubmit={e=>{e.preventDefault();const host=String(new FormData(e.currentTarget).get("host"));
        if(selected?.public_host&&!window.confirm("Replace the pairing token? Update the token on this router's container."))return;
        void run({action:"pair",routerId,host},"Container pairing token");}}>
      <label className="form-group">Router<select className="field" value={routerId} onChange={e=>setRouterId(e.target.value)}>{routers.map(r=><option key={r.id} value={r.id}>{r.name}</option>)}</select></label>
      <label className="form-group">Public TLS hostname<input key={routerId} className="field" name="host" required defaultValue={selected?.public_host??""} placeholder="vpn.example.com"/></label>
      <span role="status">{selected?.online ? selected.last_problem || "Container connected" : selected?.public_host?"Waiting for container":"Awaiting pairing"}</span>
      <button className="button" disabled={busy}>{selected?.public_host?"Replace pairing token":"Generate pairing token"}</button></form></details>}
  </div>;
}
