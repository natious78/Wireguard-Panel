"use client";

import {useEffect,useRef,useState} from "react";
import {useRouter} from "next/navigation";
import Image from "next/image";
import Link from "next/link";
import {KeyRound, Plus, QrCode} from "lucide-react";
import {api} from "@/lib/client-api";
import {protocolLabels, isPpp, type AccessProtocol} from "@/lib/vpn-protocols";

export type GrantSummary={id:string;protocol:AccessProtocol;state:string;lastError:string|null;policyDisabled:boolean};
export type AgentSummary={id:string;name:string;public_host:string|null;online:boolean;last_problem:string|null};
export type ServicePermissions={create:boolean;download:boolean;remove:boolean};
type Credential={label:string;value:string;qr?:string};

function CredentialResult({secret,close}:{secret:Credential;close:()=>void}) {
  const box=useRef<HTMLElement>(null);
  const [message,setMessage]=useState("");
  useEffect(()=>{box.current?.focus();},[]);
  return <section ref={box} tabIndex={-1} className="card card-body credential-result" aria-label="Credential">
    <h3>{secret.label}</h3>{secret.qr&&<Image src={secret.qr} width={280} height={280} unoptimized alt="Scan to import this VPN configuration"/>}
    <pre className="code-block" tabIndex={0}>{secret.value}</pre><div className="actions">
      <button type="button" className="button" onClick={async()=>{try{await navigator.clipboard.writeText(secret.value);setMessage("Copied.");}catch{setMessage("Select the credential and copy it manually.");}}}>Copy</button>
      <button type="button" className="button" onClick={close}>Hide credential</button><span role="status">{message}</span></div></section>;
}
async function requestAccess(payload:Record<string,string>) {
  return api<{credential?:string;token?:string;qr?:string}>("/api/vpn-access",{method:"POST",body:JSON.stringify(payload)});
}
export function ProxyPairing({routers}:{routers:AgentSummary[]}) {
  const router=useRouter();
  const [id,setId]=useState(routers[0]?.id||"");const selected=routers.find(r=>r.id===id);
  const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [secret,setSecret]=useState<Credential|null>(null);
  if(!selected)return null;
  return <details className="card card-body pairing-box"><summary>Proxy container pairing</summary>
    <form className="form" onSubmit={async e=>{e.preventDefault();const host=String(new FormData(e.currentTarget).get("host"));
      if(selected.public_host&&!window.confirm("Replace the pairing token? Update the token on the router's container."))return;
      setBusy(true);setError("");setSecret(null);
      try{const r=await requestAccess({action:"pair",routerId:id,host});if(r.token)setSecret({label:"Container pairing token",value:r.token});router.refresh();}
      catch(err){setError(err instanceof Error?err.message:"Pairing failed.");}finally{setBusy(false);}
    }}>
      <label className="form-group">Router<select className="field" value={id} onChange={e=>{setId(e.target.value);setSecret(null);}}>{routers.map(r=><option key={r.id} value={r.id}>{r.name}</option>)}</select></label>
      <label className="form-group">Public TLS hostname<input key={id} className="field" name="host" required defaultValue={selected.public_host||""} placeholder="vpn.example.com"/></label>
      <span role="status">{selected.online ? selected.last_problem || "Container connected" : selected.public_host?"Waiting for container":"Awaiting pairing"}</span>
      <button className="button" disabled={busy}>{selected.public_host?"Replace pairing token":"Generate pairing token"}</button>
    </form>{error&&<p role="alert" className="form-message form-message-error">{error}</p>}
    {secret&&<CredentialResult secret={secret} close={()=>setSecret(null)}/>}</details>;
}
export function AccountServices({id,name,routerId,peerId,grants,agent,permissions,blocked}:{id:string;name:string;routerId:string;peerId:string|null;grants:GrantSummary[];agent?:AgentSummary;permissions:ServicePermissions;blocked:boolean}) {
  const router=useRouter();
  const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [secret,setSecret]=useState<Credential|null>(null);
  async function run(action:string,g:GrantSummary) {
    if(action==="revoke"&&!window.confirm("Revoke "+protocolLabels[g.protocol]+" access for "+name+"?"))return;
    setBusy(true);setError("");setSecret(null);
    try {const result=await requestAccess({action,id:g.id});if(result.credential)setSecret({label:name+" · "+protocolLabels[g.protocol],value:result.credential,qr:result.qr});router.refresh();}
    catch(e){setError(e instanceof Error?e.message:"Request failed.");}
    finally{setBusy(false);}
  }
  return <section className="card"><div className="card-header"><h2>Services</h2>{permissions.create && agent && (!peerId||grants.length<5) &&
    <Link className="button button-small" href={`/peers?create=1&account=${id}&accountRouter=${routerId}`}><Plus/>Add services</Link>}</div>
    <div className="service-list">{peerId&&<div><div><strong>WireGuard</strong></div><Link className="button button-small" href={"/peers/"+peerId}>Open peer</Link></div>}
    {grants.map(g=>{const ppp=isPpp(g.protocol);
      const state=g.state==="revoking"?"Revoking":g.policyDisabled?"Suspended by account policy":blocked?"Suspension pending":
        g.state==="pending"&&!ppp ? !agent?.public_host?"Waiting for pairing":!agent.online?"Waiting for proxy":"Applying configuration":
        g.state==="active"&&!ppp&&!agent?.online?"Last applied · proxy offline":g.state;
      return <div key={g.id}><div><strong>{protocolLabels[g.protocol]}</strong><small>{state}</small>{g.lastError&&<span className="text-warning">{g.lastError}</span>}</div><div className="actions">
        {g.state==="active"&&!blocked&&!g.policyDisabled&&permissions.download&&<button className="button button-small" disabled={busy} onClick={()=>void run("reveal",g)}>{ppp?<KeyRound/>:<QrCode/>}{ppp?"Show credential":"Show link and QR"}</button>}
        {ppp && g.state==="pending"&&!blocked&&permissions.create&&<button className="button button-small" disabled={busy} onClick={()=>void run("retry",g)}>Retry</button>}
        {g.state!=="revoking"&&permissions.remove&&<button className="button button-small" disabled={busy} onClick={()=>void run("revoke",g)}>Revoke</button>}
      </div></div>;})}</div>
    {error&&<p role="alert" className="form-message form-message-error">{error}</p>}{secret&&<CredentialResult secret={secret} close={()=>setSecret(null)}/>}
  </section>;
}
