"use client";

import {useEffect,useRef,useState} from "react";
import {useRouter} from "next/navigation";
import Image from "next/image";
import Link from "next/link";
import {KeyRound, Plus, QrCode} from "lucide-react";
import {api,newRequestId} from "@/lib/client-api";
import {protocolLabels, isPpp, type AccessProtocol} from "@/lib/vpn-protocols";

export type GrantSummary={id:string;slot:number;held:boolean;protocol:AccessProtocol;state:string;lastError:string|null;policyDisabled:boolean};
export type AgentSummary={id:string;connection_version?:number;name:string;public_host:string|null;online:boolean;last_problem:string|null};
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
type Device={id:string;name:string;ip:string|null;pool:string|null};
export function AccountServices({id,name,routerId,peerId,grants,agent,permissions,blocked,devices,pools,limit}:{
  devices:Device[];pools:{id:string;name:string}[];limit:number;id:string;name:string;routerId:string;peerId:string|null;grants:GrantSummary[];agent?:AgentSummary;permissions:ServicePermissions;blocked:boolean}) {
  const router=useRouter();
  const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [secret,setSecret]=useState<Credential|null>(null);
  const [adding,setAdding]=useState(false);
  const [notice,setNotice]=useState("");
  const requestIds=useRef(new Map<string,string>());
  const canAdd=permissions.create&&!!agent&&!blocked;
  const deviceLabel=(g:GrantSummary)=>protocolLabels[g.protocol]+(isPpp(g.protocol)?" · Login "+g.slot:"");
  async function addDevice(data:{protocol:"wireguard";name:string;poolId:string}|{protocol:"ppp";grantId:string}) {
    const key=JSON.stringify(data);
    const requestId=requestIds.current.get(key)??newRequestId();
    requestIds.current.set(key,requestId);
    setBusy(true);setError("");setNotice("");setSecret(null);
    try {
      const result=await api<{id:string;pendingPpp?:string[]}>("/api/accounts/"+id+"/devices",{
        method:"POST",body:JSON.stringify({routerId,requestId,...data})
      });
      requestIds.current.delete(key);
      setAdding(false);
      setNotice(data.protocol==="wireguard"?"Device added. Open the peer for its configuration and QR code.":
        result.pendingPpp?.length?"Login saved. Waiting for RouterOS.":"Login added.");
      router.refresh();
    } catch(e) {setError(e instanceof Error?e.message:"The device could not be added.");}
    finally {setBusy(false);}
  }
  async function run(action:string,g:GrantSummary) {
    if(action==="revoke"&&!window.confirm("Revoke "+deviceLabel(g)+" access for "+name+"?"))return;
    setBusy(true);setError("");setSecret(null);
    try {const result=await requestAccess({action,id:g.id});if(result.credential)setSecret({label:name+" · "+deviceLabel(g),value:result.credential,qr:result.qr});router.refresh();}
    catch(e){setError(e instanceof Error?e.message:"Request failed.");}
    finally{setBusy(false);}
  }
  return <section className="card"><div className="card-header"><h2>Services</h2>{permissions.create && agent && (!peerId||new Set(grants.map(g=>g.protocol)).size<5) &&
    <Link className="button button-small" href={`/peers?create=1&account=${id}&accountRouter=${routerId}`}><Plus/>Add services</Link>}</div>
    <div className="service-list">
    {devices.map(d=><div key={d.id}><div><strong>WireGuard{d.id!==peerId?" · "+d.name:""}</strong><small>{d.ip}{d.id===peerId&&devices.length>1?" · Primary":""}</small></div>
      <div className="actions">
        {d.id===peerId&&canAdd&&devices.length<limit&&<button type="button" className="button button-small" disabled={busy} aria-expanded={adding} onClick={()=>{setAdding(!adding);setError("");setNotice("");}}><Plus/>Add device</button>}
        <Link className="button button-small" href={"/peers/"+d.id}>Open peer</Link>
      </div>
    </div>)}
    {adding&&canAdd&&devices.length<limit&&(pools.length?
      <form className="account-device" onSubmit={e=>{e.preventDefault();const form=new FormData(e.currentTarget);
        void addDevice({protocol:"wireguard",name:String(form.get("name")),poolId:String(form.get("pool"))});}}>
        <label className="form-group">Device name<input className="field" name="name" minLength={2} maxLength={100} placeholder="Laptop" required/></label>
        <label className="form-group">Address pool<select className="field" name="pool" required defaultValue={devices[0]?.pool??pools[0].id}>
          {pools.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}</select></label>
        <div className="actions"><button type="submit" className="button button-primary" disabled={busy}>Create device</button>
          <button type="button" className="button" disabled={busy} onClick={()=>setAdding(false)}>Cancel</button></div>
      </form>:<p className="text-warning">Enable a WireGuard pool on this router to add a device.</p>)}
    {grants.map(g=>{const ppp=isPpp(g.protocol);
      const same=grants.filter(row=>row.protocol===g.protocol);
      const state=g.state==="revoking"?"Revoking":g.policyDisabled?"Suspended by account policy":blocked?"Suspension pending":g.held?"Waiting for a free connection":
        g.state==="pending"&&!ppp ? !agent?.public_host?"Waiting for pairing":!agent.online?"Waiting for proxy":"Applying configuration":
        g.state==="active"&&!ppp&&!agent?.online?"Last applied · proxy offline":g.state;
      return <div key={g.id}><div><strong>{ppp&&(same.length>1||g.slot!==1)?deviceLabel(g):protocolLabels[g.protocol]}</strong><small>{state}</small>{g.lastError&&<span className="text-warning">{g.lastError}</span>}</div><div className="actions">
        {ppp&&canAdd&&g.state==="active"&&same.length<limit&&same.find(row=>row.state==="active")===g&&
          <button type="button" className="button button-small" disabled={busy} onClick={()=>void addDevice({protocol:"ppp",grantId:g.id})}><Plus/>Add login</button>}
        {g.state==="active"&&!blocked&&!g.policyDisabled&&permissions.download&&<button className="button button-small" disabled={busy} onClick={()=>void run("reveal",g)}>{ppp?<KeyRound/>:<QrCode/>}{ppp?"Show credential":"Show link and QR"}</button>}
        {ppp && g.state==="pending"&&!blocked&&permissions.create&&<button className="button button-small" disabled={busy} onClick={()=>void run("retry",g)}>Retry</button>}
        {g.state!=="revoking"&&permissions.remove&&<button className="button button-small" disabled={busy} onClick={()=>void run("revoke",g)}>Revoke</button>}
      </div></div>;})}</div>
    {notice&&<p role="status" className="account-notice">{notice}</p>}
    {error&&<p role="alert" className="form-message form-message-error">{error}</p>}{secret&&<CredentialResult secret={secret} close={()=>setSecret(null)}/>}
  </section>;
}
