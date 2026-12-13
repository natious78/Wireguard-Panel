"use client";

import { useId,useRef,useState,type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { FileKey2,KeyRound,LoaderCircle,QrCode,Router } from "lucide-react";
import { api } from "@/lib/client-api";
import "./imported-qr.css";

const methods=[
  {id:"router",label:"RouterOS",Icon:Router},
  {id:"config",label:"Config file",Icon:FileKey2},
  {id:"key",label:"Private key",Icon:KeyRound},
] as const;
type Source=typeof methods[number]["id"];

export function ImportedQr({peerId}:{peerId:string}) {
  const router=useRouter();
  const [source,setSource]=useState<Source>("router");
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [saved,setSaved]=useState(false);
  const file=useRef<HTMLInputElement>(null);
  const privateKey=useRef<HTMLInputElement>(null);
  const sharedKey=useRef<HTMLInputElement>(null);
  const group=useId();

  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form=event.currentTarget;
    if (busy) return;
    setError("");
    setBusy(true);
    try {
      const selected=file.current?.files?.[0];
      if (source==="config" && (!selected || selected.size>16_384)) {
        setError("Choose one WireGuard configuration file up to 16 KB.");
        return;
      }
      const body=source==="router"?{source}:source==="config"?{source,config:await selected!.text()}:
        {source,privateKey:privateKey.current?.value.trim(),presharedKey:sharedKey.current?.value.trim()||undefined};
      form.reset();
      await api("/api/peers/"+peerId+"/restore-config",{method:"POST",body:JSON.stringify(body),cache:"no-store"});
      setSaved(true);
      router.refresh();
    } catch (e) {
      setError(e instanceof Error?e.message:"Could not restore the QR code. Check the original configuration.");
    } finally { setBusy(false); }
  }

  if (saved) return <p role="status">Configuration restored. Loading the QR code…</p>;
  return <form className="imported-qr" autoComplete="off" onSubmit={submit} aria-busy={busy}>
    <p>Restore this peer’s QR code with its original client key. The current connection stays active.</p>
    <fieldset disabled={busy}>
      <legend>Restore from</legend>
      <div className="imported-qr-methods">
        {methods.map(({id,label,Icon})=><label key={id}>
          <input type="radio" name={group} checked={source===id} onChange={()=>{setSource(id);setError("");}}/>
          <span><Icon size={16} aria-hidden="true"/>{label}</span>
        </label>)}
      </div>
      {source==="router"?<p>Check whether MikroTik retained this client’s private key. If unavailable, use the original .conf file or private key.</p>:
        source==="config"?<label>Original WireGuard configuration
          <input className="field" ref={file} type="file" accept=".conf,text/plain" required/>
        </label>:
        <>
          <label>Client private key
            <input className="field" ref={privateKey} type="password" autoComplete="new-password" spellCheck={false} required/>
          </label>
          <label>Preshared key, if configured
            <input className="field" ref={sharedKey} type="password" autoComplete="new-password" spellCheck={false}/>
          </label>
          <p>Use the original preshared key if this tunnel requires one. The panel uses the peer’s stored network settings.</p>
        </>}
    </fieldset>
    {error&&<p role="alert">{error}</p>}
    <button className="button button-primary" type="submit" disabled={busy}>
      {busy?<LoaderCircle className="spin" aria-hidden="true"/>:<QrCode aria-hidden="true"/>}
      {busy?"Verifying configuration…":"Restore QR code"}
    </button>
  </form>;
}
