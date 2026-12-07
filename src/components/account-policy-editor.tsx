"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Check, PencilLine } from "lucide-react";
import { api } from "@/lib/client-api";
import { AccountPolicyFields, readPolicy, type PolicyValues } from "./account-policy-fields";

export function AccountPolicyEditor({id,routerId,initial,canEdit,canReset}:{id:string;routerId:string;initial:PolicyValues;canEdit:boolean;canReset:boolean}) {
  const router=useRouter();
  const [editing,setEditing]=useState(false);
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState("");
  const [error,setError]=useState("");
  async function save(form?:FormData) {
    setBusy(true);setError("");setMessage("");
    try {
      await api("/api/accounts/"+id+"/policy",{method:form?"PUT":"POST",body:JSON.stringify(form ? {routerId,...readPolicy(form,initial)} : {routerId,action:"reset_usage"})});
      setMessage(form?"Account policy saved.":"Current usage reset.");setEditing(false);router.refresh();
    } catch(e) {setError(e instanceof Error?e.message:"The account could not be updated.");}
    finally {setBusy(false);}
  }
  return <div id="policy-editor" className="policy-editor">
    {editing ? <form onSubmit={e=>{e.preventDefault();void save(new FormData(e.currentTarget));}}>
      <AccountPolicyFields initial={initial}/><div className="actions"><button type="submit" className="button button-primary" disabled={busy}><Check/>Save account policy</button><button type="button" className="button" disabled={busy} onClick={()=>setEditing(false)}>Cancel</button></div>
    </form>:<div className="actions">{canEdit && <button className="button" onClick={()=>{setMessage("");setError("");setEditing(true);}}><PencilLine/>Edit policy</button>}
      {canReset && initial.quotaLimitBytes && <button className="button button-ghost" disabled={busy} onClick={()=>{if(window.confirm("Reset this account’s current quota usage across all services? Its lifetime usage will be kept."))void save();}}>Reset current usage</button>}</div>}
    {error&&<p role="alert" className="form-message form-message-error">{error}</p>}{message&&<p role="status" className="cell-sub">{message}</p>}
  </div>;
}
