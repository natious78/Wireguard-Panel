"use client";

import {Minus,Plus} from "lucide-react";
import { useId, useState } from "react";
import { toQuotaBytes, type QuotaPeriod, type QuotaUnit } from "@/server/quota";

export type PolicyValues = {
  connectionLimit:number;
  quotaLimitBytes:string|null; quotaPeriod:QuotaPeriod|null; expiresAt:string|null;
  bandwidthMode:"default"|"unlimited"|"custom"; downloadLimitBps:string|null; uploadLimitBps:string|null;
};
export const emptyPolicy: PolicyValues = {connectionLimit:1,quotaLimitBytes:null,quotaPeriod:null,expiresAt:null,bandwidthMode:"default",downloadLimitBps:null,uploadLimitBps:null};
const units = {MB:1024**2,GB:1024**3,TB:1024**4};
const field = (form:FormData,name:string) => String(form.get(name) || "");
const asLocalTime = (iso:string) => {
  const d = new Date(iso);
  return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
};
function quotaValue(bytes:string|null) {
  const value = Number(bytes);
  const unit:QuotaUnit = !bytes || value>=units.GB ? "GB" : "MB";
  return {unit,value:bytes ? String(value/units[unit]) : ""};
}
export function readPolicy(form:FormData, initial:PolicyValues):PolicyValues {
  const capped = field(form,"accountQuota")==="limited";
  const speed = field(form,"accountSpeed") as PolicyValues["bandwidthMode"];
  const date = field(form,"accountExpiry");
  const originalQuota = quotaValue(initial.quotaLimitBytes);
  const unchangedQuota = field(form,"accountAmount")===originalQuota.value && field(form,"accountUnit")===originalQuota.unit;
  const keepExactDate=initial.expiresAt && date===asLocalTime(initial.expiresAt);
  return {
    connectionLimit:Number(field(form,'connectionLimit')),
    quotaLimitBytes: capped ? (unchangedQuota && initial.quotaLimitBytes ? initial.quotaLimitBytes : toQuotaBytes(Number(field(form,"accountAmount")),field(form,"accountUnit") as QuotaUnit).toString()) : null,
    quotaPeriod: capped ? field(form,"accountPeriod") as QuotaPeriod : null,
    expiresAt:field(form,"accountValidity")==="date" && date ? keepExactDate ? initial.expiresAt : new Date(date).toISOString() : null,
    bandwidthMode:speed,
    downloadLimitBps:speed==="custom"?String(Math.round(Number(field(form,"accountDown"))*1000000)):null,
    uploadLimitBps:speed==="custom"?String(Math.round(Number(field(form,"accountUp"))*1000000)):null,
  };
}
export function AccountPolicyFields({initial}:{initial:PolicyValues}) {
  const prefix=useId();
  const [limit,setLimit]=useState(String(initial.connectionLimit));
  const valid=Number.isInteger(Number(limit)) && Number(limit)>=1 && Number(limit)<=1000;
  const [cap,setCap]=useState(!!initial.quotaLimitBytes);
  const [speed,setSpeed]=useState(initial.bandwidthMode);
  const [dated,setDated]=useState(!!initial.expiresAt);
  const quota=quotaValue(initial.quotaLimitBytes);
  return <fieldset className="form-section account-policy-fields"><legend>Account policy</legend>
    <p className="policy-intro">Applies across all services on this account.</p>
    <div className="form-grid">
      <div className="form-group">
        <label htmlFor={prefix+"limit"}>Simultaneous users</label>
        <div className="account-stepper">
          <button type="button" className="button" disabled={!valid||Number(limit)<=1} aria-label="Decrease user limit" onClick={()=>setLimit(String(Number(limit)-1))}><Minus aria-hidden/></button>
          <input id={prefix+"limit"} type="number" inputMode="numeric" name="connectionLimit" className="field" min={1} max={1000} step={1} required value={limit}
            aria-invalid={!valid} aria-describedby={valid?undefined:prefix+"invalid"} onChange={e=>setLimit(e.currentTarget.value)}/>
          <button type="button" className="button" disabled={!valid||Number(limit)>=1000} aria-label="Increase user limit" onClick={()=>setLimit(String(Number(limit)+1))}><Plus aria-hidden/></button>
        </div>
        {!valid&&<span className="text-warning" id={prefix+"invalid"}>Enter a whole number from 1 to 1,000.</span>}
      </div>
      <label className="form-group">Traffic allowance<select className="field" name="accountQuota" value={cap?"limited":"unlimited"} onChange={e=>setCap(e.target.value==="limited")}><option value="unlimited">Unlimited</option><option value="limited">Set allowance</option></select></label>
      {cap && <><div className="form-group"><label htmlFor={prefix+"amount"}>Allowance</label><div className="input-pair"><input id={prefix+"amount"} className="field" type="number" min="0.000000001" step="any" name="accountAmount" defaultValue={quota.value} required/><select className="field" aria-label="Allowance unit" name="accountUnit" defaultValue={quota.unit}><option>MB</option><option>GB</option><option>TB</option></select></div></div>
        <label className="form-group">Quota period<select className="field" name="accountPeriod" defaultValue={initial.quotaPeriod || "monthly"}><option value="one_time">Total</option><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select></label></>}
      <label className="form-group">Bandwidth<select name="accountSpeed" className="field" value={speed} onChange={e=>setSpeed(e.target.value as PolicyValues["bandwidthMode"])}><option value="default">Use inherited default</option><option value="unlimited">Unlimited</option><option value="custom">Set speed limit</option></select></label>
      {speed==="custom" && <>{([["Download","accountDown",initial.downloadLimitBps],["Upload","accountUp",initial.uploadLimitBps]] as const).map(([label,name,bps])=><label key={name} className="form-group">{label} limit (Mbps)<input required type="number" className="field" name={name} min="0.001" step="0.001" defaultValue={bps ? Number(bps)/1000000 : ""}/></label>)}</>}
      <label className="form-group">Expiration<select className="field" name="accountValidity" value={dated?"date":"never"} onChange={e=>setDated(e.target.value==="date")}><option value="never">Never</option><option value="date">Set expiration date</option></select></label>
      {dated && <label className="form-group">Expires at (local time)<input type="datetime-local" className="field" name="accountExpiry" required defaultValue={initial.expiresAt ? asLocalTime(initial.expiresAt) : ""}/></label>}
    </div></fieldset>;
}
