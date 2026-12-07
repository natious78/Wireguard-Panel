"use client";

import {useEffect,useTransition} from "react";
import {useRouter} from "next/navigation";
import {RefreshCw} from "lucide-react";

export function AccountRefresh() {
  const router=useRouter();
  const [pending,start]=useTransition();
  useEffect(()=>{
    const refresh=()=>{if(!document.hidden)start(()=>router.refresh());};
    const timer=window.setInterval(refresh,30000);
    return ()=>window.clearInterval(timer);
  },[router]);
  return <button className="button" type="button" disabled={pending} onClick={()=>start(()=>router.refresh())}><RefreshCw className={pending?"spin":""}/>{pending?"Refreshing…":"Refresh"}</button>;
}
