import { randomUUID } from "node:crypto";
import * as React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { GET as refreshWarning } from "@/app/api/proxy-health/route";
import { POST as heartbeat } from "@/app/api/vpn-agent/route";
import { ProxyHealthWarning } from "@/components/proxy-health-warning";
import { query } from "@/lib/db";
import { hashToken, opaqueToken } from "@/lib/security";
import { unavailableProxies } from "@/server/proxy-health";

vi.mock("@/lib/auth", () => ({
  requireUser: async (permission:string) => permission === "peer:view"
    ? {user:{role:"read_only"},status:200} : {user:null,error:"Permission denied",status:403}
}));

describe.skipIf(process.env.VPN_INTEGRATION !== "true")("dashboard proxy warning with PostgreSQL",()=>{
  const id=randomUUID(), name="Proxy health "+id, token=opaqueToken();
  beforeAll(async()=>{
    // Vitest can use the classic JSX transform while Next uses the automatic runtime.
    vi.stubGlobal("React", React);
    await query(`INSERT INTO routers(id,name,management_ip,api_port,username_encrypted,password_encrypted)
      VALUES($1,$2,'192.0.2.93',8728,'unused','unused')`,[id,name]);
  });
  afterAll(async()=>{
    vi.unstubAllGlobals();
    await query("DELETE FROM routers WHERE id=$1",[id]);
  });
  async function warning() {
    const initial=(await unavailableProxies()).filter(row=>row.id===id);
    const response=await refreshWarning();
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toContain("no-store");
    const data=(await response.json()).data as typeof initial;
    expect(data.filter(row=>row.id===id)).toEqual(initial);
    return renderToStaticMarkup(React.createElement(ProxyHealthWarning,{initial}));
  }
  async function checkIn(problem?:string) {
    const response=await heartbeat(new Request("http://localhost/api/vpn-agent",{
      method:"POST",headers:{authorization:"Bearer "+token},body:JSON.stringify({applied:[],egressIps:[],problem})
    }));
    expect(response.status).toBe(200);
  }
  it("reports idle, stale and failed paired proxies, then clears on recovery or router disable",async()=>{
    expect(await warning()).toBe(""); // unpaired
    await query("INSERT INTO vpn_agents(router_id,public_host,token_hash) VALUES($1,'vpn.example.test',$2)",[id,hashToken(token)]);
    const first=await warning();
    expect(first).toContain(name);
    expect(first).toContain("Awaiting the first check-in");
    await checkIn();
    expect(await warning()).toBe("");
    await query("UPDATE vpn_agents SET last_seen_at=now()-interval '91 seconds' WHERE router_id=$1",[id]);
    expect(await warning()).toContain("Last check-in");
    await checkIn("core");
    expect(await warning()).toContain("Xray failed to start");
    await query("UPDATE routers SET enabled=false WHERE id=$1",[id]);
    expect(await warning()).toBe("");
    await query("UPDATE routers SET enabled=true WHERE id=$1",[id]);
    await checkIn();
    expect(await warning()).toBe("");
  });
});
