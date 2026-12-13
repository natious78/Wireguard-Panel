import { randomUUID } from "node:crypto";
import { NextRequest } from "next/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {refreshMixedHandshakes} from "@/server/connection-admission";
import { POST as accountRequest } from "@/app/api/vpn-access/route";
import { POST as agentRequest } from "@/app/api/vpn-agent/route";
import { POST as admitRequest } from "@/app/api/vpn-agent/admit/route";
import { PUT as setPolicy, POST as resetUsage } from "@/app/api/accounts/[id]/policy/route";
import { pollPppUsageAndPolicy } from "@/server/ppp-accounting";
import { pollPppConnections } from "@/server/ppp-connections";
import { pollRouterTraffic } from "@/server/traffic-accounting";
import { setMockPeerTraffic } from "@/server/routeros/mock-client";
import { query } from "@/lib/db";
import { encryptSecret } from "@/lib/security";
import { createPool, deletePool } from "@/server/pool-service";
import { deletePeer, getPeerConfig } from "@/server/peer-service";
import { generateWireGuardKeys } from "@/server/wireguard";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { getFairSharing, reconcileFairSharing } from "@/server/fair-sharing";

const session = vi.hoisted(() => ({id:"",username:"account-qa",role:"super_admin"}));
vi.mock("@/lib/auth", async importOriginal => ({
  ...await importOriginal<typeof import("@/lib/auth")>(),
  requireUser:async()=>({user:session,status:200})
}));
vi.mock("next/headers",()=>({headers:async()=>new Headers()}));
vi.mock("@/lib/csrf", () => ({validateCsrf:async()=>true}));

describe.skipIf(process.env.VPN_INTEGRATION !== "true")("account provisioning API with PostgreSQL",()=>{
  let routerId="",interfaceId="",poolId="";
  const accountId=randomUUID();
  const submit=(body:Record<string,unknown>)=> accountRequest(new NextRequest("http://localhost/api/vpn-access",{
    method:"POST",body:JSON.stringify(body),headers:{"content-type":"application/json"}
  }));
  beforeAll(async()=>{
    session.id=(await query("INSERT INTO users(username,password_hash,role) VALUES($1,'test','super_admin') RETURNING id",["account-"+accountId])).rows[0].id;
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,username_encrypted,password_encrypted,wireguard_port)
      VALUES($1,'192.0.2.61',8728,$2,$3,51820) RETURNING id`,["Account "+accountId,encryptSecret("demo"),encryptSecret("demo")])).rows[0].id;
    interfaceId=(await query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,listen_port,public_key,running,addresses)
      VALUES($1,'*A','wg-account',51820,$2,true,ARRAY['10.63.0.1/29']) RETURNING id`,[routerId,generateWireGuardKeys().publicKey])).rows[0].id;
    poolId=await createPool({name:"Account QA",routerId,interfaceId,networkCidr:"10.63.0.0/29",gatewayIp:"10.63.0.1",
      startIp:"10.63.0.2",endIp:"10.63.0.6",dns:"1.1.1.1",clientAllowedIps:"0.0.0.0/0",mtu:1420,persistentKeepalive:25,enabled:true});
  });
  afterAll(async()=>{
    if((await query("SELECT 1 FROM peers WHERE id=$1",[accountId])).rowCount) await deletePeer(accountId);
    if(poolId) await deletePool(poolId);
    if(routerId) {
      await query("DELETE FROM vpn_grants WHERE router_id=$1",[routerId]);
      await query("DELETE FROM routers WHERE id=$1",[routerId]);
    }
    if(session.id) await query("DELETE FROM users WHERE id=$1",[session.id]);
  });
  it("adds five services to a VLESS-only account and reveals its original working configuration",async()=>{
    const base={action:"create",routerId,requestId:accountId,name:"Account API"};
    expect((await submit({...base,protocols:["vless"]})).status).toBe(200);
    const initial=(await query("SELECT id,secret_encrypted FROM vpn_grants WHERE request_id=$1",[accountId])).rows[0];
    expect((await submit({...base,existingAccount:true,protocols:["vmess"],wireguard:{}})).status).toBe(422);
    expect((await query("SELECT * FROM vpn_grants WHERE request_id=$1",[accountId])).rowCount).toBe(1);
    const all={...base,existingAccount:true,protocols:["l2tp","ovpn","sstp","vmess"],
      wireguard:{interfaceId,poolId,assignmentMode:"automatic"}};
    for(let i=0;i<2;i++){
      const response=await submit(all);
      expect(await response.json()).toMatchObject({data:{accountId,peerId:accountId,pendingPpp:[]}});
    }
    const rows=(await query("SELECT * FROM vpn_accounts WHERE id=$1",[accountId])).rows;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({peer_id:accountId,protocols:["l2tp","ovpn","sstp","vless","vmess"]});
    expect((await getPeerConfig(accountId)).config).toContain("10.63.0.2/32");
    const pair=await (await submit({action:"pair",routerId,host:"vpn.example.test"})).json();
    const report=(applied:string[])=>agentRequest(new Request("http://localhost/api/vpn-agent",{
      method:"POST",headers:{authorization:"Bearer "+pair.data.token},body:JSON.stringify({applied,egressIps:[]})
    }));
    const desired=await (await report([])).json() as {id:string;accountId:string}[];
    expect(desired).toHaveLength(2);
    expect(desired.every(g=>g.accountId===accountId)).toBe(true);
    await report(desired.map(g=>g.id));
    const reveal=await (await submit({action:"reveal",id:initial.id})).json();
    expect(reveal.data.credential).toMatch(/^vless:\/\//);
    expect(reveal.data.qr).toMatch(/^data:image\/png;base64,/);
    expect((await query("SELECT secret_encrypted FROM vpn_grants WHERE id=$1",[initial.id])).rows[0].secret_encrypted).toBe(initial.secret_encrypted);
  });
  it("activates a shared proxy address only after the companion confirms both protocols use it",async()=>{
    const requestId=randomUUID();
    await submit({action:"create",routerId,requestId,name:"Fair proxy account",protocols:["vless","vmess"]});
    await submit({action:"create",routerId,requestId:randomUUID(),name:"Second fair account",protocols:["vless","vmess"]});
    const pair=await (await submit({action:"pair",routerId,host:"vpn.example.test"})).json();
    const report=async(body:unknown)=>(await agentRequest(new Request("http://localhost/api/vpn-agent",{
      method:"POST",headers:{authorization:"Bearer "+pair.data.token},body:JSON.stringify(body)
    }))).json() as Promise<{id:string;accountId:string;egressIp:string|null}[]>;
    const getState=async()=> (await query("SELECT DISTINCT state,last_error FROM vpn_grants WHERE request_id=$1",[requestId])).rows;
    const applied=(await report([])).map(g=>g.id);
    await report(applied);
    await query("INSERT INTO router_fair_sharing(router_id,enabled) VALUES($1,true) ON CONFLICT(router_id) DO UPDATE SET enabled=true",[routerId]);
    try {
      expect(await report(applied)).toEqual([]);
      expect(await getState()).toMatchObject([{state:"pending",last_error:expect.stringMatching(/egress address/)}]);
      const egressIps=["192.0.2.15","192.0.2.16","192.0.2.17"];
      expect(await report({applied,egressIps:egressIps.slice(0,1)})).toEqual([]);
      await reconcileFairSharing(routerId);
      expect((await getFairSharing(routerId)).lastError).toBeNull();
      const partial=await report({applied,egressIps:egressIps.slice(0,1)});
      expect(partial).toHaveLength(2);
      expect(new Set(partial.map(g=>g.accountId)).size).toBe(1);
      await report({applied,egressIps});
      await reconcileFairSharing(routerId);
      expect((await getFairSharing(routerId)).lastError).toBeNull();
      const desired=await report({applied,egressIps});
      const owned=desired.filter(g=>g.accountId===requestId);
      expect(owned).toHaveLength(2);
      expect(new Set(owned.map(g=>g.egressIp)).size).toBe(1);
      expect(egressIps).toContain(owned[0].egressIp);
      expect(await getState()).toEqual([{state:"pending",last_error:null}]);
      await report({applied,egressIps,appliedEgress:Object.fromEntries(desired.map(g=>[g.id,g.egressIp]))});
      expect(await getState()).toEqual([{state:"active",last_error:null}]);
      await report({applied,egressIps,problem:"core"});
      expect(await getState()).toMatchObject([{state:"pending",last_error:expect.stringMatching(/Xray failed to start/)}]);
    } finally {
      await query("UPDATE router_fair_sharing SET enabled=false WHERE router_id=$1",[routerId]);
      await reconcileFairSharing(routerId);
    }
  });
  it("enforces expiry and then a shared quota across all six services through the account API",async()=>{
    const id=randomUUID(),ctx={params:Promise.resolve({id})};
    // The test leaves one live WireGuard handshake after the quota reset.
    // A second slot allows PPP logins to resume immediately.
    const base={connectionLimit:2,quotaLimitBytes:null,quotaPeriod:null,bandwidthMode:"unlimited",downloadLimitBps:null,uploadLimitBps:null,expiresAt:null};
    const call=(method:"PUT"|"POST",body:Record<string,unknown>)=>(method==="PUT"?setPolicy:resetUsage)(
      new NextRequest("http://localhost/api/accounts/"+id+"/policy",{method,body:JSON.stringify({routerId,...body})}),ctx);
    const request={requestId:id,action:"create",routerId,name:"Universal account"};
    const pair=await (await submit({action:"pair",routerId,host:"vpn.example.test"})).json();
    const report=async(applied:string[])=>{
      const response=await agentRequest(new Request("http://localhost/api/vpn-agent",{method:"POST",
        headers:{authorization:"Bearer "+pair.data.token},body:JSON.stringify({applied,egressIps:[],statsVersion:1})}));
      return (await response.json() as {id:string;accountId:string}[]).filter(g=>g.accountId===id).map(g=>g.id);
    };
    const remote=new MockRouterOsClient();
    try {
      expect((await submit({...request,protocols:["vless"],policy:{...base,expiresAt:new Date(Date.now()-60000).toISOString()}})).status).toBe(200);
      expect((await submit({...request,existingAccount:true,protocols:["vmess","l2tp","sstp","ovpn"],wireguard:{interfaceId,poolId}})).status).toBe(200);
      const grants=(await query("SELECT id,login,protocol FROM vpn_grants WHERE request_id=$1",[id])).rows;
      const rid=(await query("SELECT remote_id FROM peers WHERE id=$1",[id])).rows[0].remote_id;
      const check=async(blocked:boolean)=>{
        const active=await report([]);
        await report(active);
        expect(active.length).toBe(blocked?0:2);
        const secrets=(await remote.listPppSecrets()).filter(p=>grants.some(g=>g.login===p.name));
        expect(secrets.map(p=>p.service).sort()).toEqual(["l2tp","ovpn","sstp"]);
        const status=await query("SELECT protocol,state,last_error,policy_error FROM vpn_grants WHERE request_id=$1 ORDER BY protocol",[id]);
        expect(secrets.map(p=>({protocol:p.service,disabled:p.disabled})),JSON.stringify(status.rows))
          .toEqual(secrets.map(p=>({protocol:p.service,disabled:String(blocked)})));
        expect((await remote.getPeers()).find(p=>p.id===rid)?.disabled).toBe(blocked);
      };
      await check(true);
      expect((await call("PUT",base)).status).toBe(200);
      await pollPppUsageAndPolicy(routerId); await check(false);
      expect((await call("PUT",{...base,quotaLimitBytes:"100",quotaPeriod:"one_time"})).status).toBe(200);
      await reconcileFairSharing(routerId);
      const bindings=(await Promise.all((["l2tp","ovpn","sstp"] as const).map(s=>remote.pppBindings(s)))).flat();
      const counters=vi.spyOn(MockRouterOsClient.prototype,"getInterfaceCounters")
        .mockResolvedValue(bindings.map(link=>({".id":link[".id"],name:link.name,"rx-byte":"0","tx-byte":"0"})));
      try {
      setMockPeerTraffic(rid,50n,60n);
      await pollRouterTraffic(routerId);
      await pollPppUsageAndPolicy(routerId);await check(true);
      expect((await call("POST",{action:"reset_usage"})).status).toBe(200);
      await pollPppUsageAndPolicy(routerId);await check(false);
      } finally { counters.mockRestore(); }
    } finally { if ((await query("SELECT 1 FROM peers WHERE id=$1",[id])).rowCount) await deletePeer(id); }
  });
  it("uses live WireGuard and PPP observations for both proxy protocols and returns one remaining account budget",async()=>{
    const id=randomUUID();
    const policy={connectionLimit:2,quotaLimitBytes:null,quotaPeriod:null,bandwidthMode:"unlimited",
      downloadLimitBps:null,uploadLimitBps:null,expiresAt:null};
    const pair=await (await submit({action:"pair",routerId,host:"vpn.example.test"})).json();
    const token=pair.data.token as string;
    const request=(path:string,body:unknown,auth=token)=>new Request("http://localhost/api/vpn-agent"+path,{
      method:"POST",headers:{authorization:"Bearer "+auth},body:JSON.stringify(body)});
    const admit=async(grantId:string,count=1,auth=token)=>(await admitRequest(request("/admit",{grantId,count},auth))).status;
    type Desired={id:string;accountId:string;connectionLimit?:number;checkAdmission?:boolean};
    const report=async(body:unknown)=>{
      const response=await agentRequest(request("",body));
      expect(response.status).toBe(200);
      return (await response.json() as Desired[]).filter(row=>row.accountId===id);
    };
    const counts=async()=>(await query(`SELECT wireguard_connections,ppp_connections,proxy_connections,proxy_observed_at
      FROM vpn_account_connections WHERE router_id=$1 AND account_id=$2`,[routerId,id])).rows[0];
    const proto=MockRouterOsClient.prototype;
    try {
      expect((await submit({requestId:id,action:"create",routerId,name:"Mixed admission",policy,
        protocols:["vless","vmess","sstp"],wireguard:{interfaceId,poolId}})).status).toBe(200);
      const rid=(await query("SELECT remote_id FROM peers WHERE id=$1",[id])).rows[0].remote_id;
      const ppp=(await query("SELECT id,login FROM vpn_grants WHERE request_id=$1 AND protocol='sstp'",[id])).rows[0];
      // Old companions can still load credentials but cannot request new-style admission.
      const legacy=await report([]);
      expect(legacy).toHaveLength(2);
      expect(legacy.every(g=>g.connectionLimit===undefined&&g.checkAdmission===undefined)).toBe(true);
      const applied=legacy.map(g=>g.id);
      expect(await admit(applied[0])).toBe(403);
      const snapshot=(connectedAccounts:Record<string,number>={},problem?:string)=>report({
        applied,egressIps:[],connectedAccounts,problem,connectionVersion:1,statsVersion:1});
      expect((await snapshot()).map(g=>[g.connectionLimit,g.checkAdmission])).toEqual([[2,true],[2,true]]);
      expect(await admit(applied[0],2)).toBe(204);
      expect(await admit(applied[0],3)).toBe(409);
      expect(await admit(ppp.id)).toBe(403);
      expect(await admit(applied[0],0)).toBe(400);
      expect(await admit(applied[0],1,"")).toBe(401);
      expect((await agentRequest(request("",{applied,egressIps:[],connectionVersion:1,connectedAccounts:{[id]:-1}}))).status).toBe(400);

      setMockPeerTraffic(rid,1n,2n);
      expect((await counts()).wireguard_connections).toBe(0);
      expect(await admit(applied[0])).toBe(204);
      expect(await admit(applied[1],2)).toBe(409);
      let active=[{name:ppp.login,service:"sstp",".id":"*77","session-id":"0x77",uptime:"11s"}];
      const list=vi.spyOn(proto,"listPppSessions").mockImplementation(async()=>active);
      expect(await admit(applied[0])).toBe(409);
      expect(await admit(applied[1])).toBe(409);
      expect((await counts()).ppp_connections).toBe(0);
      expect(await refreshMixedHandshakes()).toEqual({failed:0});
      expect((await counts()).wireguard_connections).toBe(1);
      await pollRouterTraffic(routerId);
      await pollPppConnections(routerId);
      expect(await counts()).toMatchObject({wireguard_connections:1,ppp_connections:1,proxy_connections:0});
      expect((await snapshot()).map(g=>g.connectionLimit)).toEqual([0,0]);
      list.mockRejectedValueOnce(new Error("offline"));
      expect(await admit(applied[0])).toBe(503);
      active=[];
      await pollPppConnections(routerId);
      expect((await snapshot()).map(g=>g.connectionLimit)).toEqual([1,1]);
      expect(await admit(applied[1])).toBe(204);
      await snapshot({[id]:1});
      expect(await counts()).toMatchObject({proxy_connections:1,proxy_observed_at:expect.any(Date)});
      await pollPppConnections(routerId);
      const disabled=async()=>(await new MockRouterOsClient().listPppSecrets()).find(s=>s.name===ppp.login)?.disabled;
      expect(await disabled()).toBe("true");
      await snapshot();
      expect((await counts()).proxy_connections).toBe(0);
      await pollPppConnections(routerId);
      expect(await disabled()).toBe("false");
      await snapshot({[id]:1},"core");
      expect((await counts()).proxy_connections).toBe(0);
      await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[id]);
      expect(await admit(applied[0])).toBe(403);
    } finally {
      vi.restoreAllMocks();
      if ((await query("SELECT 1 FROM peers WHERE id=$1",[id])).rowCount) await deletePeer(id);
      await query("DELETE FROM vpn_grants WHERE request_id=$1",[id]);
    }
  });
  it("isolates proxy connection reports and admission by the paired router",async()=>{
    const second=(await query(`INSERT INTO routers(name,management_ip,api_port,username_encrypted,password_encrypted)
      VALUES($1,'192.0.2.62',8728,$2,$2) RETURNING id`,[randomUUID(),encryptSecret("demo")])).rows[0].id;
    const id=randomUUID();
    const pair=async(routerId:string)=>(await (await submit({action:"pair",routerId,host:"vpn.example.test"})).json()).data.token as string;
    const message=(auth:string,body:unknown)=>new Request("http://localhost/api/vpn-agent",{
      method:"POST",headers:{authorization:"Bearer "+auth},body:JSON.stringify(body)});
    const report=(auth:string,n:number)=>agentRequest(message(auth,{applied:[],egressIps:[],connectionVersion:1,connectedAccounts:{[id]:n}}));
    const used=async()=>(await query("SELECT proxy_connections FROM vpn_account_policies WHERE account_id=$1",[id])).rows[0].proxy_connections;
    try {
      const token=await pair(second),foreign=await pair(routerId);
      expect((await submit({requestId:id,action:"create",routerId:second,name:"Other router",protocols:["vmess"]})).status).toBe(200);
      const [desired]=await (await report(token,1)).json();
      expect(desired).toMatchObject({accountId:id,connectionLimit:1,checkAdmission:false});
      expect(await used()).toBe(1);
      expect((await report(foreign,0)).status).toBe(200);
      expect(await used()).toBe(1);
      const admit=async(auth:string)=>(await admitRequest(message(auth,{grantId:desired.id,count:1}))).status;
      expect(await admit(foreign)).toBe(403);
      expect(await admit(token)).toBe(204);
      const replacement=await pair(second);
      expect(await admit(token)).toBe(403);
      expect((await report(token,0)).status).toBe(401);
      expect(await admit(replacement)).toBe(403);
      expect((await report(replacement,0)).status).toBe(200);
      expect(await admit(replacement)).toBe(204);
    } finally {
      await query("DELETE FROM vpn_grants WHERE router_id=$1",[second]);
      await query("DELETE FROM routers WHERE id=$1",[second]);
    }
  });
  it("rejects disabled routers and unavailable PPP inbounds before saving any requested services", async()=>{
    const requestId=randomUUID();
    const base={action:"create",routerId,requestId,name:"Disabled QA",protocols:["vless","l2tp"]};
    await query("UPDATE routers SET enabled=false WHERE id=$1",[routerId]);
    try { expect((await submit(base)).status).toBe(409); }
    finally { await query("UPDATE routers SET enabled=true WHERE id=$1",[routerId]); }
    const disabled=vi.spyOn(MockRouterOsClient.prototype,"pppServerSettings").mockResolvedValue([{enabled:"no"}]);
    try {
      const unavailable=await submit(base);
      expect(unavailable.status).toBe(409);
      expect((await unavailable.json()).error).toMatch(/l2tp/);
      expect((await query("SELECT 1 FROM vpn_accounts WHERE id=$1",[requestId])).rowCount).toBe(0);
    } finally { disabled.mockRestore(); }
  });
});
