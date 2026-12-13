import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { POST as heartbeat } from "@/app/api/vpn-agent/route";
import { query } from "@/lib/db";
import { encryptSecret, hashToken, opaqueToken } from "@/lib/security";
import { userPresence } from "@/server/user-presence";

describe.skipIf(process.env.VPN_INTEGRATION!=="true")("proxy protocol presence on PostgreSQL",()=>{
  const routers=new Set<string>();
  afterEach(async()=>{
    await query("DELETE FROM vpn_grants WHERE router_id=ANY($1::uuid[])",[[...routers]]);
    await query("DELETE FROM routers WHERE id=ANY($1::uuid[])",[[...routers]]);
    routers.clear();
  });

  async function subscriber() {
    const router=randomUUID(),account=randomUUID(),token=opaqueToken(),vless=randomUUID(),vmess=randomUUID();
    await query(`INSERT INTO routers(id,name,management_ip,api_port,username_encrypted,password_encrypted)
      VALUES($1,$2,'192.0.2.117',8728,'unused','unused')`,[router,"Proxy presence "+router]);
    routers.add(router);
    await query("INSERT INTO vpn_agents(router_id,public_host,token_hash) VALUES($1,'vpn.example.test',$2)",[router,hashToken(token)]);
    for (const [protocol,id] of Object.entries({vless,vmess})) {
      await query(`INSERT INTO vpn_grants(id,router_id,request_id,name,protocol,login,profile,secret_encrypted)
        VALUES($1,$2,$3,'Subscriber',$4,$5,'default-encryption',$6)`,[id,router,account,protocol,randomUUID(),encryptSecret(randomUUID())]);
    }
    await query("UPDATE vpn_account_policies SET connection_limit=4 WHERE router_id=$1 AND account_id=$2",[router,account]);
    const applied=[vless,vmess];
    const report=(body:unknown,auth=token)=>heartbeat(new Request("http://localhost/api/vpn-agent",{
      method:"POST",headers:{authorization:"Bearer "+auth},body:JSON.stringify(body),
    }));
    const snapshot=(connectedGrants:Record<string,number>|undefined,total:number)=>({
      applied,egressIps:[],connectionVersion:1,connectedAccounts:{[account]:total},connectedGrants,
    });
    const checkIn=async(body:unknown)=>{
      const response=await report(body);
      expect(response.status).toBe(200);
      const desired=await response.json() as {id:string}[];
      expect(desired.map(row=>row.id).sort()).toEqual([...applied].sort());
    };
    const presence=async()=>(await userPresence()).find(row=>row.id===account && row.routerId===router);
    const observations=async()=>(await query(`SELECT protocol,active_connections AS count,connections_observed_at AS observed
      FROM vpn_grants WHERE router_id=$1 AND request_id=$2 ORDER BY protocol`,[router,account])).rows;
    const reserves=async()=>(await query(`SELECT proxy_connections FROM vpn_account_policies
      WHERE router_id=$1 AND account_id=$2`,[router,account])).rows[0].proxy_connections;
    return {router,account,vless,vmess,applied,report,checkIn,snapshot,presence,observations,reserves};
  }

  it("replaces each snapshot, distinguishing idle access, multiple active protocols and a confirmed disconnect",async()=>{
    const s=await subscriber();
    await s.checkIn(s.snapshot({[s.vless]:2},2));
    expect(await s.observations()).toEqual([
      {protocol:"vless",count:2,observed:expect.any(Date)},
      {protocol:"vmess",count:0,observed:expect.any(Date)},
    ]);
    expect(await s.presence()).toMatchObject({status:"online",protocols:["vless"],partial:false});
    await s.checkIn(s.snapshot({[s.vless]:1,[s.vmess]:2},3));
    expect((await s.observations()).map(row=>row.count)).toEqual([1,2]);
    expect(await s.presence()).toMatchObject({status:"online",protocols:["vless","vmess"],partial:false});
    await s.checkIn(s.snapshot({},0));
    expect((await s.observations()).map(row=>row.count)).toEqual([0,0]);
    expect(await s.presence()).toMatchObject({status:"offline",protocols:[],partial:false});
    expect(await s.reserves()).toBe(0);
  });

  it("clears previous protocol activity on account-only or legacy reports and a failed Xray core",async()=>{
    const s=await subscriber();
    for (const report of [s.snapshot(undefined,2),s.applied,{...s.snapshot({[s.vless]:1},1),problem:"core"}]) {
      await s.checkIn(s.snapshot({[s.vmess]:1},1));
      expect((await s.presence())?.protocols).toEqual(["vmess"]);
      await s.checkIn(report);
      expect(await s.observations()).toEqual([
        {protocol:"vless",count:null,observed:null},
        {protocol:"vmess",count:null,observed:null},
      ]);
      expect(await s.presence()).toMatchObject({status:"unknown",protocols:[]});
      if (!Array.isArray(report)) expect(await s.reserves()).toBe("problem" in report ? 0 : 2);
    }
  });

  it("ignores grants on another router and non-proxy logins on the authenticated router",async()=>{
    const local=await subscriber(),other=await subscriber(),ppp=randomUUID();
    await query(`INSERT INTO vpn_grants(id,router_id,request_id,name,protocol,login,profile,secret_encrypted,state,active_connections,connections_observed_at)
      VALUES($1,$2,$3,'Other login','sstp',$4,'default-encryption','unused','active',1,now())`,[ppp,local.router,randomUUID(),randomUUID()]);
    await other.checkIn(other.snapshot({[other.vmess]:1},1));
    const previous=await other.observations();
    await local.checkIn({...local.snapshot({[local.vless]:1,[other.vmess]:0,[other.vless]:3,[ppp]:0},1),
      connectedAccounts:{[local.account]:1,[other.account]:0}});
    expect(await other.observations()).toEqual(previous);
    expect(await other.reserves()).toBe(1);
    expect((await other.presence())?.protocols).toEqual(["vmess"]);
    expect((await local.presence())?.protocols).toEqual(["vless"]);
    expect((await query("SELECT active_connections FROM vpn_grants WHERE id=$1",[ppp])).rows[0].active_connections).toBe(1);
  });

  it("rejects unknown tokens and invalid counts without overwriting a valid snapshot",async()=>{
    const s=await subscriber();
    await s.checkIn(s.snapshot({[s.vmess]:1},1));
    const previous=await s.observations();
    expect((await s.report(s.snapshot({},0),opaqueToken())).status).toBe(401);
    expect((await s.report(s.snapshot({},0),"invalid")).status).toBe(401);
    for (const count of [-1,0.5,1001]) expect((await s.report(s.snapshot({[s.vless]:count},0))).status).toBe(400);
    expect(await s.observations()).toEqual(previous);
    expect(await s.reserves()).toBe(1);
  });
});
