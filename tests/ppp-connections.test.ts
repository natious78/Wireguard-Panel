import {randomUUID} from "node:crypto";
import {afterEach,beforeEach,describe,expect,it,vi} from "vitest";
import {query} from "@/lib/db";
import {encryptSecret} from "@/lib/security";
import type {PppService} from "@/lib/vpn-protocols";
import {MockRouterOsClient} from "@/server/routeros/mock-client";
import {normalizePeer} from "@/server/routeros/normalize";
import {otherConnections} from "@/server/connection-admission";
import {pollPppUsageAndPolicy} from "@/server/ppp-accounting";
import {planPppConnections,pollPppConnections} from "@/server/ppp-connections";
import {accessCredential,addPppDevice,createGrants,revokeGrant} from "@/server/vpn-access";
import type {MeterGrant} from "@/server/ppp-usage";

type Row=Record<string,string>;
const grant=(protocol:PppService):MeterGrant=>({id:randomUUID(),login:randomUUID(),protocol,profile:"default-encryption",
  created_at:new Date(),accounting_started_at:new Date(),router_id:randomUUID(),request_id:randomUUID()});
const secret=(g:MeterGrant)=>({name:g.login,service:g.protocol,profile:g.profile,comment:"wg-control:access:"+g.id});
const session=(g:MeterGrant,id:number,uptime:string):Row=>({name:g.login,service:g.protocol,uptime,".id":"*"+id,"session-id":"0x"+id});
const one={connection_limit:1,wireguard_connections:0,proxy_connections:0};
describe("PPP session selection",()=>{
  const first=grant("ovpn"), second=grant("sstp"), third=grant("l2tp");
  const slots=[first,second,third],secrets=slots.map(secret);
  const sessions=[session(first,1,"1d01:23:34"),session(first,2,"8m"),session(second,3,"7m"),session(third,4,"5s")];
  const denied=(limit:number|null,wg=0,proxy=0)=>planPppConnections(slots,{connection_limit:limit,wireguard_connections:wg,proxy_connections:proxy},
    secrets,[...sessions,session(grant("ovpn"),5,"4m")]).rejected.map(s=>s.row[".id"]);
  it("counts active PPP sessions together, keeps oldest and restricts one session per managed login",()=>{
    expect(denied(1)).toEqual(["*4","*3","*2"]);
    expect(denied(2)).toEqual(["*4","*2"]);
    expect(denied(3)).toEqual(["*2"]);
    expect(denied(2,1)).toEqual(denied(1));
    expect(denied(3,1,1)).toEqual(denied(1));
    expect(denied(2,2)).toEqual(["*4","*3","*2","*1"]);
    expect(denied(null)).toEqual([]);
  });
  it("reports actual sessions per login and service while isolating unknown identities",()=>{
    const observed=(active:Row[],credentials=secrets)=>{
      const {byGrant}=planPppConnections(slots,one,credentials,active);
      return slots.map(g=>byGrant.get(g.id));
    };
    expect(observed(sessions)).toEqual([2,1,1]);
    expect(observed([sessions[0],session(grant("ovpn"),12,"2m")])).toEqual([1,0,0]);
    expect(observed([sessions[0],{...sessions[2],service:"ovpn"}])).toEqual([1,null,0]);
    expect(observed([sessions[0],{...sessions[2],radius:"yes"}])).toEqual([1,null,0]);
    expect(observed([sessions[0],{...sessions[2],".id":"*1"}])).toEqual([null,null,0]);
    expect(observed(sessions,secrets.slice(1))).toEqual([null,1,1]);
    expect(observed(sessions,[{...secrets[0],comment:"operator"},...secrets.slice(1)])).toEqual([null,1,1]);
  });
  it("never removes unidentified, RADIUS, or unmanaged sessions",()=>{
    const check=(ss:Row[],rows=secrets)=>{
      const plan=planPppConnections(slots,one,rows,ss);
      expect(plan.error).toBeTruthy();
      expect(plan.rejected).toEqual([]);
    };
    check(sessions.slice(0,2),[]);
    check(sessions,[{...secrets[0],comment:"edited"},...secrets.slice(1)]);
    for (const bad of [{uptime:"unavailable"},{"session-id":""},{".id":"*1"},{radius:"true"}] as Row[]) {
      check([sessions[0],{...sessions[1],...bad}]);
    }
    expect(planPppConnections(slots,one,secrets,[{...sessions[0],service:"sstp"}]).count).toBe(0);
  });
});

describe.skipIf(process.env.VPN_INTEGRATION!=="true")("PPP device credentials and enforcement on PostgreSQL",()=>{
  let routerId:string, accountId:string, rows:MeterGrant[];
  const p=MockRouterOsClient.prototype;
  const read=async()=>(await query<MeterGrant>(`SELECT * FROM vpn_grants WHERE router_id=$1 AND request_id=$2
      ORDER BY protocol,device_slot`,[routerId,accountId])).rows;
  const capacity=async(n:number)=>query("UPDATE vpn_account_policies SET connection_limit=$2 WHERE account_id=$1",[accountId,n]);
  const counts=async()=>(await query(`SELECT ppp_connections,ppp_observed_at,ppp_connection_error FROM vpn_account_policies
      WHERE account_id=$1`,[accountId])).rows[0];
  const observations=async()=>(await query<{active_connections:number|null;connections_observed_at:Date|null}>(`
    SELECT active_connections,connections_observed_at FROM vpn_grants
    WHERE router_id=$1 AND request_id=$2 AND protocol IN ('l2tp','ovpn','sstp') ORDER BY protocol,device_slot`,
    [routerId,accountId])).rows;
  const presence=async()=>(await observations()).map(g=>g.active_connections);
  const add=(request=randomUUID())=>addPppDevice(routerId,accountId,rows[0].id,request);
  const credentials=async()=>{
    const secrets=await new MockRouterOsClient().listPppSecrets();
    return rows.map(g=>secrets.find(s=>s.name===g.login)!);
  };
  const flags=async()=>(await credentials()).map(s=>s.disabled);
  beforeEach(async()=>{
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,api_type,use_tls,verify_tls,username_encrypted,password_encrypted)
      VALUES($1,'192.0.2.87',8728,'native',false,false,$2,$2) RETURNING id`,[randomUUID(),encryptSecret("demo")])).rows[0].id;
    accountId=randomUUID();
    await createGrants({routerId,requestId:accountId,name:"Subscriber",protocols:["ovpn","sstp","l2tp"],profile:"default-encryption"});
    rows=await read();
  });
  afterEach(async()=>{
    vi.restoreAllMocks();
    await query("DELETE FROM vpn_grants WHERE router_id=$1",[routerId]);
    await query("DELETE FROM peers WHERE router_id=$1",[routerId]);
    await query("DELETE FROM routers WHERE id=$1",[routerId]);
  });
  it("requires a free device slot, serializes requests, preserves credentials and rejects replay after revoke",async()=>{
    await expect(add()).rejects.toThrow(/limit reached/);
    await capacity(2);
    const original=await accessCredential(rows[0].id),request=randomUUID();
    const [a,b]=await Promise.all([add(request),add(request)]);
    expect(a).toEqual(b);
    expect(a.deviceSlot).toBe(2);
    expect(a.pendingPpp).toEqual([]);
    expect(await accessCredential(a.id)).not.toEqual(original);
    expect(await accessCredential(rows[0].id)).toBe(original);
    expect(await read()).toHaveLength(4);
    expect((await query("SELECT protocols FROM vpn_accounts WHERE id=$1",[accountId])).rows[0].protocols).toEqual(["l2tp","ovpn","sstp"]);
    await revokeGrant(a.id);
    await expect(add(request)).rejects.toThrow(/already used/);
    const attempts=await Promise.allSettled([add(),add()]);
    expect(attempts.filter(r=>r.status==="fulfilled")).toHaveLength(1);
    expect(await read()).toHaveLength(4);
    await revokeGrant(rows[0].id);
    await createGrants({routerId,requestId:accountId,name:"Subscriber",protocols:["l2tp"],profile:"default-encryption"});
    expect(await read()).toHaveLength(3);
  });
  it("will not duplicate a fixed-address profile or borrow another account's credential",async()=>{
    await capacity(2);
    vi.spyOn(p,"pppShapingProfiles").mockResolvedValue([{name:"default-encryption","rate-limit":"","only-one":"yes","remote-address":"10.0.0.55"}]);
    await expect(add()).rejects.toThrow(/fixed address/);
    await expect(addPppDevice(routerId,randomUUID(),rows[0].id,randomUUID())).rejects.toThrow(/this account/);
    expect(await read()).toHaveLength(3);
  });
  it("holds idle logins at capacity, keeps device credentials accessible and releases only policy-owned holds",async()=>{
    const original=await accessCredential(rows[1].id);
    const manuallyDisabled=(await credentials())[2];
    await new MockRouterOsClient().setPppSecretPolicy(manuallyDisabled[".id"],true,manuallyDisabled.comment);
    const list=vi.spyOn(p,"listPppSessions").mockResolvedValue([session(rows[0],1,"15m")]);
    expect(await otherConnections(routerId,accountId)).toBe(1);
    expect((await pollPppConnections(routerId)).failed).toBe(0);
    expect(await flags()).toEqual(["false","true","true"]);
    expect(await accessCredential(rows[1].id)).toBe(original);
    expect((await query("SELECT connection_held,policy_blocked,policy_error FROM vpn_grants WHERE id=$1",[rows[1].id])).rows[0])
      .toEqual({connection_held:true,policy_blocked:false,policy_error:null});
    list.mockResolvedValue([]);
    await pollPppConnections(routerId);
    expect(await flags()).toEqual(["false","false","true"]);
  });
  it("honors recent proxy reservations, ignores stale ones and never restores an expired account",async()=>{
    const proxy=async(age:number)=>query(`UPDATE vpn_account_policies SET proxy_connections=1,
      proxy_observed_at=now()-make_interval(secs=>$2) WHERE account_id=$1`,[accountId,age]);
    await proxy(0);
    await pollPppConnections(routerId);
    expect(await flags()).toEqual(["true","true","true"]);
    await proxy(60);
    await pollPppConnections(routerId);
    expect(await flags()).toEqual(["false","false","false"]);
    await proxy(0);
    await pollPppConnections(routerId);
    await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[accountId]);
    await proxy(60);
    await pollPppConnections(routerId);
    expect(await flags()).toEqual(["true","true","true"]);
    expect((await query("SELECT count(*)::int AS n FROM vpn_grants WHERE request_id=$1 AND NOT connection_held AND policy_blocked",[accountId])).rows[0].n).toBe(3);
    await query("UPDATE vpn_account_policies SET expires_at=NULL WHERE account_id=$1",[accountId]);
    await pollPppUsageAndPolicy(routerId);
    expect(await flags()).toEqual(["false","false","false"]);
  });
  it("reserves the last slot for a recent WireGuard handshake and releases PPP logins as it ages out",async()=>{
    const iface=(await query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,listen_port,mtu,public_key)
      VALUES($1,'*A','office',51820,1420,'server') RETURNING id`,[routerId])).rows[0].id;
    await query(`INSERT INTO peers(id,router_id,interface_id,name,public_key,allowed_address,last_handshake_at,last_handshake_parse_valid)
      VALUES($1,$2,$3,'Subscriber','wg-key','10.8.0.2/32',now(),true)`,[accountId,routerId,iface]);
    let active=[session(rows[0],1,"15m")];
    vi.spyOn(p,"listPppSessions").mockImplementation(async()=>active);
    vi.spyOn(p,"disconnectPppSession").mockImplementation(async id=>{active=active.filter(r=>r[".id"]!==id);});
    vi.spyOn(p,"getPeers").mockResolvedValue([normalizePeer({"public-key":"wg-key",interface:"office","last-handshake":"5s"})]);
    expect(await otherConnections(routerId,accountId)).toBe(2);
    expect(await pollPppConnections(routerId)).toMatchObject({disconnected:1,failed:0});
    expect(await flags()).toEqual(["true","true","true"]);
    expect(await otherConnections(routerId,accountId)).toBe(1);
    await query("UPDATE peers SET last_handshake_at=now()-interval '2 weeks' WHERE id=$1",[accountId]);
    expect((await pollPppConnections(routerId)).failed).toBe(0);
    expect(await flags()).toEqual(["false","false","false"]);
  });
  it("enforces the shared limit, updates the actual count, and preserves it when observation fails",async()=>{
    await capacity(2);
    const extra=await add();
    const device=(await read()).find(g=>g.id===extra.id)!;
    let active=[session(rows[0],1,"15m"),session(rows[1],2,"4s"),session(device,3,"4m"),session(grant("sstp"),4,"9s")];
    const list=vi.spyOn(p,"listPppSessions").mockImplementation(async()=>active);
    const remove=vi.spyOn(p,"disconnectPppSession").mockImplementation(async id=>{active=active.filter(r=>r[".id"]!==id);});
    expect(await presence()).toEqual([null,null,null,null]);
    expect(await pollPppConnections(routerId)).toMatchObject({disconnected:1,failed:0});
    expect(remove).toHaveBeenCalledWith("*2");
    expect(await counts()).toMatchObject({ppp_connections:2,ppp_connection_error:null});
    expect(await presence()).toEqual([1,1,0,0]);
    await capacity(1);
    expect(await pollPppConnections(routerId)).toMatchObject({disconnected:1,failed:0});
    expect(active.map(r=>r[".id"])).toEqual(["*1","*4"]);
    const good=await counts();
    expect(good).toMatchObject({ppp_connections:1,ppp_connection_error:null});
    expect(await presence()).toEqual([1,0,0,0]);
    expect((await observations()).every(g=>g.connections_observed_at?.getTime()===good.ppp_observed_at.getTime())).toBe(true);
    list.mockRejectedValueOnce(Error("offline"));
    expect((await pollPppConnections(routerId)).failed).toBe(1);
    expect(await counts()).toMatchObject({ppp_connections:1,ppp_observed_at:good.ppp_observed_at,ppp_connection_error:expect.any(String)});
    expect(await presence()).toEqual([null,null,null,null]);
    active=[];
    await pollPppConnections(routerId);
    expect(await counts()).toMatchObject({ppp_connections:0,ppp_connection_error:null});
    expect(await presence()).toEqual([0,0,0,0]);
  });
  it("updates changed protocols, invalidates ambiguous observations and preserves newer and non-PPP reports",async()=>{
    await capacity(3);
    await createGrants({routerId,requestId:accountId,name:"Subscriber",protocols:["vless"],profile:"default-encryption"});
    await query("UPDATE vpn_grants SET active_connections=2,connections_observed_at=now() WHERE request_id=$1 AND protocol='vless'",[accountId]);
    const sessions=vi.spyOn(p,"listPppSessions").mockResolvedValue([session(rows[1],1,"15m")]);
    await pollPppConnections(routerId);
    expect(await presence()).toEqual([0,1,0]);
    sessions.mockResolvedValue([session(rows[2],3,"10s"),{...session(rows[1],1,"15m"),"session-id":""}]);
    expect((await pollPppConnections(routerId)).failed).toBe(1);
    expect(await presence()).toEqual([0,null,1]);
    sessions.mockResolvedValue([session(rows[0],4,"10s")]);
    await pollPppConnections(routerId);
    expect(await presence()).toEqual([1,0,0]);
    await query("UPDATE vpn_grants SET connections_observed_at=now()+interval '1 minute' WHERE id=$1",[rows[0].id]);
    sessions.mockResolvedValue([]);
    await pollPppConnections(routerId);
    expect(await presence()).toEqual([1,0,0]);
    sessions.mockRejectedValueOnce(Error("offline"));
    await pollPppConnections(routerId);
    expect(await presence()).toEqual([1,null,null]);
    expect((await query("SELECT active_connections FROM vpn_grants WHERE request_id=$1 AND protocol='vless'",[accountId])).rows[0].active_connections).toBe(2);
  });
  it("rechecks recycled session IDs, removed sessions, drift and unconfirmed disconnects",async()=>{
    const older=session(rows[0],1,"4m"),newer=session(rows[1],2,"4s");
    const list=vi.spyOn(p,"listPppSessions").mockResolvedValue([older,{...newer,"session-id":"0x234"}]);
    const remove=vi.spyOn(p,"disconnectPppSession").mockResolvedValue(undefined);
    list.mockResolvedValueOnce([older,newer]);
    await pollPppConnections(routerId);
    expect(remove).not.toHaveBeenCalled();
    list.mockResolvedValueOnce([older,newer]).mockResolvedValue([newer]);
    await pollPppConnections(routerId);
    expect(remove).not.toHaveBeenCalled();
    list.mockResolvedValue([older,newer]);
    expect((await pollPppConnections(routerId)).failed).toBe(1);
    expect(remove).toHaveBeenCalledTimes(1);
    expect(await counts()).toMatchObject({ppp_connections:2,ppp_connection_error:expect.any(String)});
    const original=await new MockRouterOsClient().listPppSecrets();
    vi.spyOn(p,"listPppSecrets").mockResolvedValueOnce(original).mockResolvedValue([]);
    await pollPppConnections(routerId);
    expect(remove).toHaveBeenCalledTimes(1);
  });
});
