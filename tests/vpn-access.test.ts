import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { POST as syncAgent } from "@/app/api/vpn-agent/route";
import { query } from "@/lib/db";
import { encryptSecret, hashToken, opaqueToken } from "@/lib/security";
import { tunnelBasename } from "@/lib/tunnel-filename";
import { accessCredential, createGrants, pppOptions, proxyLink, reconcilePpp, revokeGrant } from "@/server/vpn-access";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { pollPppUsageAndPolicy, pppSamples } from "@/server/ppp-accounting";
import { applyPppPolicy } from "@/server/ppp-policy";

it("uses a portable WireGuard interface name for non-ASCII, long and duplicate labels", () => {
  const id = randomUUID();
  for (const name of ["حسابداری", "../../some long path", "München HQ", "CON", "🚀"]) {
    expect(tunnelBasename(name, id)).toMatch(/^[a-z0-9][a-z0-9-]{0,14}$/);
    expect(tunnelBasename(name, id)).not.toBe(tunnelBasename(name, randomUUID()));
  }
});

it("encodes both share formats with the public TLS hostname, UUID and exact WebSocket path", () => {
  const id = randomUUID(), host = "vpn.example.test", label = "تست #1";
  const vless = new URL(proxyLink("vless", host, id, label));
  expect([vless.protocol, vless.username, vless.hostname, vless.port, decodeURIComponent(vless.hash.slice(1))]).toEqual(["vless:", id, host, "443", label]);
  expect(Object.fromEntries(vless.searchParams)).toEqual({host, sni:host, encryption:"none", type:"ws", security:"tls", path:"/vpn/vless"});
  const vmess = JSON.parse(Buffer.from(proxyLink("vmess", host, id, label).slice(8), "base64").toString());
  expect(vmess).toMatchObject({id, ps:label, add:host, host, port:"443", sni:host, tls:"tls", net:"ws", path:"/vpn/vmess", aid:"0"});
});

it("attributes real interface counters to the owned login and never substitutes zero for unknown usage",()=>{
  const grant={id:randomUUID(),login:"alice",profile:"p",protocol:"l2tp" as const};
  const link={name:"<l2tp-alice>",user:"alice",running:"true",dynamic:"true"};
  const row={".id":"*8",name:link.name,"rx-byte":"9007199254740993","tx-byte":"150"};
  const active=[{name:grant.login,service:"l2tp",uptime:"18s"}];
  const sample=(links:Record<string,string>[],rows:Record<string,string>[])=>pppSamples(grant,active,links,
    new Map(rows.map(r=>[r.name,r])),new Date(100000),new Date(1000));
  expect(sample([link],[row])).toEqual([{streamId:"ppp:l2tp:*8",rxBytes:9007199254740993n,txBytes:150n,countFirst:true}]);
  expect(sample([link],[{...row,"rx-byte":"?"}])).toBeNull();
  expect(sample([{...link,user:"bob"}],[row])).toBeNull();
});

it("disconnects only the suspended PPP login and preserves preexisting manual disables",async()=>{
  const grant={id:randomUUID(),login:"qa-owned",profile:"test",protocol:"l2tp" as const};
  const client=new MockRouterOsClient();
  const marker="wg-control:access:"+grant.id;
  await client.createPppSecret({service:grant.protocol,name:grant.login,password:"test",comment:marker,profile:grant.profile});
  const matching={".id":"*1",name:grant.login,service:grant.protocol};
  const other={".id":"*2",name:"other",service:grant.protocol};
  const sessions=vi.spyOn(client,"listPppSessions").mockResolvedValueOnce([matching,other]).mockResolvedValue([other]);
  const disconnect=vi.spyOn(client,"disconnectPppSession");
  const password=()=>"test";
  try {
    expect(await applyPppPolicy(client,grant,password,true,false)).toEqual({disabled:true,policyOwned:true});
    expect(disconnect.mock.calls).toEqual([["*1"]]);
    expect(await applyPppPolicy(client,grant,password,false,false)).toEqual({disabled:false,policyOwned:false});
    const secret=(await client.listPppSecrets()).find(s=>s.name===grant.login)!;
    await client.setPppSecretPolicy(secret[".id"],true,marker);
    expect(await applyPppPolicy(client,grant,password,true,false)).toEqual({disabled:true,policyOwned:false});
    expect(await applyPppPolicy(client,grant,password,false,false)).toEqual({disabled:true,policyOwned:false});
    await applyPppPolicy(client,grant,password,false,true);
  } finally { sessions.mockRestore();disconnect.mockRestore(); }
});

describe.skipIf(process.env.VPN_INTEGRATION !== "true")("subscriber provisioning with PostgreSQL", () => {
  let routerId: string;
  const token = opaqueToken();
  const agent = (applied:string[]|{applied:string[];egressIps:string[];statsVersion?:number;usage?:unknown[]}, bearer=token) => syncAgent(new Request("http://localhost/api/vpn-agent", {
    method:"POST", headers:{authorization:"Bearer " + bearer}, body:JSON.stringify(applied)
  }));
  beforeAll(async () => {
    routerId = (await query(`INSERT INTO routers(name,management_ip,api_port,api_type,use_tls,verify_tls,username_encrypted,password_encrypted,endpoint_ip,wireguard_port)
      VALUES($1,'192.0.2.50',8728,'native',false,true,$2,$3,'198.51.100.50',51820) RETURNING id`,
      ["Access "+randomUUID(),encryptSecret("demo"),encryptSecret("demo")])).rows[0].id;
    await query("INSERT INTO vpn_agents(router_id,public_host,token_hash) VALUES($1,'vpn.example.test',$2)",[routerId,hashToken(token)]);
  });
  afterAll(async () => {
    await query("DELETE FROM vpn_grants WHERE router_id=$1",[routerId]);
    await query("DELETE FROM vpn_agents WHERE router_id=$1",[routerId]);
    await query("DELETE FROM routers WHERE id=$1",[routerId]);
  });
  it("independently creates, retries and revokes the selected PPP and proxy credentials", async () => {
    const input = {requestId:randomUUID(),routerId,name:"QA",profile:"default-encryption",protocols:["sstp","ovpn","l2tp","vmess","vless"] as Array<"sstp"|"ovpn"|"l2tp"|"vmess"|"vless">};
    expect((await pppOptions(routerId)).services.sort()).toEqual(["l2tp","ovpn","sstp"]);
    await createGrants(input);
    const queued = await query("SELECT protocol FROM vpn_grants WHERE request_id=$1 AND state='pending' ORDER BY protocol",[input.requestId]);
    expect(queued.rows.map(g=>g.protocol)).toEqual(["vless","vmess"]);
    expect((await agent([],opaqueToken())).status).toBe(401);
    expect((await agent([])).status).toBe(200);
    await createGrants(input);
    await createGrants(input);
    const grants=(await query("SELECT id,protocol,state FROM vpn_grants WHERE router_id=$1",[routerId])).rows;
    expect(grants).toHaveLength(5);
    const secrets=await new MockRouterOsClient().listPppSecrets();
    expect(grants.filter(g=>g.state==="active").map(g=>g.protocol).sort()).toEqual(["l2tp","ovpn","sstp"]);
    expect(secrets.filter(s=>grants.some(g=>s.comment.endsWith(g.id)))).toHaveLength(3);
    const desired=await (await agent({applied:[],egressIps:[]})).json() as {id:string;protocol:string;accountId:string}[];
    expect(desired.map(g=>g.protocol).sort()).toEqual(["vless","vmess"]);
    expect(desired.every(g=>g.accountId===input.requestId)).toBe(true);
    await expect(accessCredential(desired[0].id)).rejects.toThrow(/confirmed/);
    await agent(desired.map(g=>g.id));
    expect(await accessCredential(desired[0].id)).toMatch(/^(vless|vmess):\/\//);
    const ppp = grants.find(g=>g.protocol==="sstp")!;
    await revokeGrant(ppp.id);
    expect((await new MockRouterOsClient().listPppSecrets()).some(s=>s.comment.endsWith(ppp.id))).toBe(false);
    await revokeGrant(desired[0].id);
    await expect(accessCredential(desired[0].id)).rejects.toThrow();
    const remaining=await (await agent(desired.map(g=>g.id))).json();
    expect(remaining).toHaveLength(1);
    await agent([remaining[0].id]);
    expect((await query("SELECT id FROM vpn_grants WHERE router_id=$1",[routerId])).rowCount).toBe(3);
  });
  it("adds a second proxy protocol to the same account without rotating the first credential",async()=>{
    const requestId=randomUUID();
    const base={requestId,routerId,name:"Proxy only",profile:"default-encryption"};
    await query("UPDATE vpn_agents SET last_seen_at=NULL WHERE router_id=$1",[routerId]);
    await createGrants({...base,protocols:["vmess"]});
    const first=(await query("SELECT id,secret_encrypted FROM vpn_grants WHERE request_id=$1",[requestId])).rows[0];
    await Promise.all([createGrants({...base,protocols:["vless"]}),createGrants({...base,protocols:["vless"]})]);
    const account=(await query("SELECT * FROM vpn_accounts WHERE id=$1",[requestId])).rows;
    expect(account).toHaveLength(1);
    expect(account[0]).toMatchObject({name:"Proxy only",peer_id:null,protocols:["vless","vmess"]});
    expect((await query("SELECT id,secret_encrypted FROM vpn_grants WHERE id=$1",[first.id])).rows[0]).toEqual(first);
    await expect(createGrants({...base,name:"Wrong account",protocols:["vless"]})).rejects.toThrow(/account has changed/);
    const desired=await (await agent({applied:[],egressIps:[]})).json() as {id:string;accountId:string;protocol:string}[];
    const ids=desired.filter(g=>g.accountId===requestId).map(g=>g.id);
    expect(ids).toHaveLength(2);
    await agent(ids);
    expect(await accessCredential(first.id)).toMatch(/^vmess:\/\//);
  });
  it("preserves other requested services when one PPP write needs a retry",async()=>{
    const requestId=randomUUID();
    const api=vi.spyOn(MockRouterOsClient.prototype,"createPppSecret").mockRejectedValueOnce(new Error("Router temporarily unavailable"));
    try {
      const {pendingPpp}=await createGrants({requestId,routerId,name:"Retry PPP",profile:"default-encryption",protocols:["sstp","ovpn","vmess"]});
      expect(pendingPpp).toHaveLength(1);
      const rows=(await query("SELECT id,protocol,state,last_error FROM vpn_grants WHERE request_id=$1 ORDER BY protocol",[requestId])).rows;
      expect(rows).toMatchObject([{protocol:"ovpn",state:"active"},{id:pendingPpp[0],protocol:"sstp",state:"pending",last_error:"Router temporarily unavailable"},{protocol:"vmess",state:"pending"}]);
      await reconcilePpp(pendingPpp[0]);
      expect((await query("SELECT state,last_error FROM vpn_grants WHERE id=$1",pendingPpp)).rows[0]).toEqual({state:"active",last_error:null});
    } finally { api.mockRestore(); }
  });
  it("polls changing PPP interface counters, holds metered access when observations fail, and recovers after quota reset",async()=>{
    const requestId=randomUUID();
    await createGrants({requestId,routerId,name:"PPP counters",profile:"default-encryption",protocols:["ovpn"]});
    const grant=(await query("SELECT id,login FROM vpn_grants WHERE request_id=$1",[requestId])).rows[0];
    const proto=MockRouterOsClient.prototype;
    let active=true,rx="100",tx="200",missing=false,logout="";
    const binding={name:"<ovpn-qa>",user:grant.login,running:"true",dynamic:"false"};
    const bindings=vi.spyOn(proto,"pppBindings").mockImplementation(async service=>service==="ovpn" ?
      [{...binding,running:active ? "true" : "false"}]:[]);
    const originalSecrets=proto.listPppSecrets;
    const secrets=vi.spyOn(proto,"listPppSecrets").mockImplementation(async function(this:MockRouterOsClient) {
      return (await originalSecrets.call(this)).map(row=>({...row,"last-logged-out":logout}));
    });
    const stats=vi.spyOn(proto,"getInterfaceCounters").mockImplementation(async()=> missing ? [] :
      [{".id":"*42",name:"<ovpn-qa>","rx-byte":rx,"tx-byte":tx}]);
    const sessions=vi.spyOn(proto,"listPppSessions").mockImplementation(async()=>active ?
      [{".id":"*1",name:grant.login,service:"ovpn",uptime:"1d"}]:[]);
    const disconnect=vi.spyOn(proto,"disconnectPppSession").mockImplementation(async()=>{active=false;});
    const policy=async()=>(await query("SELECT lifetime_rx_bytes,lifetime_tx_bytes FROM vpn_account_policies WHERE account_id=$1",[requestId])).rows[0];
    const state=async()=>(await query("SELECT state,policy_error,policy_blocked,stats_updated_at FROM vpn_grants WHERE id=$1",[grant.id])).rows[0];
    try {
      await pollPppUsageAndPolicy(routerId); // Existing session predates the observation baseline.
      rx="115";tx="220";await pollPppUsageAndPolicy(routerId);await pollPppUsageAndPolicy(routerId);
      expect(await policy()).toEqual({lifetime_rx_bytes:"15",lifetime_tx_bytes:"20"});
      await query("UPDATE vpn_account_policies SET quota_limit_bytes=500,quota_period='one_time',quota_period_started_at=now() WHERE account_id=$1",[requestId]);
      await query("UPDATE vpn_account_policies SET bandwidth_bound_grants=ARRAY[$2::uuid] WHERE account_id=$1",[requestId,grant.id]);
      missing=true;await pollPppUsageAndPolicy(routerId);
      expect(await state()).toMatchObject({state:"pending",policy_error:expect.stringMatching(/measurement/)});
      expect(disconnect).toHaveBeenCalledWith("*1");
      missing=false;rx="121";tx="235";logout="2026-12-07 11:45:00";await pollPppUsageAndPolicy(routerId);
      expect(await state()).toMatchObject({state:"active",policy_error:null});
      expect(await policy()).toEqual({lifetime_rx_bytes:"21",lifetime_tx_bytes:"35"});
      active=true;rx="125";tx="800";await pollPppUsageAndPolicy(routerId);
      expect(await state()).toMatchObject({state:"pending",policy_blocked:true});
      await query("UPDATE vpn_account_policies SET period_rx_bytes=0,period_tx_bytes=0 WHERE account_id=$1",[requestId]);
      await pollPppUsageAndPolicy(routerId);
      expect(await state()).toMatchObject({state:"active",policy_blocked:false});
    } finally { bindings.mockRestore();stats.mockRestore();sessions.mockRestore();disconnect.mockRestore();secrets.mockRestore(); }
  });
  it("records an unsampled dynamic logout as a lasting coverage gap even after that grant is revoked",async()=>{
    const requestId=randomUUID();
    await createGrants({requestId,routerId,name:"Short session",profile:"default-encryption",protocols:["sstp","vless"]});
    const ppp=(await query("SELECT id,login FROM vpn_grants WHERE request_id=$1 AND protocol='sstp'",[requestId])).rows[0];
    await pollPppUsageAndPolicy(routerId);
    const original=MockRouterOsClient.prototype.listPppSecrets;
    const spy=vi.spyOn(MockRouterOsClient.prototype,"listPppSecrets").mockImplementation(async function(this:MockRouterOsClient) {
      return (await original.call(this)).map(row=>row.name === ppp.login ? {...row,"last-logged-out":"2026-12-07 17:20:00"}:row);
    });
    try {
      await pollPppUsageAndPolicy(routerId);
      expect((await query("SELECT stats_gap_at FROM vpn_grants WHERE id=$1",[ppp.id])).rows[0].stats_gap_at).toBeInstanceOf(Date);
      await revokeGrant(ppp.id);
      expect((await query("SELECT partial_protocols FROM vpn_account_policies WHERE account_id=$1",[requestId])).rows[0].partial_protocols).toContain("sstp");
    } finally {spy.mockRestore();}
  });
  it("adds Xray counters once per epoch, cuts off all protocols at the shared allowance and restores only surviving grants",async()=>{
    const requestId=randomUUID();
    await createGrants({requestId,routerId,name:"Quota test",profile:"default-encryption",protocols:["sstp","vless","vmess"]});
    const rows=(await query("SELECT id,protocol FROM vpn_grants WHERE request_id=$1",[requestId])).rows;
    const id=(protocol:string)=>rows.find(g=>g.protocol===protocol)!.id as string;
    await query("UPDATE vpn_account_policies SET quota_limit_bytes=500,quota_period='one_time',quota_period_started_at=now() WHERE router_id=$1 AND account_id=$2",[routerId,requestId]);
    const old=await (await agent([])).json() as {accountId:string}[];
    expect(old.some(g=>g.accountId===requestId)).toBe(false);
    const ids=[id("vmess"),id("vless")], epoch=randomUUID(), at=new Date().toISOString();
    const a={grantId:ids[0],epoch,rxBytes:"10",txBytes:"90",observedAt:at};
    const b={...a,grantId:ids[1],rxBytes:"40",txBytes:"100"};
    const report=(usage:unknown[],applied=ids)=>agent({applied,egressIps:[],statsVersion:1,usage});
    const send=async(usage:unknown[],applied=ids)=> {
      const result=await report(usage,applied);expect(result.status).toBe(200);
      expect(result.headers.get("X-VPN-Stats-Version")).toBe("1");
      return (await result.json() as {accountId:string;requiresPolicy:boolean;id:string}[]).filter(g=>g.accountId===requestId);
    };
    expect((await send([a,b])).every(g=>g.requiresPolicy)).toBe(true);
    await send([a,b]); // A lost reply must not double the usage.
    expect((await query("SELECT lifetime_rx_bytes,lifetime_tx_bytes FROM vpn_account_policies WHERE account_id=$1",[requestId])).rows[0])
      .toEqual({lifetime_rx_bytes:"50",lifetime_tx_bytes:"190"});
    expect(await send([{...a,epoch:randomUUID(),txBytes:"300"}])).toEqual([]);
    await send([],[]);
    await reconcilePpp(id("sstp"));
    expect((await query("SELECT policy_blocked FROM vpn_grants WHERE request_id=$1",[requestId])).rows.every(r=>r.policy_blocked)).toBe(true);
    await revokeGrant(ids[0]); await send([],[]);
    await query("UPDATE vpn_account_policies SET quota_limit_bytes=1000 WHERE account_id=$1",[requestId]);
    expect((await send([],[])).map(g=>g.id)).toEqual([ids[1]]);
    const pppRow=(await query("SELECT login FROM vpn_grants WHERE id=$1",[id("sstp")])).rows[0];
    const client=new MockRouterOsClient(),binding="quota-test-"+pppRow.login;
    await client.createPppBinding("sstp",{name:binding,user:pppRow.login,comment:"test"});
    await query("UPDATE vpn_account_policies SET bandwidth_bound_grants=ARRAY[$2::uuid] WHERE account_id=$1",[requestId,id("sstp")]);
    const stats=vi.spyOn(MockRouterOsClient.prototype,"getInterfaceCounters").mockResolvedValue([{".id":"*a",name:binding,"rx-byte":"0","tx-byte":"0"}]);
    try { await pollPppUsageAndPolicy(routerId); } finally {stats.mockRestore();}
    await send([],[ids[1]]);
    expect((await query("SELECT state,policy_blocked FROM vpn_grants WHERE request_id=$1",[requestId])).rows)
      .toEqual([{state:"active",policy_blocked:false},{state:"active",policy_blocked:false}]);
    await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[requestId]);
    expect(await send([],[ids[1]])).toEqual([]);
    await reconcilePpp(id("sstp")); await send([],[]);
    await expect(accessCredential(id("sstp"))).rejects.toThrow(/unavailable/);
  });
  it("isolates an unreadable saved credential from other subscribers on the companion",async()=>{
    const requestId=randomUUID();
    await createGrants({requestId,routerId,name:"Credential recovery",profile:"default-encryption",protocols:["vless","vmess"]});
    const broken=(await query("UPDATE vpn_grants SET secret_encrypted='damaged-qa-fixture' WHERE request_id=$1 AND protocol='vmess' RETURNING id",[requestId])).rows[0].id;
    const desired=await (await agent([broken])).json() as {id:string;accountId:string;protocol:string}[];
    expect(desired.filter(g=>g.accountId===requestId)).toMatchObject([{protocol:"vless"}]);
    await agent(desired.map(g=>g.id));
    const states=(await query("SELECT protocol,state,last_error FROM vpn_grants WHERE request_id=$1 ORDER BY protocol",[requestId])).rows;
    expect(states).toMatchObject([{protocol:"vless",state:"active",last_error:null},{protocol:"vmess",state:"pending",last_error:expect.stringMatching(/credential could not be read/)}]);
  });
});
