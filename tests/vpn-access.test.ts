import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { POST as syncAgent } from "@/app/api/vpn-agent/route";
import { query } from "@/lib/db";
import { encryptSecret, hashToken, opaqueToken } from "@/lib/security";
import { tunnelBasename } from "@/lib/tunnel-filename";
import { accessCredential, createGrants, pppOptions, proxyLink, reconcilePpp, revokeGrant } from "@/server/vpn-access";
import { MockRouterOsClient } from "@/server/routeros/mock-client";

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

describe.skipIf(process.env.VPN_INTEGRATION !== "true")("subscriber provisioning with PostgreSQL", () => {
  let routerId: string;
  const token = opaqueToken();
  const agent = (applied:string[]|{applied:string[];egressIps:string[]}, bearer=token) => syncAgent(new Request("http://localhost/api/vpn-agent", {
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
