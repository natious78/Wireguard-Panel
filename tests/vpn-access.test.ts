import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { POST as syncAgent } from "@/app/api/vpn-agent/route";
import { query } from "@/lib/db";
import { encryptSecret, hashToken, opaqueToken } from "@/lib/security";
import { tunnelBasename } from "@/lib/tunnel-filename";
import { accessCredential, createGrants, pppOptions, proxyLink, revokeGrant } from "@/server/vpn-access";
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
  const agent = (applied:string[], bearer=token) => syncAgent(new Request("http://localhost/api/vpn-agent", {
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
    await expect(createGrants(input)).rejects.toThrow(/check-in/);
    expect((await agent([],opaqueToken())).status).toBe(401);
    expect((await agent([])).status).toBe(200);
    await createGrants(input);
    await createGrants(input);
    const grants=(await query("SELECT id,protocol,state FROM vpn_grants WHERE router_id=$1",[routerId])).rows;
    expect(grants).toHaveLength(5);
    const secrets=await new MockRouterOsClient().listPppSecrets();
    expect(grants.filter(g=>g.state==="active").map(g=>g.protocol).sort()).toEqual(["l2tp","ovpn","sstp"]);
    expect(secrets.filter(s=>grants.some(g=>s.comment.endsWith(g.id)))).toHaveLength(3);
    const desired=await (await agent([])).json() as {id:string;protocol:string}[];
    expect(desired.map(g=>g.protocol).sort()).toEqual(["vless","vmess"]);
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
});
