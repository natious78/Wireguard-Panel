import { randomUUID } from "node:crypto";
import { NextRequest } from "next/server";
import { afterAll,afterEach,beforeAll,describe,expect,it,vi } from "vitest";
import { query } from "@/lib/db";
import { decryptSecret,encryptSecret } from "@/lib/security";
import { generateClientConfig,generateWireGuardKeys } from "@/server/wireguard";
import { getPeerConfig } from "@/server/peer-service";
import { getPeerQr,qrConfigHash } from "@/server/qr-service";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { NativeRouterOsClient } from "@/server/routeros/native-client";
import { RestRouterOsClient } from "@/server/routeros/rest-client";
import { syncRouter } from "@/server/sync";
import { POST } from "@/app/api/peers/[id]/restore-config/route";

const auth=vi.hoisted(()=>({user:vi.fn(()=>({user:{id:"admin"}} as object)),csrf:vi.fn(()=>true),audit:vi.fn(async()=>{})}));
vi.mock("@/lib/auth",()=>({requireUser:auth.user}));
vi.mock("@/lib/csrf",()=>({validateCsrf:auth.csrf}));
vi.mock("@/lib/audit",()=>({audit:auth.audit}));
const post=(id:string,data:object)=>POST(new NextRequest("https://test.example/api/peers/"+id+"/restore-config",{
  method:"POST",body:JSON.stringify(data),headers:{"Content-Type":"application/json"}}),{params:Promise.resolve({id})});
afterEach(()=>{vi.restoreAllMocks();vi.clearAllMocks();});

it("requires key management permission and CSRF before processing a secret",async()=>{
  const id=randomUUID(),input={source:"key",privateKey:"private-test-input"};
  auth.user.mockReturnValueOnce({user:null,status:403,error:"Forbidden"});
  expect((await post(id,input)).status).toBe(403);
  expect(auth.user).toHaveBeenCalledWith("peer:rotate_keys");
  auth.csrf.mockReturnValueOnce(false);
  expect((await post(id,input)).status).toBe(403);
  const response=await post(id,input);
  expect(response.status).toBe(422);
  expect(await response.text()).not.toContain(input.privateKey);
  expect(auth.audit).not.toHaveBeenCalled();
});

it("filters both RouterOS API transports by public key and excludes secrets from polling",async()=>{
  const options={managementIp:"127.0.0.1",port:8729,username:"test",password:"test",useTls:true,verifyTls:true,timeoutMs:100};
  const key=generateWireGuardKeys().publicKey;
  const native=new NativeRouterOsClient({...options,apiType:"native"});
  const rest=new RestRouterOsClient({...options,apiType:"rest"});
  const command=vi.spyOn(native as unknown as {command:(...args:unknown[])=>Promise<unknown[]>},"command").mockResolvedValue([]);
  const request=vi.spyOn(rest as unknown as {request:(path:string,init?:RequestInit)=>Promise<unknown[]>},"request").mockResolvedValue([]);
  for (const client of [native,rest]) {
    await client.getInterfaces();await client.getPeers();
  }
  expect(JSON.stringify([...command.mock.calls,...request.mock.calls])).not.toMatch(/private-key|preshared-key/);
  await native.readPeerClient(key);await rest.readPeerClient(key);
  expect(command.mock.calls.at(-1)).toEqual(["/interface/wireguard/peers/print",{".proplist":expect.stringContaining("private-key")},["?public-key="+key]]);
  const [path,init]=request.mock.calls.at(-1)!;
  expect(path).toBe("interface/wireguard/peers/print");
  expect(JSON.parse(String(init?.body))).toEqual({".proplist":expect.stringContaining("private-key"),".query":["public-key="+key]});
});

describe.skipIf(process.env.QUOTA_INTEGRATION!=="true")("imported peer restoration with PostgreSQL",()=>{
  const ros=new MockRouterOsClient();
  const pairs=[generateWireGuardKeys(true),generateWireGuardKeys(),generateWireGuardKeys(true)];
  const ids:string[]=[],remoteIds:string[]=[];
  let routerId="",config="";
  beforeAll(async()=>{
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,username_encrypted,password_encrypted,wireguard_port)
      VALUES($1,'192.0.2.55',8728,$2,$2,51820) RETURNING id`,[randomUUID(),encryptSecret("demo")])).rows[0].id;
    for (const [i,pair] of pairs.entries()) {
      remoteIds.push(await ros.createPeer({interfaceName:"wg-demo",publicKey:pair.publicKey,
        allowedAddress:"10.44.0."+(25+i)+"/32",comment:"Imported "+i,persistentKeepalive:10}));
    }
    await syncRouter(routerId);
    for (const id of remoteIds)
      ids.push((await query("SELECT id FROM peers WHERE router_id=$1 AND remote_id=$2",[routerId,id])).rows[0].id);
    config=generateClientConfig({...pairs[0],clientIp:"10.44.0.25/24",dns:"10.44.0.1, 1.1.1.1",
      serverPublicKey:(await ros.getInterfaces())[0].publicKey,allowedIps:"0.0.0.0/0, ::/0",endpointHost:"qa.example.test",
      endpointPort:51230,persistentKeepalive:25,mtu:1380,listenPort:53333});
  });
  afterAll(async()=>{
    for (const id of remoteIds) await ros.deletePeer(id);
    if (routerId) await query("DELETE FROM routers WHERE id=$1",[routerId]);
  });

  it("rejects foreign keys, addresses, servers, scripts, ambiguous files and sync conflicts",async()=>{
    const server=(await ros.getInterfaces())[0].publicKey;
    for (const bad of [config.replace(pairs[0].privateKey,pairs[1].privateKey),config.replace(server,pairs[1].publicKey),
      config.replace("10.44.0.25","10.44.0.52"),config+"PostUp = ignored",config+"[Peer]",config+"Endpoint = foreign.test:2222"]) {
      const result=await post(ids[0],{source:"config",config:bad});
      expect(result.status).toBe(409);
      expect(await result.text()).not.toContain(pairs[0].privateKey);
    }
    await query("UPDATE peers SET conflict_type='modified_externally' WHERE id=$1",[ids[0]]);
    expect((await post(ids[0],{source:"config",config})).status).toBe(409);
    await query("UPDATE peers SET conflict_type=NULL WHERE id=$1",[ids[0]]);
    expect((await query("SELECT private_key_encrypted FROM peers WHERE id=$1",[ids[0]])).rows[0].private_key_encrypted).toBeNull();
    expect(JSON.stringify(auth.audit.mock.calls)).not.toContain(pairs[0].privateKey);
  });

  it("restores the original file exactly once, with encrypted secrets and no router edits",async()=>{
    const original=await ros.getPeers();
    const read=vi.spyOn(MockRouterOsClient.prototype,"readPeerClient");
    const responses=await Promise.all([post(ids[0],{source:"config",config}),post(ids[0],{source:"config",config})]);
    expect(responses.map(r=>r.status).sort()).toEqual([200,409]);
    expect((await getPeerConfig(ids[0])).config).toBe(config);
    const row=(await query("SELECT * FROM peers WHERE id=$1",[ids[0]])).rows[0];
    expect(decryptSecret(row.private_key_encrypted)).toBe(pairs[0].privateKey);
    expect(decryptSecret(row.preshared_key_encrypted)).toBe(pairs[0].presharedKey);
    expect(row.qr_config_hash).toBe(qrConfigHash(config));
    expect(row.persistent_keepalive).toBe(10);
    expect((await getPeerQr(ids[0],"png")).contentType).toBe("image/png");
    expect((await getPeerQr(ids[0],"svg")).contentType).toContain("image/svg+xml");
    expect(read).not.toHaveBeenCalled();
    const stored=JSON.stringify([row,auth.audit.mock.calls,await Promise.all(responses.map(r=>r.json()))]);
    expect(stored).not.toContain(pairs[0].privateKey);expect(stored).not.toContain(pairs[0].presharedKey);
    expect(await ros.getPeers()).toEqual(original);
  });

  it("accepts a matching key when RouterOS does not retain one",async()=>{
    expect((await post(ids[1],{source:"router"})).status).toBe(409);
    expect((await post(ids[1],{source:"key",privateKey:pairs[1].privateKey})).status).toBe(200);
    expect((await getPeerConfig(ids[1])).config).toContain("Address = 10.44.0.26/32");
  });

  it("checks a single live identity, sanitizes upstream errors and imports client-only options",async()=>{
    const pair=pairs[2];
    const original=await ros.getPeers();
    const records=await ros.readPeerClient(pair.publicKey);
    const row={...records[0],"private-key":pair.privateKey,"preshared-key":pair.presharedKey!,
      "client-address":"10.44.0.27/32","client-dns":"10.44.0.1","client-keepalive":"25s","client-endpoint":"qa.example.test"};
    const read=vi.spyOn(MockRouterOsClient.prototype,"readPeerClient")
      .mockRejectedValueOnce(new Error(pair.privateKey)).mockResolvedValueOnce([{...row,"public-key":pairs[0].publicKey}])
      .mockResolvedValueOnce([row]);
    const failed=await post(ids[2],{source:"router"});
    expect(failed.status).toBe(409);
    expect(await failed.text()).not.toContain(pair.privateKey);
    expect((await post(ids[2],{source:"router"})).status).toBe(409);
    expect((await post(ids[2],{source:"router"})).status).toBe(200);
    expect(read.mock.calls).toEqual([[pair.publicKey],[pair.publicKey],[pair.publicKey]]);
    expect(JSON.stringify(auth.audit.mock.calls)).not.toContain(pair.privateKey);
    expect((await getPeerConfig(ids[2])).config).toContain("PersistentKeepalive = 25");
    expect(await ros.getPeers()).toEqual(original);
  });
});
