import { randomUUID } from "node:crypto";
import { NextRequest } from "next/server";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { query } from "@/lib/db";
import { encryptSecret } from "@/lib/security";
import { editAccountPolicy,resetAccountUsage } from "@/server/account-policy";
import { POST } from "@/app/api/accounts/[id]/devices/route";
import { observePeerBandwidth } from "@/server/bandwidth-service";
import { enforceExpirations } from "@/server/expiration";
import { getFairSharing, updateFairSharing } from "@/server/fair-sharing";
import { createPeer, deletePeer, getPeerConfig, setPeerEnabled } from "@/server/peer-service";
import { createPool } from "@/server/pool-service";
import { MockRouterOsClient, setMockPeerTraffic } from "@/server/routeros/mock-client";
import { syncRouter } from "@/server/sync";
import { pollRouterTraffic } from "@/server/traffic-accounting";

const auth=vi.hoisted(()=>({user:vi.fn<()=>object>(),csrf:vi.fn(()=>true),audit:vi.fn(async()=>{})}));
vi.mock("@/lib/auth",()=>({requireUser:auth.user}));
vi.mock("@/lib/csrf",()=>({validateCsrf:auth.csrf}));
vi.mock("@/lib/audit",()=>({audit:auth.audit}));

describe.skipIf(process.env.QUOTA_INTEGRATION!=="true")("WireGuard devices on one account",()=>{
  const ros=new MockRouterOsClient();
  let routerId:string,interfaceId:string,userId:string,poolId:string;
  const add=(name:string,parentPeerId?:string,requestId:string=randomUUID())=>createPeer({
    name,routerId,interfaceId,poolId,userId,parentPeerId,requestId,assignmentMode:"automatic",
  });
  const devices=async(id:string)=>(await query(`SELECT id,remote_id,public_key,qr_config_hash,disabled_reason
    FROM peers WHERE coalesce(parent_peer_id,id)=$1 ORDER BY parent_peer_id NULLS FIRST`,[id])).rows;
  beforeAll(async()=>{
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,username_encrypted,password_encrypted,wireguard_port)
      VALUES($1,'192.0.2.52',8728,$2,$2,51820) RETURNING id`,[randomUUID(),encryptSecret("demo")])).rows[0].id;
    userId=(await query("INSERT INTO users(username,password_hash,role) VALUES($1,'test','super_admin') RETURNING id",[randomUUID()])).rows[0].id;
    await syncRouter(routerId);
    interfaceId=(await query("SELECT id FROM wireguard_interfaces WHERE router_id=$1 AND name='wg-demo'",[routerId])).rows[0].id;
    poolId=await createPool({routerId,interfaceId,name:"Devices",networkCidr:"10.44.0.0/24",gatewayIp:"10.44.0.1",
      startIp:"10.44.0.2",endIp:"10.44.0.254",dns:"1.1.1.1",clientAllowedIps:"0.0.0.0/0",endpointHost:"qa.example.test",
      endpointPort:51820,mtu:1420,persistentKeepalive:25,enabled:true,userId});
  });
  afterAll(async()=>{
    if (!routerId) return;
    for (const {remote_id:id} of (await query("SELECT remote_id FROM peers WHERE router_id=$1",[routerId])).rows)
      if (id) await ros.deletePeer(id).catch(()=>undefined);
    await query("DELETE FROM wireguard_pool_addresses WHERE router_id=$1",[routerId]);
    await query("DELETE FROM peers WHERE router_id=$1 AND parent_peer_id IS NOT NULL",[routerId]);
    await query("DELETE FROM peers WHERE router_id=$1",[routerId]);
    await query("DELETE FROM routers WHERE id=$1",[routerId]);
    await query("DELETE FROM users WHERE id=$1",[userId]);
  });
  it("only lets authorized admins provision a second key for the enabled, eligible owner",async()=>{
    const root=await add("Owner");
    const id=root.id;
    const input={protocol:"wireguard",routerId,poolId,name:"Second device",requestId:randomUUID()};
    const post=(accountId=id,overrides:object={})=>POST(new NextRequest("https://example.test/api/accounts/"+accountId+"/devices",{
      method:"POST",body:JSON.stringify({...input,...overrides}),headers:{"Content-Type":"application/json"}}),
      {params:Promise.resolve({id:accountId})});
    auth.user.mockReturnValue({user:{id:userId}}).mockReturnValueOnce({user:null,status:403,error:"Forbidden"});
    expect((await post()).status).toBe(403);
    expect(auth.user).toHaveBeenCalledWith("peer:create");
    auth.csrf.mockReturnValueOnce(false);
    expect((await post()).status).toBe(403);
    expect((await post(id,{poolId:"invalid"})).status).toBe(422);
    expect((await post(id,{routerId:randomUUID()})).status).toBe(404);
    expect((await post(id,{poolId:randomUUID()})).status).toBe(409);
    await query("UPDATE routers SET enabled=false WHERE id=$1",[routerId]);
    expect((await post()).status).toBe(404);
    await query("UPDATE routers SET enabled=true WHERE id=$1",[routerId]);
    await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[id]);
    expect((await post()).status).toBe(409);
    await query("UPDATE vpn_account_policies SET expires_at=NULL WHERE account_id=$1",[id]);
    const first=await post();
    expect(first.status).toBe(409);
    expect((await first.json()).error).toMatch(/device limit/);
    expect(await devices(id)).toHaveLength(1);
    const policy={quotaLimitBytes:null,quotaPeriod:null,bandwidthMode:"unlimited",downloadLimitBps:null,uploadLimitBps:null,
      expiresAt:null,connectionLimit:2} as const;
    await editAccountPolicy(routerId,id,policy);
    const created=await post();
    expect(created.status).toBe(200);
    const body=await created.json();
    expect(body.data.id).toBe(input.requestId);
    expect(body.data.clientIp).not.toBe(root.clientIp);
    expect(JSON.stringify(body)).not.toMatch(/key|secret/i);
    expect(await (await post()).json()).toEqual(body);
    expect((await post(id,{name:"Different device"})).status).toBe(409);
    expect((await post(id,{requestId:randomUUID()})).status).toBe(409);
    expect((await post(input.requestId,{requestId:randomUUID()})).status).toBe(404);
    const pair=await devices(id);
    expect(pair).toHaveLength(2);
    expect(pair[1].id).toBe(input.requestId);
    await expect(editAccountPolicy(routerId,id,{...policy,connectionLimit:1})).rejects.toThrow(/WireGuard/i);
    await expect(query(`INSERT INTO vpn_grants(router_id,request_id,name,protocol,profile,login,secret_encrypted)
      VALUES($1,$2,'test','vmess','default','test','test')`,[routerId,input.requestId])).rejects.toThrow(/primary/);
    expect((await getPeerConfig(input.requestId)).config).toContain("PresharedKey");
    await deletePeer(input.requestId);
    expect((await post()).status).toBe(409);
    await deletePeer(id);
  },15000);
  it("locks slots, preserves ownership on sync and charges all devices to one usage history and one fair share",async()=>{
    await updateFairSharing(routerId,{enabled:true,uploadBps:null,downloadBps:null});
    const root=await add("Primary");
    const id=root.id;
    await expect(add("Not allowed",id)).rejects.toThrow(/device limit/);
    await query("UPDATE vpn_account_policies SET connection_limit=2,quota_limit_bytes=100,quota_period='one_time' WHERE account_id=$1",[id]);
    const race=await Promise.allSettled([add("Laptop",id),add("Phone",id)]);
    expect(race.filter(item=>item.status==="fulfilled")).toHaveLength(1);
    expect(race.find(item=>item.status==="rejected")?.reason.message).toMatch(/device limit/);
    const extra=race.find(item=>item.status==="fulfilled")!.value;
    expect(extra.clientIp).not.toBe(root.clientIp);
    await syncRouter(routerId);
    const pair=await devices(id);
    expect(pair).toHaveLength(2);
    expect(new Set(pair.map(row=>row.public_key)).size).toBe(2);
    expect(pair[1].qr_config_hash).toBeTruthy();
    expect(pair[1].qr_config_hash).not.toBe(pair[0].qr_config_hash);
    expect((await getPeerConfig(extra.id)).config).toContain(extra.clientIp+"/32");
    expect((await query("SELECT id FROM vpn_accounts WHERE router_id=$1",[routerId])).rows).toEqual([{id}]);
    expect((await query("SELECT account_id FROM vpn_account_policies WHERE router_id=$1 AND account_id IN ($2,$3)",[routerId,id,extra.id])).rows).toEqual([{account_id:id}]);
    expect((await getFairSharing(routerId)).accountCount).toBe(1);
    expect((await ros.getSimpleQueues()).find(q=>q.name==="wg-share-"+id)?.target).toBe(root.clientIp+"/32,"+extra.clientIp+"/32");
    await expect(add("Nested",extra.id)).rejects.toThrow(/primary/);
    await expect(deletePeer(id)).rejects.toThrow(/additional WireGuard devices/);
    await expect(query("UPDATE vpn_account_policies SET connection_limit=1 WHERE account_id=$1",[id])).rejects.toThrow(/Revoke/);
    setMockPeerTraffic(pair[0].remote_id,10n,20n);
    setMockPeerTraffic(pair[1].remote_id,25n,5n);
    expect(await pollRouterTraffic(routerId)).toMatchObject({failed:0,observed:2,disabled:0});
    expect((await query("SELECT wireguard_connections FROM vpn_account_connections WHERE account_id=$1",[id])).rows[0].wireguard_connections).toBe(2);
    setMockPeerTraffic(pair[1].remote_id,45n,25n);
    expect(await pollRouterTraffic(routerId)).toMatchObject({failed:0,disabled:2});
    expect((await devices(id)).map(p=>p.disabled_reason)).toEqual(["quota","quota"]);
    await expect(setPeerEnabled(extra.id,true)).rejects.toThrow(/blocked/);
    await resetAccountUsage(routerId,id);
    expect((await ros.getPeers()).filter(p=>p.disabled)).toHaveLength(0);
    expect((await query("SELECT rx_bytes,tx_bytes FROM vpn_account_daily_usage WHERE account_id=$1",[id])).rows)
      .toEqual([{rx_bytes:"55",tx_bytes:"45"}]);
    await setPeerEnabled(extra.id,false);
    await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[id]);
    await enforceExpirations();
    expect((await devices(id)).map(p=>p.disabled_reason)).toEqual(["expired","manual"]);
    await query("UPDATE vpn_account_policies SET expires_at=NULL WHERE account_id=$1",[id]);
    await enforceExpirations();
    expect((await devices(id)).map(p=>p.disabled_reason)).toEqual([null,"manual"]);
    await deletePeer(extra.id);
    expect(await devices(id)).toHaveLength(1);
    await deletePeer(id);
  },15000);

  it("preinstalls a shared cap and releases only the failed or revoked device address",async()=>{
    await updateFairSharing(routerId,{enabled:false,uploadBps:null,downloadBps:null});
    const root=await add("Capped");
    const id=root.id;
    await query(`UPDATE vpn_account_policies SET connection_limit=2,bandwidth_mode='custom',
      upload_limit_bps=1000000,download_limit_bps=2000000 WHERE account_id=$1`,[id]);
    const create=vi.spyOn(MockRouterOsClient.prototype,"createPeer").mockRejectedValueOnce(new Error("Cannot create device"));
    try { await expect(add("Failed",id)).rejects.toThrow("Cannot create device"); }
    finally { create.mockRestore(); }
    expect(await devices(id)).toHaveLength(1);
    const requestId=randomUUID();
    const extra=await add("Tablet",id,requestId);
    expect(await add("Tablet",id,requestId)).toEqual(extra);
    await expect(add("Tablet",undefined,requestId)).rejects.toThrow(/existing provisioning/);
    const queues=async()=>(await ros.getSimpleQueues()).filter(q=>q.comment.includes(routerId));
    expect(await queues()).toHaveLength(1);
    expect((await queues())[0]).toMatchObject({name:"wg-cap-"+id,maxLimit:"1000000/2000000",target:root.clientIp+"/32,"+extra.clientIp+"/32"});
    expect((await observePeerBandwidth(extra.id)).state).toBe("synced");
    await deletePeer(extra.id);
    expect((await queues())[0].target).toBe(root.clientIp+"/32");
    await expect(add("Tablet",id,requestId)).rejects.toThrow(/revoked/);
    const replacement=await add("Replacement",id);
    expect(replacement.clientIp).toBe(extra.clientIp);
    await deletePeer(replacement.id);
    await deletePeer(id);
    expect(await queues()).toEqual([]);
  },15000);
});
