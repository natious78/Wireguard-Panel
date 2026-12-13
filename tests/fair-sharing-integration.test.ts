import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { query } from "@/lib/db";
import { encryptSecret } from "@/lib/security";
import { getFairEgressAssignments, getFairSharing, isPppBandwidthReady, reconcileFairSharing, updateFairSharing } from "@/server/fair-sharing";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { createPeer, deletePeer } from "@/server/peer-service";
import { createPool, deletePool } from "@/server/pool-service";
import { generateWireGuardKeys } from "@/server/wireguard";
import { editAccountPolicy } from "@/server/account-policy";
import { pollPppConnections } from "@/server/ppp-connections";

describe.skipIf(process.env.FAIR_INTEGRATION !== "true")("account sharing with PostgreSQL and RouterOS adapter", () => {
  let routerId:string;
  const [a,b,c] = [randomUUID(),randomUUID(),randomUUID()];
  const addresses = ["192.168.118.40","192.168.118.41"];
  const ros = new MockRouterOsClient();
  const cap = {uploadBps:null,downloadBps:null};
  const add = async (id:string, protocol:"vless"|"vmess"|"sstp") => {
    const grantId = randomUUID();
    const login = protocol + "-" + grantId.slice(0,12);
    await query(`INSERT INTO vpn_grants(id,request_id,router_id,name,protocol,profile,login,secret_encrypted,state)
      VALUES($1,$2,$3,$4,$5,'default-encryption',$6,$7,$8)`,
      [grantId,id,routerId,id,protocol,login,encryptSecret(randomUUID()),protocol==="sstp" ? "active":"pending"]);
    if (protocol==="sstp") await ros.createPppSecret({name:login,comment:"wg-control:access:"+grantId,service:"sstp",profile:"default-encryption",password:"test"});
  };
  beforeAll(async () => {
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,username_encrypted,password_encrypted,wireguard_port)
      VALUES($1,'192.0.2.230',8728,$2,$3,51820) RETURNING id`,["Fair test "+randomUUID(),encryptSecret("demo"),encryptSecret("demo")])).rows[0].id;
  });
  afterAll(async () => {
    if (!routerId) return;
    await query("DELETE FROM vpn_grants WHERE router_id=$1",[routerId]);
    await updateFairSharing(routerId,{...cap,enabled:false});
    await query("DELETE FROM routers WHERE id=$1",[routerId]);
  });
  it("enforces standalone and mixed account caps while unlimited fair sharing is off",async () => {
    const mixed=randomUUID(), single=randomUUID();
    await add(mixed,"vless"); await add(mixed,"vmess"); await add(mixed,"sstp"); await add(single,"vless");
    const ids=[mixed,single];
    const ppp=(await query("SELECT id FROM vpn_grants WHERE router_id=$1 AND request_id=$2 AND protocol='sstp'",[routerId,mixed])).rows[0].id;
    const advertised=["192.168.118.81","192.168.118.82"];
    await query("UPDATE vpn_account_policies SET bandwidth_mode='custom',upload_limit_bps=2000000,download_limit_bps=5000000 WHERE router_id=$1 AND account_id=ANY($2::uuid[])",[routerId,ids]);
    expect(await isPppBandwidthReady(routerId,mixed,ppp)).toBe(false);
    expect((await getFairEgressAssignments(routerId,ids,advertised,undefined,{})).get(mixed)).toBeNull();
    await reconcileFairSharing(routerId);
    expect(await getFairSharing(routerId)).toMatchObject({enabled:false,accountCount:0,lastError:null});
    expect(await isPppBandwidthReady(routerId,mixed,ppp)).toBe(true);
    expect(await isPppBandwidthReady(routerId,mixed,randomUUID())).toBe(false);
    const assignments=await getFairEgressAssignments(routerId,ids,advertised,undefined,{});
    expect(new Set(assignments.values())).toEqual(new Set(advertised));
    const fixed=(await ros.getSimpleQueues()).filter(q=>q.comment.includes(routerId));
    expect(fixed).toHaveLength(2);
    expect(fixed.find(q=>q.name==="wg-cap-"+mixed)).toMatchObject({target:[assignments.get(mixed)+"/32","wg-ppp-"+ppp].sort().join(","),maxLimit:"2000000/5000000"});
    expect(fixed.find(q=>q.name==="wg-cap-"+single)).toMatchObject({target:assignments.get(single)+"/32",maxLimit:"2000000/5000000"});
    const secret=(await ros.listPppSecrets()).find(s=>s.comment.endsWith(ppp))!;
    await ros.setPppSecretPolicy(secret[".id"],true,secret.comment+":policy");
    await reconcileFairSharing(routerId);
    expect(await isPppBandwidthReady(routerId,mixed,ppp)).toBe(true);
    expect((await ros.listPppSecrets()).find(s=>s.name===secret.name)?.disabled).toBe("true");
    const foreignId=await ros.createSimpleQueue({name:"operator-qa",comment:"operator",target:assignments.get(single)!+"/32",maxLimit:"1M/2M"});
    await reconcileFairSharing(routerId);
    expect((await getFairSharing(routerId)).lastError).toContain("operator-qa");
    expect((await getFairEgressAssignments(routerId,ids,advertised,undefined,{})).get(single)).toBeNull();
    expect((await ros.getSimpleQueues()).some(q=>q.id===foreignId)).toBe(true);
    await ros.deleteSimpleQueue(foreignId);
    await query("DELETE FROM vpn_grants WHERE router_id=$1 AND request_id=ANY($2::uuid[])",[routerId,ids]);
    await reconcileFairSharing(routerId);
    expect((await ros.getSimpleQueues()).filter(q=>q.comment.includes(routerId))).toEqual([]);
  });
  it("keeps a new WireGuard peer and its VLESS, VMess and PPP sessions under one editable ceiling",async () => {
    const id=randomUUID();
    const interfaceId=(await query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,listen_port,public_key,running,addresses)
      VALUES($1,'*A','wg-speed',51820,$2,true,ARRAY['10.145.73.1/29']) RETURNING id`,[routerId,generateWireGuardKeys().publicKey])).rows[0].id;
    const poolId=await createPool({routerId,interfaceId,name:"Speed QA",networkCidr:"10.145.73.0/29",gatewayIp:"10.145.73.1",startIp:"10.145.73.2",
      endIp:"10.145.73.6",dns:"1.1.1.1",clientAllowedIps:"0.0.0.0/0",mtu:1420,persistentKeepalive:25,enabled:true});
    const userId=(await query("INSERT INTO users(username,password_hash,role) VALUES($1,'test','super_admin') RETURNING id",[id])).rows[0].id;
    const base={quotaLimitBytes:null,quotaPeriod:null,expiresAt:null} as const;
    try {
      await add(id,"vless"); await add(id,"vmess"); await add(id,"sstp");
      await query("UPDATE vpn_account_policies SET bandwidth_mode='custom',upload_limit_bps=2000000,download_limit_bps=5000000 WHERE router_id=$1 AND account_id=$2",[routerId,id]);
      await getFairEgressAssignments(routerId,[id],["192.168.118.85"],undefined,{});
      await createPeer({requestId:id,name:"Speed QA",routerId,interfaceId,poolId,userId,assignmentMode:"automatic"});
      const capQueue=async()=>(await ros.getSimpleQueues()).filter(q=>q.comment.includes(routerId));
      expect(await capQueue()).toHaveLength(1);
      expect((await capQueue())[0]).toMatchObject({name:"wg-cap-"+id,maxLimit:"2000000/5000000"});
      const targets=(await capQueue())[0].target.split(",");
      expect(targets).toEqual(expect.arrayContaining(["10.145.73.2/32","192.168.118.85/32",expect.stringMatching(/^wg-ppp-/)]));
      expect(targets).toHaveLength(3);
      await editAccountPolicy(routerId,id,{...base,bandwidthMode:"custom",uploadLimitBps:"6000000",downloadLimitBps:"25000000"});
      expect((await capQueue())[0]?.maxLimit).toBe("6000000/25000000");
      expect(await capQueue()).toHaveLength(1);
      await editAccountPolicy(routerId,id,{...base,bandwidthMode:"unlimited",uploadLimitBps:null,downloadLimitBps:null});
      expect(await capQueue()).toHaveLength(0);
    } finally {
      if ((await query("SELECT 1 FROM peers WHERE id=$1",[id])).rowCount) await deletePeer(id);
      await query("DELETE FROM vpn_grants WHERE router_id=$1 AND request_id=$2",[routerId,id]);
      await reconcileFairSharing(routerId);
      await deletePool(poolId);
      await query("DELETE FROM users WHERE id=$1",[userId]);
    }
  });
  it("keeps a persistent, measured PPP interface for quota-only accounts without installing a rate cap",async()=>{
    const id=randomUUID(); await add(id,"sstp");
    const grant=(await query("SELECT id FROM vpn_grants WHERE router_id=$1 AND request_id=$2",[routerId,id])).rows[0].id;
    try {
      await query("UPDATE vpn_account_policies SET quota_limit_bytes=500,bandwidth_mode='unlimited' WHERE router_id=$1 AND account_id=$2",[routerId,id]);
      expect(await isPppBandwidthReady(routerId,id,grant)).toBe(false);
      await reconcileFairSharing(routerId);
      expect(await isPppBandwidthReady(routerId,id,grant)).toBe(true);
      expect((await ros.pppBindings("sstp")).some(row=>row.name==="wg-ppp-"+grant)).toBe(true);
      expect((await ros.getSimpleQueues()).some(row=>row.comment.includes(routerId))).toBe(false);
    } finally {
      await query("DELETE FROM vpn_grants WHERE router_id=$1 AND request_id=$2",[routerId,id]);
      await reconcileFairSharing(routerId);
    }
  });
  it("uses the router's default limit for a proxy-only subscriber",async()=>{
    const id=randomUUID(); await add(id,"vless");
    try {
      await query("UPDATE routers SET default_bandwidth_mode='custom',default_upload_bps=1000000,default_download_bps=7000000 WHERE id=$1",[routerId]);
      expect((await getFairEgressAssignments(routerId,[id],["192.168.118.99"],undefined,{})).get(id)).toBeNull();
      await reconcileFairSharing(routerId);
      expect((await ros.getSimpleQueues()).find(q=>q.name==="wg-cap-"+id)).toMatchObject({maxLimit:"1000000/7000000",target:"192.168.118.99/32"});
    } finally {
      await query("DELETE FROM vpn_grants WHERE router_id=$1 AND request_id=$2",[routerId,id]);
      await query("UPDATE routers SET default_bandwidth_mode='global',default_upload_bps=NULL,default_download_bps=NULL WHERE id=$1",[routerId]);
      await reconcileFairSharing(routerId);
    }
  });
  it("verifies the account class before activating credentials, honors leases, and cleans up on disable", async () => {
    await add(a,"vless"); await add(a,"vmess"); await add(a,"sstp"); await add(b,"vless"); await add(c,"vmess");
    expect(await updateFairSharing(routerId,{...cap,enabled:true})).toMatchObject({enabled:true,lastError:null});
    const assign=(ids:string[],ips=addresses) => getFairEgressAssignments(routerId,ids,ips,undefined,{});
    const first = await Promise.all([assign([a]),assign([b])]);
    expect(first.map((map,i) => map.get([a,b][i]))).toEqual([null,null]);
    await reconcileFairSharing(routerId);
    expect(await getFairSharing(routerId)).toMatchObject({enabled:true,accountCount:2,lastError:null});
    const live = await assign([a,b,c]);
    expect([live.get(a),live.get(b)].sort()).toEqual([...addresses].sort());
    expect(live.get(c)).toBeNull();
    const queues = (await ros.getSimpleQueues()).filter(q => q.comment.includes(routerId));
    expect(queues).toHaveLength(3);
    const accountA = queues.find(q=>q.comment.endsWith(a));
    expect(accountA?.target).toContain(live.get(a));
    expect(accountA?.target).toContain("wg-ppp-");
    expect(accountA?.maxLimit).toBe("0/0");
    const binding=async()=>(await ros.pppBindings("sstp")).find(row=>row.comment.includes(routerId));
    const original=await binding();
    expect(original).toBeDefined();
    for (const n of [1,0]) {
      await query(`UPDATE vpn_account_policies SET proxy_connections=$3,proxy_observed_at=now()
        WHERE router_id=$1 AND account_id=$2`,[routerId,a,n]);
      expect((await pollPppConnections(routerId)).failed).toBe(0);
      expect((await ros.listPppSecrets()).find(s=>s.name===original?.user)?.disabled).toBe(String(n===1));
      await reconcileFairSharing(routerId);
      expect(await binding()).toEqual(original);
      expect((await ros.getSimpleQueues()).find(q=>q.comment.endsWith(a))?.target).toBe(accountA?.target);
    }
    // A device which lost its alias cannot silently inherit another subscriber's address.
    expect((await assign([a],[])).get(a)).toBeNull();
    // The companion removed A; C must still wait for A's queue to be removed then its own queue verified.
    await query("DELETE FROM vpn_grants WHERE router_id=$1 AND request_id=$2",[routerId,a]);
    expect((await assign([c])).get(c)).toBeNull();
    await reconcileFairSharing(routerId);
    expect((await assign([c])).get(c)).toBeNull();
    await reconcileFairSharing(routerId);
    expect((await assign([c])).get(c)).toBe(live.get(a));
    expect(await updateFairSharing(routerId,{...cap,enabled:false})).toMatchObject({accountCount:0,lastError:null});
    expect((await ros.getSimpleQueues()).filter(q=>q.comment.includes(routerId))).toEqual([]);
    expect((await ros.pppBindings("sstp")).filter(q=>q.comment.includes(routerId))).toEqual([]);
  });
});
