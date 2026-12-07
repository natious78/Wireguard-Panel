import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { query } from "@/lib/db";
import { encryptSecret } from "@/lib/security";
import { getFairEgressAssignments, getFairSharing, reconcileFairSharing, updateFairSharing } from "@/server/fair-sharing";
import { MockRouterOsClient } from "@/server/routeros/mock-client";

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
