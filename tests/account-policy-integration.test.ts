import { randomUUID } from "node:crypto";
import { readFile,readdir } from "node:fs/promises";
import path from "node:path";
import { beforeAll,afterAll,describe,expect,it,vi } from "vitest";
import { pool,query,withTransaction } from "@/lib/db";
import { encryptSecret } from "@/lib/security";
import { accountPolicyInput,editAccountPolicy,getAccountPolicyState,recordAccountCounters,reserveAccountPolicy,resetAccountUsage,rollAccountPeriod } from "@/server/account-policy";
import { createPeer,setPeerEnabled } from "@/server/peer-service";
import { createPool } from "@/server/pool-service";
import { generateWireGuardKeys } from "@/server/wireguard";
import { MockRouterOsClient,setMockPeerTraffic } from "@/server/routeros/mock-client";
import { pollRouterTraffic } from "@/server/traffic-accounting";
import { reconcileWireguardPolicy } from "@/server/wireguard-policy";

const ordinary={quotaLimitBytes:null,quotaPeriod:null,bandwidthMode:"unlimited",downloadLimitBps:null,uploadLimitBps:null,expiresAt:null} as const;
const daily={...ordinary,quotaPeriod:"daily",quotaLimitBytes:"100"} as const;
it("rejects malformed, zero, overflowing or unpaired account limits",()=>{
  for (const n of ["-1","bad","0","9223372036854775808"]) expect(accountPolicyInput.safeParse({...daily,quotaLimitBytes:n}).success).toBe(false);
  expect(accountPolicyInput.safeParse({...ordinary,bandwidthMode:"custom",uploadLimitBps:"1"}).success).toBe(false);
});
describe.skipIf(process.env.QUOTA_INTEGRATION!=="true")("account policy on PostgreSQL",()=>{
  let routerId="",interfaceId="",poolId="",userId="";
  const ids:string[]=[];
  beforeAll(async()=>{
    routerId=(await query(`INSERT INTO routers(name,management_ip,api_port,api_type,use_tls,verify_tls,username_encrypted,password_encrypted)
      VALUES ($1,'192.0.2.77',8728,'native',false,false,$2,$2) RETURNING id`,[randomUUID(),encryptSecret("demo")])).rows[0].id;
    userId=(await query("INSERT INTO users(username,password_hash,role) VALUES($1,'test','super_admin') RETURNING id",[randomUUID()])).rows[0].id;
    interfaceId=(await query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,listen_port,mtu,public_key,running,addresses)
      VALUES($1,'*A','wg-account',51820,1420,$2,true,ARRAY['10.177.0.1/24']) RETURNING id`,[routerId,generateWireGuardKeys().publicKey])).rows[0].id;
    poolId=await createPool({routerId,interfaceId,name:"Account",networkCidr:"10.177.0.0/24",gatewayIp:"10.177.0.1",startIp:"10.177.0.2",
      endIp:"10.177.0.250",dns:"1.1.1.1",clientAllowedIps:"0.0.0.0/0",endpointHost:"qa.example.test",endpointPort:51820,
      mtu:1420,persistentKeepalive:25,enabled:true,userId});
  });
  afterAll(async()=>{
    for (const id of ids) await new MockRouterOsClient().deletePeer(id);
    await query("DELETE FROM vpn_grants WHERE router_id=$1",[routerId]);
    await query("DELETE FROM wireguard_pool_addresses WHERE router_id=$1",[routerId]);
    await query("DELETE FROM peers WHERE router_id=$1",[routerId]);
    await query("DELETE FROM routers WHERE id=$1",[routerId]);
    await query("DELETE FROM users WHERE id=$1",[userId]);
  });
  const grant=async(id:string,protocol:string)=>(await query(`INSERT INTO vpn_grants(router_id,request_id,protocol,
    profile,login,name,secret_encrypted) VALUES($1,$2,$3,'default',$2::uuid::text,$2::uuid::text,'test') RETURNING id`,
    [routerId,id,protocol])).rows[0].id as string;
  const state=(id:string)=>getAccountPolicyState(pool,routerId,id);
  it("migrates an existing mixed account once, preserving WG history, expiry, ownership, period and custom speed",async()=>{
    const client=await pool.connect();
    try {
      await client.query("BEGIN");
      const schema="wg_qa_"+randomUUID().replaceAll("-","");
      await client.query("CREATE SCHEMA "+schema);
      await client.query("SET LOCAL search_path TO "+schema+",public");
      const files=(await readdir("migrations")).filter(f=>/^00[1-8]_.*\.sql$/.test(f)).sort();
      for (const f of files) await client.query(await readFile(path.join("migrations",f),"utf8"));
      const router=(await client.query(`INSERT INTO routers(name,management_ip,api_port,api_type,username_encrypted,password_encrypted)
        VALUES('migration','192.0.2.7',8728,'native','test','test') RETURNING id`)).rows[0].id;
      const wg=(await client.query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,public_key,listen_port,mtu)
        VALUES($1,'*A','wg-test','test',51820,1420) RETURNING id`,[router])).rows[0].id;
      const id=(await client.query(`INSERT INTO peers(router_id,interface_id,name,allowed_address,public_key,disabled,disabled_reason,
        lifetime_rx_bytes,lifetime_tx_bytes,period_rx_bytes,period_tx_bytes,quota_limit_bytes,quota_period,quota_period_started_at,quota_period_ends_at,
        expires_at,bandwidth_mode,upload_limit_bps,download_limit_bps,last_counter_observed_at,last_statistics_poll_at)
        VALUES($1,$2,'test','10.0.0.2/32','pub',true,'manual',700,600,26,34,120,'monthly',now()-interval '1 day',now()+interval '29 days',
        now()+interval '2 days','custom',7000000,8000000,now(),now()) RETURNING id`,[router,wg])).rows[0].id;
      await client.query(`INSERT INTO vpn_grants(router_id,request_id,protocol,profile,login,name,secret_encrypted)
        VALUES($1,$2,'vmess','default','tester','mixed','test')`,[router,id]);
      await client.query(await readFile("migrations/009_account_policies.sql","utf8"));
      expect(await getAccountPolicyState(client,router,id)).toMatchObject({period_rx_bytes:"26",period_tx_bytes:"34",lifetime_rx_bytes:"700",
        lifetime_tx_bytes:"600",quota_period:"monthly",quota_limit_bytes:"120",bandwidth_mode:"custom",upload_limit_bps:"7000000",
        download_limit_bps:"8000000",unmeasured_protocols:["vmess"],blocked_reason:null});
      expect((await client.query("SELECT disabled_reason FROM peers WHERE id=$1",[id])).rows[0].disabled_reason).toBe("manual");
      await client.query(`INSERT INTO traffic_snapshots(peer_id,captured_at,rx_bytes,tx_bytes,
        lifetime_rx_bytes,lifetime_tx_bytes,delta_rx_bytes,delta_tx_bytes) VALUES
        ($1,'2024-06-02 23:40Z',500,400,500,400,5,4),
        ($1,'2024-06-02 23:55Z',550,450,550,450,3,2),
        ($1,'2024-06-03 00:01Z',575,470,575,470,7,6)`,[id]);
      await client.query(`UPDATE peers SET last_traffic_snapshot_at='2024-06-03 00:01Z',
        last_counter_observed_at='2024-06-03 00:02Z' WHERE id=$1`,[id]);
      await client.query(`INSERT INTO traffic_usage_aggregates(peer_id,bucket_type,bucket_start,rx_bytes,tx_bytes,sample_count)
        VALUES ($1,'month','2024-06-01 00:00Z',300,300,18), ($1,'day','2024-06-01 00:00Z',80,70,12),
        ($1,'day','2024-06-02 00:00Z',18,16,3), ($1,'hour','2024-06-02 22:00Z',10,10,1),
        ($1,'hour','2024-06-02 23:00Z',8,6,2)`,[id]);
      await client.query(await readFile("migrations/010_account_daily_usage.sql","utf8"));
      const history=await client.query(`SELECT usage_date::text,rx_bytes,tx_bytes,is_partial,is_legacy
        FROM vpn_account_daily_usage WHERE account_id=$1 AND sample_count>0 ORDER BY usage_date`,[id]);
      expect(history.rows).toEqual([
        {usage_date:"2024-06-01",rx_bytes:"80",tx_bytes:"70",is_partial:true,is_legacy:true},
        {usage_date:"2024-06-02",rx_bytes:"65",tx_bytes:"64",is_partial:true,is_legacy:true},
        {usage_date:"2024-06-03",rx_bytes:"150",tx_bytes:"150",is_partial:true,is_legacy:true},
      ]);
    } finally { await client.query("ROLLBACK");client.release(); }
  });
  const log=(id:string,grantId:string,rx:bigint,tx:bigint,at:Date,epoch="one")=>withTransaction(async db=>{
    await db.query("SELECT id FROM vpn_grants WHERE id=$1 FOR UPDATE",[grantId]);
    await recordAccountCounters(db,{routerId,accountId:id,grantId,streamId:epoch,rxBytes:rx,txBytes:tx,observedAt:at,countFirst:true});
    await db.query("UPDATE vpn_grants SET stats_updated_at=greatest(stats_updated_at,$2) WHERE id=$1",[grantId,at]);
  });
  it("counts UTC days across protocols, reconnects and quota resets, including measured zero and late samples",async()=>{
    const id=randomUUID();
    await reserveAccountPolicy(routerId,id,daily);
    const proxy=await grant(id,"vless"),ppp=await grant(id,"l2tp");
    const before=new Date("2024-03-01T03:29:59+03:30"),after=new Date(+before+1000);
    await Promise.all([log(id,proxy,9n,2n,before),log(id,ppp,1n,5n,before),log(id,proxy,9n,2n,before)]);
    await log(id,proxy,19n,6n,after);
    await log(id,proxy,90n,60n,before); // stale within a known stream
    await resetAccountUsage(routerId,id);
    await log(id,proxy,3n,2n,before,"delayed-epoch");
    await log(id,ppp,1n,5n,new Date(+after+86400000));
    await query("UPDATE vpn_grants SET stats_gap_at=$2 WHERE id=$1",[proxy,after]);
    await query("DELETE FROM vpn_grants WHERE id=$1",[proxy]);
    expect((await query(`SELECT usage_date::text,rx_bytes,tx_bytes,sample_count,is_partial
      FROM vpn_account_daily_usage WHERE router_id=$1 AND account_id=$2 ORDER BY usage_date`,[routerId,id])).rows).toEqual([
      {usage_date:"2024-02-29",rx_bytes:"13",tx_bytes:"9",sample_count:"3",is_partial:false},
      {usage_date:"2024-03-01",rx_bytes:"10",tx_bytes:"4",sample_count:"1",is_partial:true},
      {usage_date:"2024-03-02",rx_bytes:"0",tx_bytes:"0",sample_count:"1",is_partial:false},
    ]);
    expect(await state(id)).toMatchObject({period_rx_bytes:"0",period_tx_bytes:"0",lifetime_rx_bytes:"23",lifetime_tx_bytes:"13"});
  });
  it("charges interleaved protocols once, handles replay, reset, revoked grants and recurring rollover",async()=>{
    const id=randomUUID();await reserveAccountPolicy(routerId,id,daily);
    const a=await grant(id,"vless"),b=await grant(id,"sstp");
    const start=new Date();
    expect((await state(id)).unmeasured_protocols.sort()).toEqual(["sstp","vless"]);
    await Promise.all([log(id,a,30n,20n,start),log(id,b,20n,10n,start),log(id,a,30n,20n,start)]);
    await log(id,a,10n,15n,new Date(+start-10000));
    await log(id,a,50n,20n,start);
    expect(await state(id)).toMatchObject({period_rx_bytes:"70",period_tx_bytes:"30",blocked_reason:"quota",unmeasured_protocols:[],enforcement_pending:true});
    await query("UPDATE vpn_grants SET stats_gap_at=now() WHERE id=$1",[a]);
    await query("DELETE FROM vpn_grants WHERE id=$1",[a]);
    expect((await state(id)).partial_protocols).toEqual(["vless"]);
    expect((await state(id)).lifetime_rx_bytes).toBe("70");
    await resetAccountUsage(routerId,id);
    expect(await state(id)).toMatchObject({period_rx_bytes:"0",lifetime_tx_bytes:"30",blocked_reason:null});
    await log(id,b,27n,12n,new Date());
    await editAccountPolicy(routerId,id,{...daily,quotaLimitBytes:"200"});
    expect((await state(id)).period_rx_bytes).toBe("7");
    await query("UPDATE vpn_account_policies SET quota_period_ends_at=now()-interval '1 second' WHERE router_id=$1 AND account_id=$2",[routerId,id]);
    await withTransaction(db=>rollAccountPeriod(db,routerId,id));
    expect(await state(id)).toMatchObject({period_rx_bytes:"0",lifetime_rx_bytes:"77",period_tx_bytes:"0"});
    expect((await query("SELECT reason FROM vpn_account_period_history WHERE account_id=$1 ORDER BY id",[id])).rows.map(r=>r.reason)).toEqual(["manual","scheduled"]);
  });
  it("creates new WG credentials suspended on an existing exhausted account, restores only policy-owned disables, and records confirmed errors",async()=>{
    const id=randomUUID();await reserveAccountPolicy(routerId,id,daily);
    const g=await grant(id,"vmess");await log(id,g,100n,0n,new Date());
    await reserveAccountPolicy(routerId,id,ordinary);
    const make=vi.spyOn(MockRouterOsClient.prototype,"createPeer");
    try { await createPeer({requestId:id,routerId,interfaceId,poolId,userId,name:"Mixed account",assignmentMode:"automatic"}); }
    finally { const arg=make.mock.calls.at(-1)?.[0];make.mockRestore();expect(arg?.disabled).toBe(true); }
    const peer=(await query("SELECT remote_id,disabled_reason FROM peers WHERE id=$1",[id])).rows[0];ids.push(peer.remote_id);
    expect(peer.disabled_reason).toBe("quota");
    await expect(setPeerEnabled(id,true)).rejects.toThrow(/blocked/);
    await resetAccountUsage(routerId,id);
    expect((await new MockRouterOsClient().getPeers()).find(p=>p.id===peer.remote_id)?.disabled).toBe(false);
    setMockPeerTraffic(peer.remote_id,22n,12n);
    await pollRouterTraffic(routerId);
    expect(await state(id)).toMatchObject({lifetime_rx_bytes:"122",period_rx_bytes:"22",period_tx_bytes:"12"});
    expect((await query(`SELECT sum(rx_bytes)::text AS rx,sum(tx_bytes)::text AS tx
      FROM vpn_account_daily_usage WHERE router_id=$1 AND account_id=$2`,[routerId,id])).rows[0])
      .toEqual({rx:"122",tx:"12"});
    await setPeerEnabled(id,false);
    await editAccountPolicy(routerId,id,{...daily,expiresAt:new Date(Date.now()-10000).toISOString()});
    await editAccountPolicy(routerId,id,daily);
    expect((await query("SELECT disabled,disabled_reason FROM peers WHERE id=$1",[id])).rows[0]).toMatchObject({disabled:true,disabled_reason:"manual"});
    await setPeerEnabled(id,true);
    const outage=vi.spyOn(MockRouterOsClient.prototype,"getPeers").mockRejectedValue(new Error("sample router outage"));
    try {
      expect(await editAccountPolicy(routerId,id,{...daily,expiresAt:new Date(Date.now()-10000).toISOString()}))
        .toMatchObject({blocked_reason:"expired",enforcement_pending:true,enforcement_errors:["sample router outage"]});
    } finally { outage.mockRestore(); }
    await reconcileWireguardPolicy(routerId,id);
    expect((await state(id)).enforcement_errors).toEqual([]);
    expect((await query("SELECT disabled_reason FROM peers WHERE id=$1",[id])).rows[0].disabled_reason).toBe("expired");
  });
});
