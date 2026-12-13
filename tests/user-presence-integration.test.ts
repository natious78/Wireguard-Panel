import { randomUUID } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { query } from "@/lib/db";
import type { AccessProtocol } from "@/lib/vpn-protocols";
import { getStatusThresholds } from "@/server/settings";
import { userPresence } from "@/server/user-presence";

type Router = {id:string; name:string; interfaceId:string};

describe.skipIf(process.env.VPN_INTEGRATION!=="true")("dashboard user presence on PostgreSQL",()=>{
  const routers=new Set<string>();
  async function router():Promise<Router> {
    const id=randomUUID(), name="Presence "+id;
    await query(`INSERT INTO routers(id,name,management_ip,api_port,username_encrypted,password_encrypted,stats_poll_status)
      VALUES($1,$2,'192.0.2.115',8728,'unused','unused','reachable')`,[id,name]);
    routers.add(id);
    const iface=await query(`INSERT INTO wireguard_interfaces(router_id,remote_id,name,listen_port,public_key,running)
      VALUES($1,'*A','office',51820,'unused',true) RETURNING id`,[id]);
    await query(`INSERT INTO vpn_agents(router_id,public_host,token_hash,connection_version,last_seen_at)
      VALUES($1,'example.test',$2,1,now())`,[id,randomUUID()]);
    return {id,name,interfaceId:iface.rows[0].id};
  }
  async function key(r:Router,name:string,parent:string|null=null) {
    const id=randomUUID();
    await query(`INSERT INTO peers(id,router_id,interface_id,name,parent_peer_id,public_key,allowed_address,
      last_statistics_poll_at,last_handshake_at,remote_disabled)
      VALUES($1,$2,$3,$4,$5,$6,'10.0.0.2/32',now(),now(),false)`,[id,r.id,r.interfaceId,name,parent,randomUUID()]);
    return id;
  }
  async function grant(r:Router,accountId:string,name:string,protocol:AccessProtocol,count:number|null,slot=1) {
    const id=randomUUID();
    await query(`INSERT INTO vpn_grants(id,router_id,request_id,name,protocol,login,device_slot,profile,secret_encrypted,
      state,active_connections,connections_observed_at)
      VALUES($1,$2,$3,$4,$5,$6,$7,'default-encryption','unused','active',$8,now())`,
      [id,r.id,accountId,name,protocol,randomUUID(),slot,count]);
    return id;
  }
  const snapshot=async()=>(await userPresence()).filter(row=>routers.has(row.routerId));
  afterEach(async()=>{
    const ids=[[...routers]];
    await query("DELETE FROM vpn_grants WHERE router_id=ANY($1::uuid[])",ids);
    await query("DELETE FROM peers WHERE router_id=ANY($1::uuid[]) AND parent_peer_id IS NOT NULL",ids);
    await query("DELETE FROM peers WHERE router_id=ANY($1::uuid[])",ids);
    await query("DELETE FROM routers WHERE id=ANY($1::uuid[])",ids);
    routers.clear();
  });

  it("counts one subscriber across keys and logins, showing only active protocols and separating namesakes by router",async()=>{
    const a=await router(),b=await router(),name="Office";
    const owner=await key(a,name),namesake=randomUUID();
    await query("UPDATE vpn_account_policies SET connection_limit=8 WHERE account_id=$1",[owner]);
    const second=await key(a,"Office tablet",owner);
    await grant(a,owner,name,"sstp",1);
    await grant(a,owner,name,"sstp",1,2);
    await grant(a,owner,name,"vless",2);
    await grant(a,owner,name,"vmess",0);
    await grant(a,owner,name,"l2tp",0);
    await grant(b,namesake,name,"ovpn",1);
    const rows=await snapshot();
    expect(rows).toHaveLength(2);
    expect(rows).toEqual(expect.arrayContaining([
      {id:owner,routerId:a.id,router:a.name,name,status:"online",partial:false,protocols:["sstp","vless","wireguard"]},
      {id:namesake,routerId:b.id,router:b.name,name,status:"online",partial:false,protocols:["ovpn"]},
    ]));
    await query("UPDATE peers SET last_handshake_at=NULL WHERE id=$1",[owner]);
    expect((await snapshot()).find(row=>row.id===owner)?.protocols).toContain("wireguard");
    await query("UPDATE peers SET disabled=true WHERE id=$1",[second]);
    expect((await snapshot()).find(row=>row.id===owner)?.protocols).toEqual(["sstp","vless"]);
  });

  it("keeps provisioned but idle services, never-connected keys and old handshakes offline",async()=>{
    const r=await router(),id=randomUUID(),old=await key(r,"Old"),never=await key(r,"Never");
    for (const protocol of ["sstp","ovpn","l2tp","vless","vmess"] as const) await grant(r,id,"Idle",protocol,0);
    const {onlineSeconds}=await getStatusThresholds();
    await query("UPDATE peers SET last_handshake_at=now()-make_interval(secs=>$2) WHERE id=$1",[old,onlineSeconds+1]);
    await query("UPDATE peers SET last_handshake_at=NULL WHERE id=$1",[never]);
    const rows=await snapshot();
    expect(rows).toHaveLength(3);
    for (const row of rows) expect(row).toMatchObject({status:"offline",partial:false,protocols:[]});
  });

  it("distinguishes disabled, expired and exhausted subscribers from uncertain or genuinely active WireGuard users",async()=>{
    const r=await router(),down=await router();
    const online=await key(r,"Live"),disabled=await key(r,"Disabled"),expired=await key(r,"Expired"),quota=await key(r,"Quota");
    const invalid=await key(r,"Invalid"),future=await key(r,"Future"),stale=await key(r,"Stale"),unreachable=await key(down,"Unreachable");
    await grant(r,expired,"Expired","vmess",1);
    await grant(r,quota,"Quota","l2tp",1);
    await query("UPDATE peers SET remote_disabled=true WHERE id=$1",[disabled]);
    await query("UPDATE vpn_account_policies SET expires_at=now()-interval '1 minute' WHERE account_id=$1",[expired]);
    await query("UPDATE vpn_account_policies SET quota_limit_bytes=500,period_rx_bytes=500 WHERE account_id=$1",[quota]);
    await query("UPDATE peers SET last_handshake_parse_valid=false WHERE id=$1",[invalid]);
    await query("UPDATE peers SET last_handshake_at=now()+interval '1 day' WHERE id=$1",[future]);
    await query("UPDATE peers SET last_statistics_poll_at=now()-interval '1 day' WHERE id=$1",[stale]);
    await query("UPDATE routers SET stats_poll_status='unreachable' WHERE id=$1",[down.id]);
    const rows=await snapshot();
    expect(rows.filter(row=>row.status==="online").map(row=>row.id)).toEqual([online]);
    for (const [id,status] of [[disabled,"disabled"],[expired,"expired"],[quota,"quota"],[invalid,"unknown"],
      [future,"unknown"],[stale,"unknown"],[unreachable,"unknown"]]) {
      expect(rows.find(row=>row.id===id)).toMatchObject({status,partial:false,protocols:[]});
    }
  });

  it("shows a synced WireGuard peer awaiting reconciliation only with a fresh, valid handshake",async()=>{
    const r=await router();
    const live=await key(r,"Live"),stale=await key(r,"Stale"),invalid=await key(r,"Invalid");
    const conflict=await key(r,"Conflict"),cleanup=await key(r,"Cleanup"),disabled=await key(r,"Disabled");
    await query(`UPDATE peers SET lifecycle_status='needs_reconciliation',sync_state='synced',
      remote_id=id::text,last_synced_at=now() WHERE router_id=$1`,[r.id]);
    await query("UPDATE peers SET last_statistics_poll_at=now()-interval '1 day' WHERE id=$1",[stale]);
    await query("UPDATE peers SET last_handshake_parse_valid=false WHERE id=$1",[invalid]);
    await query("UPDATE peers SET sync_state='conflict',conflict_type='modified_externally' WHERE id=$1",[conflict]);
    await query("UPDATE peers SET lifecycle_status='pending_cleanup' WHERE id=$1",[cleanup]);
    await query("UPDATE peers SET disabled=true WHERE id=$1",[disabled]);
    const rows=await snapshot();
    expect(rows.find(row=>row.id===live)).toMatchObject({status:"online",protocols:["wireguard"],partial:false});
    for (const id of [stale,invalid,conflict,cleanup]) {
      expect(rows.find(row=>row.id===id)).toMatchObject({status:"unknown",protocols:[],partial:false});
    }
    expect(rows.find(row=>row.id===disabled)).toMatchObject({status:"disabled",protocols:[],partial:false});
  });

  it("hides previous activity for pending, revoking, policy-blocked or unobserved logins",async()=>{
    const r=await router(),id=randomUUID();
    const login=await grant(r,id,"State transitions","ovpn",1);
    await query("UPDATE vpn_grants SET state='pending' WHERE id=$1",[login]);
    expect(await snapshot()).toMatchObject([{id,status:"unknown",protocols:[]}]);
    await query("UPDATE vpn_grants SET state='revoking' WHERE id=$1",[login]);
    expect(await snapshot()).toMatchObject([{id,status:"disabled",protocols:[]}]);
    await query("UPDATE vpn_grants SET state='active',policy_blocked=true WHERE id=$1",[login]);
    expect(await snapshot()).toMatchObject([{id,status:"disabled",protocols:[]}]);
    await query("UPDATE vpn_grants SET policy_blocked=false,connections_observed_at=NULL WHERE id=$1",[login]);
    expect(await snapshot()).toMatchObject([{id,status:"unknown",protocols:[]}]);
  });

  it("shows a partial result for an active login when other protocols are stale, unconfirmed or unavailable",async()=>{
    const r=await router(),id=randomUUID();
    const live=await grant(r,id,"Mixed","l2tp",1);
    const old=await grant(r,id,"Mixed","sstp",1);
    await grant(r,id,"Mixed","vless",1);
    await grant(r,id,"Mixed","vmess",null);
    await query("UPDATE vpn_grants SET connections_observed_at=now()-interval '1 minute' WHERE id=$1",[old]);
    await query("UPDATE vpn_agents SET last_seen_at=now()-interval '1 minute' WHERE router_id=$1",[r.id]);
    expect(await snapshot()).toMatchObject([{id,status:"online",partial:true,protocols:["l2tp"]}]);
    await query("UPDATE vpn_grants SET active_connections=NULL WHERE id=$1",[live]);
    expect(await snapshot()).toMatchObject([{id,status:"unknown",partial:false,protocols:[]}]);
    await query("UPDATE vpn_agents SET last_seen_at=now(),last_problem='unavailable' WHERE router_id=$1",[r.id]);
    expect(await snapshot()).toMatchObject([{status:"unknown",protocols:[]}]);
    await query("UPDATE vpn_agents SET last_problem=NULL,connection_version=0 WHERE router_id=$1",[r.id]);
    expect(await snapshot()).toMatchObject([{status:"unknown",protocols:[]}]);
    await query("UPDATE vpn_agents SET connection_version=1 WHERE router_id=$1",[r.id]);
    expect(await snapshot()).toMatchObject([{id,status:"online",partial:true,protocols:["vless"]}]);
  });
});
