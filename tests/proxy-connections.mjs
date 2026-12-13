// Run with node --test tests/proxy-connections.mjs on Node 24+.
import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {test} from "node:test";
import {validateGrants} from "../deploy/vpn-proxy/config.mjs";
import {accountConnections} from "../deploy/vpn-proxy/connections.mjs";
import {clientAddress, firstBytes} from "../deploy/vpn-proxy/gateway.mjs";

const grant = {id:randomUUID(), uuid:randomUUID(), protocol:"vless", accountId:randomUUID(), connectionLimit:1};
const prefix = Buffer.from("00"+grant.uuid.replaceAll("-",""),"hex");
function frame(op, data, size=data.length) {
  const mask = Buffer.from([8,3,7,9]);
  const header = size < 126 ? [op,size | 128] : size < 65536 ? [op,254,size>>>8,size&255] : [op,255,0,0,0,0,0,1,0,0];
  return Buffer.concat([Buffer.from(header),mask,data.map((b,i)=>b^mask[i&3])]);
}

test("only the proxy-supplied final address is used and equivalent addresses share a slot", ()=>{
  assert.equal(clientAddress("192.0.2.1, ::ffff:c000:0202"),"192.0.2.2");
  assert.equal(clientAddress("2001:0DB8:0:0:0:0:0:1"),"2001:db8::1");
  for (const invalid of [undefined, "", "192.0.2.1, ", "203.0.113.1:8000", "fe80::1%1", "unknown"])
    assert.equal(clientAddress(invalid), undefined);
});

test("fragmented WS identities, ping payloads and multiple masked messages", ()=>{
  const chunks = [
    frame(2,prefix.subarray(0,3)), frame(137,Buffer.alloc(64,1)), frame(128,prefix.subarray(3,8)),
    frame(130,prefix.subarray(8))
  ];
  const wire = Buffer.concat(chunks);
  for (let n=0; n<wire.length; n++) assert.equal(firstBytes(wire.subarray(0,n),17),undefined);
  assert.deepEqual(firstBytes(wire,17), prefix);
  for (const size of [127,4096,65536]) assert.deepEqual(firstBytes(frame(130,prefix,size),17),prefix);
});

test("reject ambiguous identity prefaces", ()=>{
  for (const op of [0,1,129,136,9,194]) assert.throws(()=>firstBytes(frame(op,prefix),17));
  assert.throws(()=>firstBytes(Buffer.from([130,17]),17));
  assert.throws(()=>firstBytes(Buffer.from([130,254,0,17]),17));
  assert.throws(()=>firstBytes(Buffer.concat([frame(2,prefix.subarray(0,3)),frame(130,prefix)]),17));
});

test("a credential cannot map to two owners or two capacities", ()=>{
  assert.equal(validateGrants([grant],[])[0],grant);
  for (const connectionLimit of [1.5,-1,1001,"1"]) assert.throws(()=>validateGrants([{...grant,connectionLimit}],[]));
  assert.throws(()=>validateGrants([grant,{...grant,id:randomUUID(),accountId:randomUUID(),uuid:grant.uuid.toUpperCase()}],[]));
  assert.throws(()=>validateGrants([grant,{...grant,id:randomUUID(),protocol:"vmess",connectionLimit:2}],[]));
  assert.throws(()=>validateGrants([{...grant,accountId:null}],[]));
});

test("reserve before asynchronous admission and release pending duplicate sockets on revocation", async ()=>{
  const calls = [];
  const sessions = accountConnections(async (grantId, count, signal)=>{
    calls.push({grantId,count});
    return new Promise(resolve=>signal.addEventListener("abort",()=>resolve(false)));
  });
  sessions.apply([{...grant,checkAdmission:true}]);
  const a = sessions.admit("vless",prefix,"192.0.2.1",()=>a.release());
  const b = sessions.admit("vless",prefix,"192.0.2.1",()=>b.release());
  assert.equal(a.admission,b.admission);
  assert.equal(sessions.admit("vless",prefix,"192.0.2.2",()=>{}),undefined);
  assert.deepEqual(calls,[{grantId:grant.id,count:1}]);
  assert.deepEqual(sessions.report().connectedAccounts,{});
  a.release();
  sessions.apply([]);
  assert.equal(await b.admission,false);
  assert.deepEqual(sessions.report().connectedAccounts,{});
});

test("fail closed for invalid identities and absent approval", async ()=>{
  const sessions = accountConnections(async ()=>{throw Error("panel unavailable")});
  sessions.apply([{...grant,checkAdmission:true},{...grant,protocol:"vmess",id:randomUUID()}]);
  assert.equal(sessions.admit("vmess",Buffer.alloc(16),"192.0.2.1",()=>{}),undefined);
  assert.equal(sessions.admit("vless",Buffer.alloc(17),"192.0.2.1",()=>{}),undefined);
  const a = sessions.admit("vless",prefix,"192.0.2.1",()=>{});
  assert.equal(await a.admission,false);
  a.release();
  assert.deepEqual(sessions.report().connectedAccounts,{});
});
