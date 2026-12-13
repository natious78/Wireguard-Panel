// Run inside the companion image with its normal working directory and an isolated network.
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
import { createSocket } from "node:dgram";
import { createServer } from "node:http";
import { once } from "node:events";
import { randomBytes, randomUUID } from "node:crypto";
import { networkInterfaces, tmpdir } from "node:os";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

const exec = promisify(execFile);
const debug = !!process.env.VPN_TEST_DEBUG;
const token = randomBytes(32).toString("base64url");
const aliasIps = (process.env.VPN_TEST_ALIAS_IPS ?? "").split(",").filter(Boolean);
assert.ok(aliasIps.length === 0 || aliasIps.length === 2);
const accountA = randomUUID(), accountB = randomUUID();
const grants = ["vless", "vmess", "vless"].map((protocol,i) => ({
  id:randomUUID(), uuid:randomUUID(), protocol, accountId:i === 2 ? accountB : accountA,
  egressIp:aliasIps[i === 2 ? 1 : 0]
}));
let desired = grants, acknowledged = null, panelUnavailable = false;
let connected = {}, connectedGrants = {}, reports = 0, admissionCapacity = 0;
const admissions = [];
const samples = new Map();
const server = createServer(async (req, res) => {
  if (!["/api/vpn-agent","/api/vpn-agent/admit"].includes(req.url) || req.headers.authorization !== "Bearer " + token) {
    res.writeHead(401).end();
    return;
  }
  let body = "";
  for await (const chunk of req) body += chunk;
  const report = JSON.parse(body);
  if (req.url === "/api/vpn-agent/admit") {
    assert.deepEqual(Object.keys(report).sort(), ["count","grantId"]);
    assert.ok(grants.some(g=>g.id === report.grantId));
    admissions.push(report);
    await delay(350);
    res.writeHead(report.count <= admissionCapacity ? 204 : 409).end();
    return;
  }
  assert.equal(report.connectionVersion,1);
  connected = report.connectedAccounts;
  connectedGrants = report.connectedGrants;
  for (const [id,count] of Object.entries(connectedGrants)) {
    const grant = grants.find(g=>g.id === id);
    assert.ok(grant && report.applied.includes(id), "only applied grant IDs enter presence reports");
    assert.ok(Number.isInteger(count) && count>0 && count<=connected[grant.accountId]);
  }
  for (const [id,count] of Object.entries(connected)) {
    assert.ok([accountA,accountB].includes(id) && Number.isInteger(count) && count>0);
  }
  reports++;
  assert.deepEqual(report.egressIps, aliasIps, "verified local subscriber addresses");
  assert.deepEqual(report.appliedEgress, Object.fromEntries(grants.filter(g => g.egressIp && report.applied.includes(g.id)).map(g => [g.id, g.egressIp])));
  assert.equal(report.statsVersion,1);
  for (const sample of report.usage) {
    const key = sample.grantId + ":" + sample.epoch;
    assert.ok(grants.some(g=>g.id === sample.grantId));
    const previous = samples.get(key);
    if (previous) assert.ok(BigInt(sample.rxBytes)>=BigInt(previous.rxBytes) && BigInt(sample.txBytes)>=BigInt(previous.txBytes));
    samples.set(key, sample);
  }
  res.setHeader("X-VPN-Stats-Version","1");
  acknowledged = report.applied;
  if (panelUnavailable) { res.writeHead(503).end();return; }
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(desired));
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const agent = spawn(process.execPath, ["agent.mjs"], {
  env: {...process.env, AGENT_TOKEN:token, PANEL_URL:"http://127.0.0.1:" + server.address().port,
    FAIR_EGRESS_IPS:aliasIps.join(",")},
  stdio:"inherit"
});
const done = once(agent, "exit");

// Optional data-plane check. Only connect to a fixture bound to an address on this container.
const originIp = process.env.VPN_TEST_ORIGIN_IP;
const marker = randomUUID();
let client, clientExit, origin, udpOrigin, directory, caddy;
if (originIp) {
  assert.ok(Object.values(networkInterfaces()).flat().some(address => address.address === originIp));
  origin = createServer((req, res) => {
    res.setHeader("Connection", "close");
    const data = marker + ":" + req.socket.remoteAddress;
    if (req.url === "/usage") res.end(Buffer.alloc(16384,35));
    else if (req.url === "/hold") res.write(data);
    else res.end(data);
  });
  origin.listen(0, originIp);
  await once(origin, "listening");
  udpOrigin = createSocket("udp4");
  udpOrigin.on("message", (_, source) => udpOrigin.send(marker + ":" + source.address, source.port, source.address));
  udpOrigin.bind(origin.address().port, originIp);
  await once(udpOrigin, "listening");
  directory = await mkdtemp(join(tmpdir(), "wg-client-test-"));
  const path = join(directory, "client.json");
  if (process.env.VPN_TEST_CADDY) {
    const config = join(directory, "Caddyfile");
    await writeFile(config, [
      "{", "  admin off", "  auto_https off", "}", "http://127.0.0.1:12100 {",
      "  bind 127.0.0.1", "  reverse_proxy /vpn/vless 127.0.0.1:10086",
      "  reverse_proxy /vpn/vmess 127.0.0.1:10087", "}"
    ].join("\n"));
    caddy = spawn("caddy",["run","--config",config,"--adapter","caddyfile"],{stdio:debug ? "inherit" : "ignore"});
    await once(caddy, "spawn");
  }
  // The fourth client reuses account A's VLESS credential from another source.
  const clients = [...grants, grants[0]];
  const inbounds = clients.map((g, i) => ({
    tag:"test-"+i, protocol:"dokodemo-door", listen:"127.0.0.1", port:11100+i,
    settings:{address:process.env.VPN_TEST_ORIGIN_HOST || originIp, port:origin.address().port, network:"tcp,udp"}
  }));
  const outbounds = clients.map((g, i) => ({
    tag:"grant-"+i, protocol:g.protocol,
    sendThrough:i === 3 ? "127.0.0.2" : "127.0.0.1",
    settings:{vnext:[{address:"127.0.0.1",port:caddy ? 12100 : g.protocol === "vless" ? 10086 : 10087,users:[g.protocol==="vless"?{id:g.uuid,encryption:"none"}:{id:g.uuid,security:"auto",alterId:0}]}]},
    streamSettings:{network:"ws",wsSettings:{path:"/vpn/"+g.protocol,headers:{
      "X-Forwarded-For":caddy ? "192.0.2.5" : i === 3 ? "127.0.0.2" : "127.0.0.1"
    }}}
  }));
  const rules = clients.map((_,i)=>({type:"field",inboundTag:["test-"+i],outboundTag:"grant-"+i}));
  await writeFile(path,JSON.stringify({log:{loglevel:debug?"info":"none"},inbounds,outbounds,routing:{rules}}),{mode:0o600});
  client=spawn("xray",["run","-c",path],{stdio:debug?"inherit":"ignore"});
  clientExit=once(client,"exit");
}

async function check() {
  const expected = (panelUnavailable ? [] : desired.filter(g=>!g.expiresAt || Date.parse(g.expiresAt)>Date.now())).map(g=>g.id).sort();
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline && JSON.stringify(acknowledged?.slice().sort()) !== JSON.stringify(expected)) {
    await delay(200);
  }
  assert.deepEqual(acknowledged?.slice().sort(), expected, "agent acknowledgment");
  for (const grant of grants) {
    const {stdout} = await exec("xray", ["api","inbounduser","--server=127.0.0.1:10085","-tag="+grant.protocol]);
    const enabled = expected.includes(grant.id);
    assert.equal(stdout.includes(grant.id+"@wg.local"), enabled, grant.protocol+" live inbound membership");
    if (originIp) {
      const url = "http://127.0.0.1:" + (11100 + grants.indexOf(grant));
      const data = await fetch(url, {headers:{connection:"close"},signal:AbortSignal.timeout(3500)})
        .then(response => response.text()).catch(() => null);
      if (enabled) {
        const expectedSource = marker + ":" + (grant.egressIp ?? originIp);
        assert.equal(data, expectedSource, grant.protocol+" TCP origin and subscriber source IP");
        const socket = createSocket("udp4");
        try {
          const message = once(socket, "message", {signal:AbortSignal.timeout(5000)});
          socket.send(marker, 11100 + grants.indexOf(grant), "127.0.0.1");
          assert.equal((await message)[0].toString(), expectedSource, grant.protocol+" UDP origin and subscriber source IP");
        } finally { socket.close(); }
      } else assert.ok(!data?.startsWith(marker), grant.protocol+" revoked credential");
    }
  }
}

async function exerciseLimits() {
  async function waitFor(condition, message) {
    const deadline = Date.now()+15000;
    while (!condition() && Date.now()<deadline) await delay(100);
    assert.ok(condition(), message);
  }
  async function configure(connectionLimit, checkAdmission=false) {
    const previous = reports;
    desired = grants.map(g=>g.accountId === accountA ? {...g, connectionLimit, checkAdmission} : g);
    await waitFor(()=>reports>previous && acknowledged.length===grants.length, "policy acknowledged");
    // The response to that poll can update a limit without changing any grant IDs.
    await delay(250);
  }
  async function hold(index) {
    const controller = new AbortController();
    const response = await fetch("http://127.0.0.1:"+(11100+index)+"/hold", {
      headers:{connection:"close"}, signal:AbortSignal.any([controller.signal,AbortSignal.timeout(90000)])
    });
    const reader = response.body.getReader();
    const first = await reader.read();
    assert.ok(!first.done && Buffer.from(first.value).toString().startsWith(marker), "live proxied stream");
    const stream = {closed:false, stop:() => controller.abort()};
    reader.read().then(()=>stream.closed=true, ()=>stream.closed=true);
    return stream;
  }
  async function denied(index) {
    const result = await fetch("http://127.0.0.1:"+(11100+index), {
      headers:{connection:"close"}, signal:AbortSignal.timeout(3000)
    }).then(r=>r.text()).catch(()=>null);
    assert.ok(!result?.startsWith(marker), "over-limit client "+index+" reached the test origin");
  }
  await configure(2);
  const [first, duplicate] = await Promise.all([hold(0), hold(0)]);
  const vmess = await hold(1);
  const independent = await hold(2);
  await waitFor(()=>connected[accountA]===2 && connected[accountB]===1, "protocol/IP counts per account");
  assert.deepEqual(connectedGrants, Object.fromEntries(grants.map(g=>[g.id,1])), "one entry per live service");
  await denied(3);
  await configure(1);
  await waitFor(()=>vmess.closed && connected[accountA]===1, "newest slot closed on limit reduction");
  assert.deepEqual(connectedGrants,{[grants[0].id]:1,[grants[2].id]:1}, "VMess presence is removed independently");
  assert.ok(!first.closed && !duplicate.closed && !independent.closed);
  first.stop();
  await denied(1);
  duplicate.stop();
  await waitFor(()=>!connected[accountA], "slot freed only after both source streams closed");
  assert.deepEqual(connectedGrants,{[grants[2].id]:1}, "last VLESS socket removes its grant");
  const secondSource = await hold(3);
  await denied(0);
  await configure(0);
  await waitFor(()=>secondSource.closed, "zero capacity closes established streams");
  await denied(0);
  assert.ok(!independent.closed);
  independent.stop();
  assert.equal(admissions.length,0,"pure proxy account never needs per-source HTTP admission");
  console.log("Same-source grouping, protocol slots, source changes, live reductions, zero and account isolation verified.");

  admissionCapacity=1;
  await configure(2,true);
  const [a,b] = await Promise.all([hold(0),hold(0)]);
  assert.deepEqual(admissions,[{grantId:grants[0].id,count:1}], "pending duplicate streams share one decision");
  await denied(1);
  assert.ok(admissions.slice(1).length && admissions.slice(1).every(item=>item.grantId===grants[1].id && item.count===2));
  assert.ok(!a.closed && !b.closed);
  await waitFor(()=>connected[accountA]===1,"denied slots excluded from counts");
  assert.equal(connectedGrants[grants[0].id],1);
  assert.equal(connectedGrants[grants[1].id],undefined,"denied VMess is absent");
  admissionCapacity=2;
  const c = await hold(1);
  await waitFor(()=>connected[accountA]===2,"previously denied slot released");
  assert.deepEqual(connectedGrants,{[grants[0].id]:1,[grants[1].id]:1});
  desired = [];
  await waitFor(()=>a.closed && b.closed && c.closed && !connected[accountA], "revocation closes mixed sessions");
  assert.deepEqual(connectedGrants,{}, "revocation clears all grant presence");
  console.log("Mixed-service admission, denial, retry and revocation verified.");
}
try {
  await check();
  console.log("Both accounts provisioned. VLESS and VMess client connections verified.");
  if (origin) {
    for (let i=0;i<grants.length;i++) {
      const transfer = await fetch("http://127.0.0.1:"+(11100+i)+"/usage",{signal:AbortSignal.timeout(3500)});
      assert.equal((await transfer.arrayBuffer()).byteLength,16384);
    }
    const finish = Date.now()+15000;
    const measured = g=>[...samples.values()].some(s=>s.grantId===g.id && BigInt(s.rxBytes)>0n && BigInt(s.txBytes)>=16384n);
    while (!grants.every(measured) && Date.now()<finish) await delay(200);
    assert.ok(grants.every(measured),"Xray reports actual uploaded and downloaded bytes for each individual grant");
  }
  desired = grants.slice(1);
  await check();
  console.log("VLESS revoked while VMess remains provisioned.");
  let drained;
  if (origin) {
    const stream = await fetch("http://127.0.0.1:11101/hold", {signal:AbortSignal.timeout(20000)});
    const reader = stream.body.getReader();
    assert.ok(!(await reader.read()).done);
    drained = reader.read().then(result => result.done, () => true);
  }
  desired = [];
  await check();
  if (drained) assert.equal(await Promise.race([drained, delay(1000, false)]), true, "established stream closed before IP reuse");
  console.log("VMess revoked and both live inbounds empty.");
  desired = grants;
  await check();
  desired = [];
  await check();
  console.log("Bulk revocation confirmed for both accounts.");
  if (origin) await exerciseLimits();
  desired = [{...grants[0],requiresPolicy:true,expiresAt:new Date(Date.now()+18000).toISOString()}];
  await check();
  await delay(Math.max(0,Date.parse(desired[0].expiresAt)-Date.now()+100));
  await check();
  console.log("The companion independently rejected a past expiration even while the panel kept returning the grant.");
  desired = [{...grants[0],requiresPolicy:true}];
  await check(); panelUnavailable = true;
  // A full check consumes several seconds for rejected requests; the agent starts an empty core before each poll.
  const outageDeadline=Date.now()+20000;
  while (acknowledged.length && Date.now()<outageDeadline) await delay(250);
  assert.equal(acknowledged.length,0);
  const rejected = await fetch("http://127.0.0.1:11100", {signal:AbortSignal.timeout(3500)}).then(r=>r.text()).catch(()=>null);
  assert.ok(!rejected?.startsWith(marker),"metered account must fail closed when reporting fails");
  panelUnavailable = false; await check();
  console.log("A metered grant stopped on panel outage and recovered after contact resumed.");
} finally {
  if (client) { client.kill(); await clientExit; }
  if (caddy) caddy.kill();
  if (origin) origin.close();
  if (udpOrigin) udpOrigin.close();
  if (directory) await rm(directory,{recursive:true,force:true});
  agent.kill();
  await done;
  server.closeAllConnections();
  server.close();
}
