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
const token = randomBytes(32).toString("base64url");
const aliasIps = (process.env.VPN_TEST_ALIAS_IPS ?? "").split(",").filter(Boolean);
assert.ok(aliasIps.length === 0 || aliasIps.length === 2);
const accountA = randomUUID(), accountB = randomUUID();
const grants = ["vless", "vmess", "vless"].map((protocol,i) => ({
  id:randomUUID(), uuid:randomUUID(), protocol, accountId:i === 2 ? accountB : accountA,
  egressIp:aliasIps[i === 2 ? 1 : 0]
}));
let desired = grants, acknowledged = null;
const server = createServer(async (req, res) => {
  if (req.url !== "/api/vpn-agent" || req.headers.authorization !== "Bearer " + token) {
    res.writeHead(401).end();
    return;
  }
  let body = "";
  for await (const chunk of req) body += chunk;
  const report = JSON.parse(body);
  assert.deepEqual(report.egressIps, aliasIps, "verified local subscriber addresses");
  assert.deepEqual(report.appliedEgress, Object.fromEntries(grants.filter(g => g.egressIp && report.applied.includes(g.id)).map(g => [g.id, g.egressIp])));
  acknowledged = report.applied;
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
let client, clientExit, origin, udpOrigin, directory;
if (originIp) {
  assert.ok(Object.values(networkInterfaces()).flat().some(address => address.address === originIp));
  origin = createServer((req, res) => {
    res.setHeader("Connection", "close");
    const data = marker + ":" + req.socket.remoteAddress;
    if (req.url === "/hold") res.write(data);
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
  const inbounds = grants.map((g, i) => ({
    tag:"test-"+i, protocol:"dokodemo-door", listen:"127.0.0.1", port:11100+i,
    settings:{address:process.env.VPN_TEST_ORIGIN_HOST || originIp, port:origin.address().port, network:"tcp,udp"}
  }));
  const outbounds = grants.map((g, i) => ({
    tag:"grant-"+i, protocol:g.protocol,
    settings:{vnext:[{address:"127.0.0.1",port:g.protocol === "vless" ? 10086 : 10087,users:[g.protocol==="vless"?{id:g.uuid,encryption:"none"}:{id:g.uuid,security:"auto",alterId:0}]}]},
    streamSettings:{network:"ws",wsSettings:{path:"/vpn/"+g.protocol}}
  }));
  const rules = grants.map((_,i)=>({type:"field",inboundTag:["test-"+i],outboundTag:"grant-"+i}));
  await writeFile(path,JSON.stringify({log:{loglevel:"none"},inbounds,outbounds,routing:{rules}}),{mode:0o600});
  client=spawn("xray",["run","-c",path],{stdio:"ignore"});
  clientExit=once(client,"exit");
}

async function check() {
  const expected = desired.map(grant => grant.id).sort();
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
try {
  await check();
  console.log("Both accounts provisioned. VLESS and VMess client connections verified.");
  desired = grants.slice(1);
  await check();
  console.log("VLESS revoked while VMess remains provisioned.");
  let drained;
  if (origin && aliasIps.length) {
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
} finally {
  if (client) { client.kill(); await clientExit; }
  if (origin) origin.close();
  if (udpOrigin) udpOrigin.close();
  if (directory) await rm(directory,{recursive:true,force:true});
  agent.kill();
  await done;
  server.closeAllConnections();
  server.close();
}
