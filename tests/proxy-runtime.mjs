// Run inside the companion image with its normal working directory and an isolated network.
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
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
const grants = ["vless", "vmess"].map(protocol => ({id:randomUUID(), uuid:randomUUID(), protocol}));
let desired = grants, acknowledged = null;
const server = createServer(async (req, res) => {
  if (req.url !== "/api/vpn-agent" || req.headers.authorization !== "Bearer " + token) {
    res.writeHead(401).end();
    return;
  }
  let body = "";
  for await (const chunk of req) body += chunk;
  acknowledged = JSON.parse(body);
  res.setHeader("content-type", "application/json");
  res.end(JSON.stringify(desired));
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const agent = spawn(process.execPath, ["agent.mjs"], {
  env: {...process.env, AGENT_TOKEN:token, PANEL_URL:"http://127.0.0.1:" + server.address().port},
  stdio:"inherit"
});
const done = once(agent, "exit");

// Optional data-plane check. Only connect to a fixture bound to an address on this container.
const originIp = process.env.VPN_TEST_ORIGIN_IP;
const marker = randomUUID();
let client, clientExit, origin, directory;
if (originIp) {
  assert.ok(Object.values(networkInterfaces()).flat().some(address => address.address === originIp));
  origin = createServer((_req, res) => res.setHeader("Connection", "close").end(marker));
  origin.listen(0, originIp);
  await once(origin, "listening");
  directory = await mkdtemp(join(tmpdir(), "wg-client-test-"));
  const path = join(directory, "client.json");
  const inbounds = grants.map((g, i) => ({
    tag:"test-"+g.protocol, protocol:"dokodemo-door", listen:"127.0.0.1", port:11100+i,
    settings:{address:originIp, port:origin.address().port, network:"tcp"}
  }));
  const outbounds = grants.map((g, i) => ({
    tag:g.protocol, protocol:g.protocol,
    settings:{vnext:[{address:"127.0.0.1",port:10086+i,users:[g.protocol==="vless"?{id:g.uuid,encryption:"none"}:{id:g.uuid,security:"auto",alterId:0}]}]},
    streamSettings:{network:"ws",wsSettings:{path:"/vpn/"+g.protocol}}
  }));
  const rules = grants.map(g=>({type:"field",inboundTag:["test-"+g.protocol],outboundTag:g.protocol}));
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
      assert.equal(data === marker, enabled, grant.protocol+" new client connection");
    }
  }
}
try {
  await check();
  console.log("Both protocols acknowledged and present in Xray.");
  desired = grants.slice(1);
  await check();
  console.log("VLESS revoked while VMess remains provisioned.");
  desired = [];
  await check();
  console.log("VMess revoked and both live inbounds empty.");
} finally {
  if (client) { client.kill(); await clientExit; }
  if (origin) origin.close();
  if (directory) await rm(directory,{recursive:true,force:true});
  agent.kill();
  await done;
  server.closeAllConnections();
  server.close();
}
