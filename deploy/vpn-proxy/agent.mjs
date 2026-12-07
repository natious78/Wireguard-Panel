import {execFile, spawn} from "node:child_process";
import {once} from "node:events";
import {mkdtemp, rm, writeFile} from "node:fs/promises";
import {connect} from "node:net";
import {networkInterfaces, tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import {promisify} from "node:util";
import {boundEgress, configuredEgress, coreConfig, email, inbound, protocols, routing, validateGrants} from "./config.mjs";

const exec = promisify(execFile);
const panel = new URL("/api/vpn-agent", process.env.PANEL_URL);
if (panel.protocol !== "https:" && !(panel.protocol === "http:" && panel.hostname === "127.0.0.1"))
  throw Error("Use HTTPS or the shared RouterOS loopback address for PANEL_URL.");
const token = process.env.AGENT_TOKEN;
if (!/^[\w-]{43}$/.test(token ?? "")) throw Error("Set AGENT_TOKEN with a pairing token from VPN access.");
const nominated = configuredEgress(process.env.FAIR_EGRESS_IPS);
const dir = await mkdtemp(join(tmpdir(), "wg-proxy-"));
const config = join(dir, "config.json");
const api = "--server=127.0.0.1:10085";
let applied = new Map();
const pastOwners = new Map();
let child;
let stopping = false;
let lastContact = Date.now();
let lastProblem;
let stage;
let stageCode;
let reportProblem;
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
function shutdown() {
  stopping = true;
  child?.kill();
}

async function startCore() {
  stageCode = "core";
  stage = "Starting Xray. Check whether another companion is using the loopback ports.";
  await writeFile(config, JSON.stringify(coreConfig(nominated)), {mode:0o600});
  const core = spawn("xray", ["run","-c",config], {stdio:["ignore","ignore","inherit"]});
  child = core;
  const onStop = () => {
    if (child === core) {
      child = undefined;
      applied.clear();
      pastOwners.clear();
    }
  };
  core.once("error", onStop);
  core.once("exit", onStop);
  for (let attempt = 0; attempt < 50; attempt++) {
    if (stopping || child !== core) throw Error();
    const socket = connect(10085, "127.0.0.1");
    try {
      await once(socket, "connect");
      return;
    } catch {
      await delay(100);
    } finally {
      socket.destroy();
    }
  }
  await stopCore();
  throw Error();
}

async function stopCore() {
  if (!child) return;
  const exited = once(child, "exit");
  child.kill();
  await exited;
}

async function sendConfig(command, body) {
  // Keep client credentials out of process arguments, files and logs.
  const request = exec("xray", ["api",command,api,"stdin:"], {timeout:10000});
  request.child.stdin.on("error", () => {});
  request.child.stdin.end(JSON.stringify(body));
  return (await request).stdout;
}

async function synchronize(grants) {
  const desired = new Map(grants.map(grant => [grant.id, grant]));
  const hasChanged = (a,b) => !b || a.protocol !== b.protocol || a.uuid !== b.uuid ||
    a.accountId !== b.accountId || a.egressIp !== b.egressIp;
  if (applied.size === desired.size && grants.every(g => !hasChanged(g, applied.get(g.id)))) return;

  // Xray's remove-user API leaves established streams alive. Drain before acknowledging
  // release of a subscriber's last use of an alias so the router can safely reuse it.
  const desiredAliases = new Set(grants.map(g => g.egressIp).filter(Boolean));
  const releasingAlias = [...applied.values()].some(g => g.egressIp && !desiredAliases.has(g.egressIp));
  if (releasingAlias || grants.some(g =>
    (g.egressIp && pastOwners.has(g.egressIp) && pastOwners.get(g.egressIp) !== g.accountId) ||
    (applied.has(g.id) && hasChanged(g, applied.get(g.id))))) {
    await stopCore();
    await startCore();
  }
  const core = child;
  try {
    const removing = [...applied.values()].filter(g => !desired.has(g.id));
    for (const protocol of protocols) {
      const emails = removing.filter(g => g.protocol === protocol).map(email);
      if (!emails.length) continue;
      stageCode = "credentials";
      stage = "Xray did not confirm credential removal.";
      const {stdout} = await exec("xray", ["api","rmu",api,"-tag="+protocol,...emails], {timeout:10000});
      if (!stdout.includes("Removed " + emails.length + " user(s)")) throw Error();
    }
    stageCode = "routing";
    stage = "Xray did not accept the subscriber routing rules.";
    await sendConfig("adrules", {routing:routing(grants)});
    for (const protocol of protocols) {
      const adding = grants.filter(g => g.protocol === protocol && !applied.has(g.id));
      if (!adding.length) continue;
      stageCode = "credentials";
      stage = "Xray did not confirm " + protocol.toUpperCase() + " credential creation.";
      const stdout = await sendConfig("adu", {inbounds:[inbound(protocol, adding)]});
      if (!stdout.includes("Added " + adding.length + " user(s) in total.")) throw Error();
    }
    if (!child || child !== core) throw Error();
    applied = desired;
    for (const grant of grants) if (grant.egressIp) pastOwners.set(grant.egressIp, grant.accountId);
  } catch (error) {
    await stopCore();
    throw error;
  }
}

function request(body) {
  return fetch(panel, {method:"POST", redirect:"error", signal:AbortSignal.timeout(8000),
    headers:{authorization:"Bearer "+token, "content-type":"application/json"}, body:JSON.stringify(body)});
}

async function poll() {
  const egressIps = boundEgress(nominated, networkInterfaces());
  if ([...applied.values()].some(g => g.egressIp && !egressIps.includes(g.egressIp))) await stopCore();
  if (!child) {
    try { await startCore(); }
    catch (error) {
      if (!stopping) {
        await stopCore();
        await request({applied:[], appliedEgress:{}, egressIps, problem:"core"}).catch(() => {});
      }
      throw error;
    }
  }
  stageCode = undefined;
  stage = "Could not reach the panel. Check PANEL_URL and the container network.";
  const acknowledged = [...applied.keys()];
  const appliedEgress = Object.fromEntries([...applied.values()].filter(g => g.egressIp).map(g => [g.id,g.egressIp]));
  const missingAliases = egressIps.length !== nominated.length;
  const problem = reportProblem ?? (missingAliases ? "configuration" : undefined);
  let response = await request({applied:acknowledged, appliedEgress, egressIps, problem});
  if (response.status === 400 && !nominated.length) response = await request(acknowledged);
  if (!response.ok) {
    stage = response.status === 401 ? "Panel rejected AGENT_TOKEN. Check proxy pairing." : "Panel returned HTTP " + response.status + ".";
    if (response.status === 401) await stopCore();
    throw Error();
  }
  stageCode = "configuration";
  stage = "Panel returned invalid credentials or an unavailable subscriber egress address.";
  const grants = validateGrants(await response.json(), egressIps);
  lastContact = Date.now();
  if (stopping) return;
  if (!child) throw Error();
  await synchronize(grants);
  reportProblem = undefined;
  if (missingAliases) {
    stage = "Some FAIR_EGRESS_IPS are missing from the secondary IPv4 addresses of the container interface.";
    if (stage !== lastProblem) console.warn(stage);
    lastProblem = stage;
    return;
  }
  if (lastProblem) console.info("Proxy synchronized.");
  lastProblem = undefined;
}

try {
  while (!stopping) {
    try { await poll(); }
    catch {
      if (stageCode) reportProblem = stageCode;
      if (!stopping && lastProblem !== stage) console.error(stage);
      lastProblem = stage;
    }
    if (Date.now() - lastContact > 300000) await stopCore();
    if (!stopping) await delay(5000);
  }
} finally {
  await stopCore();
  await rm(dir, {recursive:true, force:true});
}
