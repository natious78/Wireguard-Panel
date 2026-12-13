import {execFile, spawn} from "node:child_process";
import {once} from "node:events";
import {randomUUID} from "node:crypto";
import {homedir} from "node:os";
import {usageJournal, usageSnapshot} from "./usage.mjs";
import {mkdtemp, rm, writeFile} from "node:fs/promises";
import {connect} from "node:net";
import {networkInterfaces, tmpdir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import {promisify} from "node:util";
import {boundEgress, configuredEgress, coreConfig, inbound, protocols, routing, validateGrants} from "./config.mjs";
import {startGateway} from "./gateway.mjs";

const exec = promisify(execFile);
const panel = new URL("/api/vpn-agent", process.env.PANEL_URL);
if (panel.protocol !== "https:" && !(panel.protocol === "http:" && panel.hostname === "127.0.0.1"))
  throw Error("Use HTTPS or the shared RouterOS loopback address for PANEL_URL.");
const token = process.env.AGENT_TOKEN;
if (!/^[\w-]{43}$/.test(token ?? "")) throw Error("Set AGENT_TOKEN with a pairing token from VPN access.");
const nominated = configuredEgress(process.env.FAIR_EGRESS_IPS);
const dir = await mkdtemp(join(tmpdir(), "wg-proxy-"));
const config = join(dir, "config.json");
const journal = await usageJournal(process.env.VPN_STATS_FILE || join(homedir(),".wg-vpn-usage.json"));
const gateway = await startGateway(dir, checkAdmission);
const policyRequired = grant => grant.requiresPolicy || grant.connectionLimit != null;
let epoch;
const api = "--server=127.0.0.1:10085";
let applied = new Map();
const pastOwners = new Map();
let child;
let stopping = false;
let legacyPanel = false;
const shutdownSignal = new AbortController();
let lastContact = Date.now();
let lastProblem;
let stage;
let stageCode;
let reportProblem;
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
function shutdown() {
  stopping = true;
  shutdownSignal.abort();
}

async function startCore() {
  stageCode = "core";
  stage = "Starting Xray. Check whether another companion is using the loopback ports.";
  await writeFile(config, JSON.stringify(coreConfig(nominated, dir)), {mode:0o600});
  const core = spawn("xray", ["run","-c",config], {stdio:["ignore","ignore","inherit"]});
  child = core;
  epoch = randomUUID();
  const onStop = () => {
    if (child === core) {
      child = undefined;
      gateway.reset();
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

async function collectUsage() {
  if (!child || !applied.size) return;
  const core = child, currentEpoch = epoch, grants = [...applied.values()];
  const {stdout} = await exec("xray",["api","statsquery",api,"-pattern","user>>>"],{timeout:4000,maxBuffer:16*1024*1024});
  if (child !== core) throw Error("Xray stopped during statistics collection.");
  journal.append(usageSnapshot(stdout, grants, currentEpoch, new Date().toISOString()));
}

async function stopCore() {
  if (!child) return;
  try { await collectUsage(); }
  catch { console.warn("Final Xray statistics were unavailable. The most recent successful sample will be used."); }
  try {
    if (!child) return;
    const exited = once(child, "exit");
    child.kill();
    await exited;
  } finally { await journal.save(); }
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
  const removed = [...applied.keys()].some(id => !desired.has(id));
  if (!removed && applied.size === desired.size && grants.every(g => !hasChanged(g, applied.get(g.id)))) {
    gateway.apply(grants);
    applied = desired;
    return;
  }
  // RemoveUser leaves established TCP/UDP streams alive. Closing the core severs them
  // before the next ACK, including revocations on a shared or uncapped outbound.
  if (removed || grants.some(g =>
    (g.egressIp && pastOwners.has(g.egressIp) && pastOwners.get(g.egressIp) !== g.accountId) ||
    (applied.has(g.id) && hasChanged(g, applied.get(g.id))))) {
    await stopCore();
    await startCore();
  }
  const core = child;
  try {
    stageCode = "routing";
    stage = "Xray did not accept the subscriber routing rules.";
    await sendConfig("adrules", {routing:routing(grants)});
    for (const protocol of protocols) {
      const adding = grants.filter(g => g.protocol === protocol && !applied.has(g.id));
      if (!adding.length) continue;
      stageCode = "credentials";
      stage = "Xray did not confirm " + protocol.toUpperCase() + " credential creation.";
      const stdout = await sendConfig("adu", {inbounds:[inbound(protocol, dir, adding)]});
      if (!stdout.includes("Added " + adding.length + " user(s) in total.")) throw Error();
    }
    if (!child || child !== core) throw Error();
    gateway.apply(grants);
    applied = desired;
    for (const grant of grants) if (grant.egressIp) pastOwners.set(grant.egressIp, grant.accountId);
  } catch (error) {
    await stopCore();
    throw error;
  }
}

function request(body) {
  return fetch(panel, {method:"POST", redirect:"error", signal:AbortSignal.any([shutdownSignal.signal,AbortSignal.timeout(8000)]),
    headers:{authorization:"Bearer "+token, "content-type":"application/json"},
    body:JSON.stringify(Array.isArray(body) ? body : {...body, ...gateway.report()})});
}

async function checkAdmission(grantId, count, signal) {
  const response = await fetch(new URL("/api/vpn-agent/admit", panel), {
    method:"POST", redirect:"error", signal:AbortSignal.any([signal, shutdownSignal.signal, AbortSignal.timeout(5000)]),
    headers:{authorization:"Bearer "+token, "content-type":"application/json"},
    body:JSON.stringify({grantId,count})
  });
  await response.body?.cancel();
  return response.ok;
}

async function poll() {
  const allowed = [...applied.values()].filter(g => !g.expiresAt || Date.parse(g.expiresAt)>Date.now());
  if (allowed.length !== applied.size) await synchronize(allowed);
  const egressIps = boundEgress(nominated, networkInterfaces());
  if ([...applied.values()].some(g => g.egressIp && !egressIps.includes(g.egressIp))) await stopCore();
  if (!child) {
    try { await startCore(); }
    catch (error) {
      if (!stopping) {
        await stopCore();
        await request({applied:[], appliedEgress:{}, egressIps,statsVersion:1,usage:journal.batch(),moreUsage:journal.moreUsage,problem:"core"}).catch(() => {});
      }
      throw error;
    }
  }
  stageCode = "statistics";
  stage = "Could not read Xray traffic statistics.";
  try { await collectUsage(); }
  catch (error) {
    if ([...applied.values()].some(policyRequired)) await stopCore();
    await request({applied:[...applied.keys()],egressIps,statsVersion:0,usage:journal.batch(),moreUsage:journal.moreUsage,problem:"statistics"}).catch(()=>{});
    throw error;
  }
  stageCode = undefined;
  stage = "Could not reach the panel. Check PANEL_URL and the container network.";
  const acknowledged = [...applied.keys()];
  const appliedEgress = Object.fromEntries([...applied.values()].filter(g => g.egressIp).map(g => [g.id,g.egressIp]));
  const missingAliases = egressIps.length !== nominated.length;
  const problem = reportProblem ?? (missingAliases ? "configuration" : undefined);
  const batch = journal.batch();
  let response = await request({applied:acknowledged, appliedEgress, egressIps, problem,statsVersion:1,usage:batch,moreUsage:journal.moreUsage});
  // A new panel's 400 means it rejected this report. Never let a legacy fallback discard its telemetry.
  if (response.status === 400 && !nominated.length && (legacyPanel || (!acknowledged.length && !batch.length)))
    response = await request(acknowledged);
  if (!response.ok) {
    stage = response.status === 401 ? "Panel rejected AGENT_TOKEN. Check proxy pairing." : "Panel returned HTTP " + response.status + ".";
    if (response.status === 401) await stopCore();
    throw Error();
  }
  stageCode = "configuration";
  stage = "Panel returned invalid credentials or an unavailable subscriber egress address.";
  const grants = validateGrants(await response.json(), egressIps).filter(g => !g.expiresAt || Date.parse(g.expiresAt) > Date.now());
  legacyPanel = response.headers.get("X-VPN-Stats-Version") !== "1";
  if (!legacyPanel) await journal.acknowledge(batch);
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
      if (stageCode === "configuration" || [...applied.values()].some(policyRequired)) await stopCore();
      await journal.save();
      if (!stopping && lastProblem !== stage) console.error(stage);
      lastProblem = stage;
    }
    if (Date.now() - lastContact > 300000) await stopCore();
    const nextExpiry = [...applied.values()].reduce((end,g) => g.expiresAt ? Math.min(end,Date.parse(g.expiresAt)) : end,Infinity);
    if (!stopping) await delay(Math.max(0,Math.min(5000,nextExpiry-Date.now())),undefined,{signal:shutdownSignal.signal}).catch(()=>{});
  }
} finally {
  gateway.stop();
  await stopCore();
  await rm(dir, {recursive:true, force:true});
}
