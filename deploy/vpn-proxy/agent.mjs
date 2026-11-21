import {spawn, execFile} from "node:child_process";
import {connect} from "node:net";
import {once} from "node:events";
import {mkdtemp, writeFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {promisify} from "node:util";
import {setTimeout as delay} from "node:timers/promises";

const exec = promisify(execFile);
const panel = new URL("/api/vpn-agent", process.env.PANEL_URL);
if (panel.protocol !== "https:" && !(panel.protocol === "http:" && panel.hostname === "127.0.0.1"))
  throw Error("Use HTTPS or the shared RouterOS loopback address for PANEL_URL.");
const token = process.env.AGENT_TOKEN;
if (!/^[\w-]{43}$/.test(token ?? "")) throw Error("Set the pairing token from VPN access.");
const dir = await mkdtemp(join(tmpdir(), "wg-proxy-"));
const config = join(dir,"config.json");
const api = "127.0.0.1:10085";
const protocols = ["vless","vmess"];
const applied = new Map();
let child;
let stopping = false;
let lastContact = Date.now();
process.on("SIGTERM",shutdown);
process.on("SIGINT",shutdown);
function shutdown() {stopping=true;child?.kill();}
function inbound(protocol, users) {
  return {
    tag:protocol, listen:"127.0.0.1", port:protocol==="vless"?10086:10087, protocol,
    settings:{...(protocol==="vless"?{decryption:"none"}:{}),clients:users.map(g=>({id:g.uuid,email:g.id+"@wg.local"}))},
    streamSettings:{network:"ws",wsSettings:{path:"/vpn/"+protocol}}
  };
}
async function startCore() {
  const body = {log:{loglevel:"warning",access:"none"},api:{tag:"api",listen:api,services:["HandlerService"]},
    inbounds:protocols.map(p=>inbound(p,[])),outbounds:[{tag:"direct",protocol:"freedom",settings:{domainStrategy:"UseIP"}},{tag:"deny",protocol:"blackhole"}],
    routing:{domainStrategy:"IPOnDemand",rules:[{type:"field",ip:["geoip:private"],outboundTag:"deny"}]}};
  await writeFile(config,JSON.stringify(body),{mode:0o600});
  const core = spawn("xray",["run","-c",config],{stdio:["ignore","ignore","inherit"]});
  child=core;
  const onStop = () => {
    if (child === core) {
      child = undefined;
      applied.clear();
    }
  };
  core.once("error", onStop);
  core.once("exit", onStop);
  for (let attempt = 0; attempt < 50; attempt++) {
    if (stopping || child !== core) throw Error("Core stopped during startup.");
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
  throw Error("Core management listener did not start.");
}
async function stopCore(){
  if(child){const exited=once(child,"exit");child.kill();await exited;}
  applied.clear();
}
async function poll(){
  if(!child)await startCore();
  const response=await fetch(panel,{method:"POST",redirect:"error",signal:AbortSignal.timeout(8000),
    headers:{authorization:"Bearer "+token,"content-type":"application/json"},body:JSON.stringify([...applied.keys()])});
  if(!response.ok){if(response.status===401)await stopCore();throw Error("Panel HTTP "+response.status);}
  const grants=await response.json();
  const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
  if(!Array.isArray(grants)||grants.some(g=>!uuid.test(g.id)||!uuid.test(g.uuid)||!protocols.includes(g.protocol)))throw Error("Invalid grant response.");
  lastContact=Date.now();
  if(stopping)return;
  if(!child)throw Error("Core stopped during synchronization.");
  const desired=new Set(grants.map(g=>g.id));
  try{
    for(const [id,protocol] of applied){
      if(desired.has(id))continue;
      const {stdout}=await exec("xray",["api","rmu","--server="+api,"-tag="+protocol,id+"@wg.local"],{timeout:5000});
      if(!/Removed 1 user\(s\)/i.test(stdout))throw Error("Removal unconfirmed.");
      applied.delete(id);
    }
    for(const protocol of protocols){
      const adding=grants.filter(g=>g.protocol===protocol && !applied.has(g.id));
      if(!adding.length)continue;
      const addition = exec("xray", ["api", "adu", "--server=" + api, "stdin:"], {timeout:10000});
      // Supply credentials through the child pipe so the writable image never holds a subscriber UUID file.
      addition.child.stdin.on("error", () => {});
      addition.child.stdin.end(JSON.stringify({inbounds:[inbound(protocol, adding)]}));
      const {stdout} = await addition;
      if (!stdout.includes("Added " + adding.length + " user(s) in total.")) throw Error("Addition unconfirmed.");
      for (const grant of adding) applied.set(grant.id, protocol);
    }
  }catch(error){await stopCore();throw error;}
}
let failed=false;
try{
  while(!stopping){
    try{await poll();if(failed)console.info("Proxy synchronized.");failed=false;}
    catch{if(!failed)console.error("Proxy synchronization failed. Check the pairing token, panel URL and core logs.");failed=true;}
    if(Date.now()-lastContact>300000)await stopCore();
    if(!stopping)await delay(5000);
  }
}finally{await stopCore();await rm(dir,{recursive:true,force:true});}
