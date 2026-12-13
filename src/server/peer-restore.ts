import { isIP } from "node:net";
import nacl from "tweetnacl";
import QRCode from "qrcode";
import { z } from "zod";
import { withTransaction } from "@/lib/db";
import { decryptSecret,encryptSecret,safeEqual } from "@/lib/security";
import { qrConfigHash } from "./qr-service";
import { clientForRouter,getRouter,type RouterRow } from "./router-repository";
import { parseRouterDurationSeconds } from "./routeros";
import { generateClientConfig } from "./wireguard";

export const restorePeerInput=z.discriminatedUnion("source",[
  z.object({source:z.literal("router")}).strict(),
  z.object({source:z.literal("config"),config:z.string().trim().min(1).max(16_384)}).strict(),
  z.object({source:z.literal("key"),privateKey:z.string().trim().length(44),
    presharedKey:z.string().trim().length(44).optional()}).strict(),
]);
type RestoreInput=z.infer<typeof restorePeerInput>;
type Peer={
  router_id:string; remote_id:string|null; origin:string; conflict_type:string|null; lifecycle_status:string;
  client_ip:string|null; public_key:string; interface_name:string; interface_key:string; allowed_address:string;
  private_key_encrypted:string|null; preshared_key_encrypted:string|null;
  endpoint_override:string|null; endpoint_port_override:number|null; listen_port:number;
  dns_server:string; client_allowed_ips:string; persistent_keepalive:number; mtu:number;
};
export class PeerRestoreError extends Error {}

function keyBytes(value:string) {
  const bytes=Buffer.from(value,"base64");
  if (bytes.length!==32 || bytes.toString("base64")!==value || !bytes.some(Boolean))
    throw new PeerRestoreError("Use a valid WireGuard key encoded as 32 bytes in Base64.");
  return bytes;
}

function numeric(value:string,min:number,max:number) {
  if (!/^\d+$/.test(value) || Number(value)<min || Number(value)>max)
    throw new PeerRestoreError("A port, prefix, MTU or keepalive value is invalid.");
  return Number(value);
}
function host(value:string) {
  if (isIP(value)) return value;
  if (!value || value.length>253 || value.split(".").some(part=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part)))
    throw new PeerRestoreError("Invalid endpoint or DNS host.");
  return value;
}
function endpoint(value:string) {
  const match=/^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(value);
  if (!match || (match[1] && isIP(match[1])!==6)) throw new PeerRestoreError("Use a WireGuard endpoint with a host and UDP port.");
  return {endpointHost:host(match[1]||match[2]),endpointPort:numeric(match[3],1,65535)};
}
function routes(value:string) {
  return value.split(",").map(token=>{
    const [ip,prefix,...rest]=token.trim().split("/");
    const version=isIP(ip);
    if (!version || rest.length || prefix===undefined) throw new PeerRestoreError("Invalid AllowedIPs in the client configuration.");
    return ip+"/"+numeric(prefix,0,version===4?32:128);
  }).join(", ");
}

// Only parse a single portable WireGuard tunnel. Never execute hooks or
// silently choose one of several keys, addresses or server peers.
function parseConf(text:string) {
  const fields:Record<string,string>=Object.create(null);
  const permitted={interface:["privatekey","address","dns","mtu","listenport"],
    peer:["publickey","presharedkey","allowedips","endpoint","persistentkeepalive"]};
  let section:"interface"|"peer"|undefined;
  for (const raw of text.split(/\r?\n/)) {
    const line=raw.split("#")[0].trim();
    if (!line) continue;
    if (!section && line.toLowerCase()==="[interface]") {section="interface";continue;}
    if (section==="interface" && line.toLowerCase()==="[peer]") {section="peer";continue;}
    const index=line.indexOf("=");
    const name=line.slice(0,index).trim().toLowerCase(),value=line.slice(index+1).trim();
    if (!section || index<1 || !permitted[section].includes(name) || !value || fields[name]!==undefined)
      throw new PeerRestoreError("Use a single WireGuard interface and peer without duplicate fields, hooks or unsupported options.");
    fields[name]=value;
  }
  if (!fields.privatekey || !fields.address || !fields.publickey || !fields.allowedips || !fields.endpoint)
    throw new PeerRestoreError("The original configuration must include PrivateKey, Address, PublicKey, AllowedIPs and Endpoint.");
  return fields;
}

async function readRouter(peer:Peer,router:RouterRow) {
  if (!router.enabled) throw new PeerRestoreError("This router is disabled. Use the original client configuration.");
  const client=clientForRouter(router);
  try {
    const rows=await client.readPeerClient(peer.public_key);
    const row=rows[0];
    if (rows.length!==1 || row["public-key"]!==peer.public_key || row.interface!==peer.interface_name
        || row[".id"]!==peer.remote_id || row["allowed-address"]!==peer.allowed_address)
      throw new PeerRestoreError("RouterOS and the stored peer disagree. Synchronize and review the peer first.");
    if (!row["private-key"] || /^(none|auto|\*+)$/i.test(row["private-key"]))
      throw new PeerRestoreError("RouterOS did not provide the client private key. Use the original client configuration or key.");
    return row;
  } catch (error) {
    if (error instanceof PeerRestoreError) throw error;
    throw new PeerRestoreError("RouterOS could not provide this peer’s configuration. Use the original file or key.");
  } finally { await client.close(); }
}

export async function restorePeerConfig(id:string,input:RestoreInput) {
  return withTransaction(async db=>{
    const peer=(await db.query<Peer>(`SELECT p.router_id,p.remote_id,p.origin,p.conflict_type,p.lifecycle_status,
      p.client_ip,p.public_key,p.allowed_address,p.private_key_encrypted,p.preshared_key_encrypted,
      p.endpoint_override,p.endpoint_port_override,p.dns_server,p.client_allowed_ips,p.persistent_keepalive,p.mtu,
      i.name interface_name,i.public_key interface_key,i.listen_port FROM peers p
      JOIN wireguard_interfaces i ON i.id=p.interface_id AND i.router_id=p.router_id
      WHERE p.id=$1 FOR UPDATE OF p FOR SHARE OF i`,[id])).rows[0];
    if (!peer || peer.origin!=="imported" || peer.private_key_encrypted)
      throw new PeerRestoreError("Only imported peers without a stored private key can be restored.");
    if (!peer.remote_id || peer.conflict_type || peer.lifecycle_status!=="active")
      throw new PeerRestoreError("Synchronize the router and resolve this peer’s changes before restoring it.");
    const ip=peer.client_ip?.replace(/\/32$/,"");
    if (!ip || isIP(ip)!==4 || !peer.allowed_address.split(",").some(s=>s.trim().replace(/\/32$/,"")===ip))
      throw new PeerRestoreError("The imported peer must have an assigned IPv4 host address.");
    keyBytes(peer.public_key);
    keyBytes(peer.interface_key);
    const router=await getRouter(peer.router_id,db);
    const conf=input.source==="config"?parseConf(input.config):undefined;
    const remote=input.source==="router"?await readRouter(peer,router):undefined;
    const privateKey=input.source==="key"?input.privateKey:conf?.privatekey??remote?.["private-key"]??"";
    const derived=Buffer.from(nacl.box.keyPair.fromSecretKey(keyBytes(privateKey)).publicKey).toString("base64");
    if (!safeEqual(derived,peer.public_key))
      throw new PeerRestoreError("This private key does not match the selected WireGuard peer.");
    if (conf && conf.publickey!==peer.interface_key)
      throw new PeerRestoreError("This configuration belongs to a different WireGuard server.");
    const address=conf?.address || remote?.["client-address"] || ip;
    const [clientIp,mask="32",...extra]=address.split("/");
    if (clientIp!==ip || extra.length) throw new PeerRestoreError("The client address does not match this peer.");
    const prefix=numeric(mask,1,32);
    const supplied=input.source==="key"?input.presharedKey:conf?.presharedkey??remote?.["preshared-key"];
    const stored=peer.preshared_key_encrypted?decryptSecret(peer.preshared_key_encrypted):null;
    const psk=supplied && supplied!=="none"?supplied:stored;
    if (psk) keyBytes(psk);
    if (stored && psk && !safeEqual(stored,psk)) throw new PeerRestoreError("The preshared key conflicts with the stored key.");
    const dnsValue=conf?conf.dns||"":remote?.["client-dns"]||peer.dns_server;
    const dns=dnsValue?dnsValue.split(",").map(v=>host(v.trim())).join(", "):"";
    const allowedIps=routes(conf?.allowedips || remote?.["client-allowed-address"] || peer.client_allowed_ips);
    const {endpointHost,endpointPort}=conf?endpoint(conf.endpoint):{
      endpointHost:host(remote?.["client-endpoint"]||peer.endpoint_override||router.endpoint_hostname||router.endpoint_ip||router.management_ip),
      endpointPort:peer.endpoint_port_override||router.wireguard_port||peer.listen_port,
    };
    const rawKeepalive=conf?conf.persistentkeepalive||"0":remote?.["client-keepalive"]||String(peer.persistent_keepalive);
    const seconds=rawKeepalive==="off"?0:/^\d+$/.test(rawKeepalive)?Number(rawKeepalive):parseRouterDurationSeconds(rawKeepalive);
    const keepalive=numeric(String(seconds),0,65535);
    const rawPort=conf?.listenport || remote?.["client-listen-port"];
    const listenPort=rawPort && rawPort!=="0"?numeric(rawPort,1,65535):null;
    const mtu=conf?.mtu?numeric(conf.mtu,576,9000):peer.mtu;
    const config=generateClientConfig({privateKey,clientIp:ip+"/"+prefix,dns,serverPublicKey:peer.interface_key,presharedKey:psk,
      allowedIps,endpointHost,endpointPort,persistentKeepalive:keepalive,mtu,listenPort});
    try { QRCode.create(config,{errorCorrectionLevel:"M"}); }
    catch { throw new PeerRestoreError("This client configuration is too large for a mobile QR code."); }
    await db.query(`UPDATE peers SET private_key_encrypted=$2,preshared_key_encrypted=$3,client_address_prefix=$4,
      dns_server=$5,client_allowed_ips=$6,endpoint_override=$7,endpoint_port_override=$8,
      client_keepalive=$9,client_listen_port=$10,mtu=$11,
      qr_config_hash=$12,qr_png_encrypted=NULL,qr_svg_encrypted=NULL,qr_generated_at=now(),updated_at=now() WHERE id=$1`,
      [id,encryptSecret(privateKey),psk?encryptSecret(psk):null,prefix,dns,allowedIps,endpointHost,endpointPort,
        keepalive,listenPort,mtu,qrConfigHash(config)]);
    return {id,routerId:peer.router_id};
  });
}
