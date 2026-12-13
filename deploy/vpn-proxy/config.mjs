import {isIPv4} from "node:net";

const maxEgressAddresses = 1024;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
export const protocols = ["vless", "vmess"];
export const email = grant => grant.id + "@wg.local";

function ipv4Number(address) {
  if (!isIPv4(address)) throw Error("FAIR_EGRESS_IPS must contain IPv4 addresses or inclusive IPv4 ranges.");
  return address.split(".").reduce((number, octet) => number * 256 + Number(octet), 0);
}

export function configuredEgress(value = "") {
  const result = new Set();
  if (!value.trim()) return [];
  for (const entry of value.split(",")) {
    const [first, last = first, ...extra] = entry.trim().split("-");
    const start = ipv4Number(first);
    const end = ipv4Number(last);
    if (extra.length || start > end || end - start >= maxEgressAddresses)
      throw Error("Invalid FAIR_EGRESS_IPS range.");
    for (let ip = start; ip <= end; ip++) {
      result.add([ip >>> 24, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255].join("."));
    }
    if (result.size > maxEgressAddresses) throw Error("Too many FAIR_EGRESS_IPS addresses.");
  }
  return [...result];
}

export function boundEgress(configured, interfaces) {
  const secondary = new Set();
  for (const entries of Object.values(interfaces)) {
    const external = entries.filter(entry => entry.family === "IPv4" && !entry.internal);
    // On the RouterOS Linux veth the first address is its primary management address.
    for (const entry of external.slice(1)) secondary.add(entry.address);
  }
  return configured.filter(ip => secondary.has(ip));
}

export function validateGrants(grants, allowed) {
  if (!Array.isArray(grants)) throw Error("Invalid panel grant response.");
  const ids = new Set();
  const credentials = new Set();
  const limits = new Map();
  const owner = new Map();
  const address = new Map();
  for (const grant of grants) {
    if (!grant || typeof grant.id !== "string" || !uuid.test(grant.id) || typeof grant.uuid !== "string" ||
        !uuid.test(grant.uuid) || !protocols.includes(grant.protocol) || ids.has(grant.id))
      throw Error("Invalid or duplicated proxy grant.");
    ids.add(grant.id);
    const credential = grant.protocol + ":" + grant.uuid.toLowerCase();
    if (credentials.has(credential)) throw Error("Duplicated proxy credential.");
    credentials.add(credential);
    if ((grant.requiresPolicy != null && typeof grant.requiresPolicy !== "boolean") ||
        (grant.expiresAt != null && (!grant.requiresPolicy || !Number.isFinite(Date.parse(grant.expiresAt)))))
      throw Error("Invalid account policy.");
    if (grant.accountId != null && (typeof grant.accountId !== "string" || !uuid.test(grant.accountId)))
      throw Error("Invalid proxy account.");
    const limit = grant.connectionLimit ?? null;
    if (limit !== null && (!grant.accountId || !Number.isInteger(limit) || limit < 0 || limit > 1000))
      throw Error("Invalid account connection limit.");
    if (grant.checkAdmission != null && (typeof grant.checkAdmission !== "boolean" ||
        (grant.checkAdmission && limit === null))) throw Error("Invalid connection admission policy.");
    if (grant.egressIp != null && (!uuid.test(grant.accountId) || !allowed.includes(grant.egressIp)))
      throw Error("Panel assigned an unavailable subscriber egress address.");
    if (grant.accountId == null) continue;
    if (limits.has(grant.accountId) && limits.get(grant.accountId) !== limit)
      throw Error("Conflicting account connection limits.");
    limits.set(grant.accountId, limit);
    const ip = grant.egressIp ?? null;
    if ((address.has(grant.accountId) && address.get(grant.accountId) !== ip) ||
        (ip && owner.has(ip) && owner.get(ip) !== grant.accountId))
      throw Error("Conflicting subscriber egress assignments.");
    address.set(grant.accountId, ip);
    if (ip) owner.set(ip, grant.accountId);
  }
  return grants;
}

export function inbound(protocol, directory, grants = []) {
  return {
    tag:protocol, listen:directory + "/" + protocol + ".sock", protocol,
    settings:{
      ...(protocol === "vless" ? {decryption:"none"} : {}),
      clients:grants.map(grant => ({id:grant.uuid, email:email(grant)}))
    },
    streamSettings:{network:"ws", wsSettings:{path:"/vpn/" + protocol}}
  };
}

export function routing(grants) {
  const usersByOutbound = new Map();
  for (const grant of grants) {
    const outbound = grant.egressIp ? "subscriber-" + grant.egressIp : "direct";
    if (!usersByOutbound.has(outbound)) usersByOutbound.set(outbound, []);
    usersByOutbound.get(outbound).push(email(grant));
  }
  return {
    domainStrategy:"IPOnDemand",
    rules:[
      {type:"field", ip:["geoip:private"], outboundTag:"deny"},
      ...[...usersByOutbound].map(([outboundTag, user]) => ({type:"field", user, outboundTag}))
    ]
  };
}

export function coreConfig(egressIps, directory) {
  return {
    log:{loglevel:"warning", access:"none"},
    api:{tag:"api", listen:"127.0.0.1:10085", services:["HandlerService","RoutingService","StatsService"]},
    stats:{}, policy:{levels:{"0":{statsUserUplink:true,statsUserDownlink:true}}},
    inbounds:protocols.map(protocol => inbound(protocol, directory)),
    // Unclassified traffic must never silently acquire the shared management address.
    outbounds:[
      {tag:"deny", protocol:"blackhole"},
      {tag:"direct", protocol:"freedom", settings:{domainStrategy:"UseIP"}},
      ...egressIps.map(ip => ({
        tag:"subscriber-" + ip, protocol:"freedom", sendThrough:ip,
        settings:{domainStrategy:"ForceIPv4", finalRules:[{action:"block", ip:["::/0","geoip:private"]}]}
      }))
    ],
    routing:routing([])
  };
}
