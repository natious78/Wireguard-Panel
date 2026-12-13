import {createDecipheriv, createHash, createHmac} from "node:crypto";
import {crc32} from "node:zlib";

// Xray's VMess AEAD AuthID uses the first 16 bytes of a nested HMAC KDF.
// Derive once per credential. AES-ECB has independent blocks, so a no-padding
// decoder can process each complete 16-byte AuthID without a per-stream key setup.
function authDecoder(id) {
  const cmd = createHash("md5").update(Buffer.from(id,"hex")).update("c48619fe-8f02-49e0-b9e9-edf763e17e21").digest();
  const path = Buffer.from("AES Auth ID Encryption");
  const keyed = (pad, data) => {
    const key = Buffer.alloc(64, pad);
    for (let i=0; i<path.length; i++) key[i] ^= path[i];
    return createHmac("sha256", "VMess AEAD KDF").update(key).update(data).digest();
  };
  const secret = keyed(0x5c, keyed(0x36, cmd)).subarray(0,16);
  return createDecipheriv("aes-128-ecb", secret, null).setAutoPadding(false);
}

function vmessGrant(credentials, authId) {
  if (authId.length !== 16) return;
  const now = Math.floor(Date.now()/1000);
  for (const {grant, decoder} of credentials.values()) {
    const block = decoder.update(authId);
    if (block.readUInt32BE(0) !== 0 || Math.abs(block.readUInt32BE(4)-now)>120) continue;
    if (block.readUInt32BE(12) === crc32(block.subarray(0,12))) return grant;
  }
}

// Only pre-classify the exact bytes that Xray will receive. Xray retains full
// responsibility for validating credentials, AEAD payloads and replay checks.
export function accountConnections(checkAdmission) {
  let vless = new Map(), vmess = new Map();
  const active = new Map(); // account -> (protocol, canonical source address) -> slot

  function apply(grants) {
    const previous = vmess, limits = new Map();
    vless = new Map();
    vmess = new Map();
    for (const grant of grants) {
      const id = grant.uuid.replaceAll("-", "").toLowerCase();
      if (grant.protocol === "vless") vless.set(id, grant);
      else vmess.set(id, {grant, decoder:previous.get(id)?.decoder ?? authDecoder(id)});
      limits.set(grant.accountId, grant.connectionLimit ?? Infinity);
    }
    // Preserve the longest continuously connected addresses on a reduction.
    for (const [account, addresses] of active) {
      const keep = limits.get(account) ?? 0;
      let index = 0;
      for (const slot of addresses.values()) {
        if (index++ >= keep) for (const close of slot.sockets) close();
      }
    }
  }

  function admit(protocol, prefix, source, close) {
    const grant = protocol === "vless" && prefix.length === 17 && prefix[0] === 0
      ? vless.get(prefix.toString("hex", 1))
      : protocol === "vmess" ? vmessGrant(vmess, prefix) : undefined;
    if (!grant || (grant.expiresAt && Date.parse(grant.expiresAt)<=Date.now())) return;
    if (!grant.accountId) return {}; // legacy panel with no account identity
    const account = grant.accountId;
    const addresses = active.get(account) ?? new Map();
    const key = protocol + "/" + source;
    let slot = addresses.get(key);
    if (!slot) {
      if (addresses.size >= (grant.connectionLimit ?? Infinity)) return;
      // Reserve before yielding for mixed-service checks. Parallel streams for
      // the same protocol and address share one pending admission decision.
      slot = {sockets:new Set(), approved:!grant.checkAdmission};
      addresses.set(key, slot);
      active.set(account, addresses);
      if (grant.checkAdmission) {
        slot.controller = new AbortController();
        slot.admission = checkAdmission(grant.id, addresses.size, slot.controller.signal)
          .then(ok => slot.approved = ok === true).catch(() => false);
      }
    }
    slot.sockets.add(close);
    function release() {
      if (!slot.sockets.delete(close)) return;
      if (!slot.sockets.size) {
        slot.controller?.abort();
        addresses.delete(key);
      }
      if (!addresses.size) active.delete(account);
    }
    return {release, admission:slot.admission};
  }

  function report() {
    const connectedAccounts = {};
    for (const [account,addresses] of active) {
      let count = 0;
      for (const slot of addresses.values()) if (slot.approved) count++;
      if (count) connectedAccounts[account] = count;
    }
    return {connectionVersion:1, connectedAccounts};
  }

  return {apply, admit, report};
}
