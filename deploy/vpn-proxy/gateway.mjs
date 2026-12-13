import {createHash} from "node:crypto";
import {once} from "node:events";
import {createServer, request} from "node:http";
import {isIP} from "node:net";
import {accountConnections} from "./connections.mjs";
import {protocols} from "./config.mjs";

// These listeners are loopback-only. Caddy is the trusted final hop, and
// overwrites/appends the actual client address at the right of X-Forwarded-For.
export function clientAddress(value) {
  const ip = value?.split(",").at(-1).trim();
  if (!ip || ip.includes("%") || !isIP(ip)) return;
  if (isIP(ip) === 4) return ip;
  const normalized = new URL("http://[" + ip + "]/").hostname.slice(1,-1);
  const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(normalized);
  if (!mapped) return normalized;
  const [a,b] = mapped.slice(1).map(hex => parseInt(hex,16));
  return [a>>>8, a&255, b>>>8, b&255].join(".");
}

// Read only the first 16 or 17 protocol bytes from masked binary frames.
// A prefix can span TCP reads, WS messages and continuation frames. Reject
// ambiguous framing and WebSocket extensions that could alter those bytes.
export function firstBytes(data, length) {
  const prefix = Buffer.allocUnsafe(length);
  let offset = 0, written = 0, continuing = false;
  while (offset+2<=data.length) {
    const first = data[offset++], second = data[offset++];
    const fin = (first & 128) !== 0, op = first & 15, control = op === 9 || op === 10;
    let size = second & 127;
    if ((first & 112) || !(second & 128) || (control ? !fin || size>125 : op !== (continuing ? 0 : 2)))
      throw Error("Invalid WebSocket preface.");
    if (!control) continuing = !fin;
    if (size === 126) {
      if (offset+2>data.length) return;
      size = data.readUInt16BE(offset);
      offset += 2;
      if (size<126) throw Error("Noncanonical WebSocket length.");
    } else if (size === 127) {
      if (offset+8>data.length) return;
      size = data.readUInt32BE(offset+4);
      if (data.readUInt32BE(offset) !== 0 || size<65536) throw Error("Invalid WebSocket length.");
      offset += 8;
    }
    const mask = offset;
    offset += 4;
    if (offset+Math.min(size, length-written)>data.length) return;
    if (!control) {
      for (let i=0; i<size && written<length; i++) prefix[written++] = data[offset+i] ^ data[mask+(i&3)];
      if (written === length) return prefix;
    }
    offset += size;
  }
}

const maxPreface = 4096;
function upgrade(protocol, socketPath, accounts, pending, req, client, head) {
  const key = req.headers["sec-websocket-key"];
  const source = clientAddress(req.headers["x-forwarded-for"]);
  if (!source || pending.size>=256 || req.method !== "GET" || req.url !== "/vpn/"+protocol ||
      req.headers.upgrade?.toLowerCase() !== "websocket" || req.headers["sec-websocket-version"] !== "13" ||
      !/^[A-Za-z0-9+/]{22}==$/.test(key) || req.headers["sec-websocket-protocol"] !== undefined ||
      req.headers["transfer-encoding"] || Number(req.headers["content-length"] ?? 0) !== 0)
    return client.destroy();

  const accept = createHash("sha1").update(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
  let previous, upstream, backend, release, closed = false;
  const timeout = setTimeout(close, 8000);
  pending.add(close);
  function close() {
    if (closed) return;
    closed = true;
    clearTimeout(timeout);
    pending.delete(close);
    client.destroy();
    upstream?.destroy();
    backend?.destroy();
    release?.();
  }
  client.on("error", close).once("close", close).once("end", close);
  client.write("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n");
  client.on("data", receive);
  if (head.length) receive(head);

  async function receive(chunk) {
    const data = previous ? Buffer.concat([previous,chunk]) : chunk;
    let prefix;
    try { prefix = firstBytes(data.subarray(0,maxPreface), protocol==="vless" ? 17 : 16); }
    catch { return close(); }
    if (!prefix) {
      if (data.length>=maxPreface) return close();
      previous = data;
      return;
    }
    client.pause();
    client.off("data", receive);
    previous = undefined;
    const slot = accounts.admit(protocol, prefix, source, close);
    if (!slot) return close();
    release = slot.release;
    if (slot.admission && !(await slot.admission)) return close();
    if (closed) return;

    // Rebuild the upgrade request from scratch. In particular Xray must never
    // receive user-controlled early data through Sec-WebSocket-Protocol.
    upstream = request({socketPath, path:"/vpn/"+protocol, agent:false, headers:{
      Connection:"Upgrade", Upgrade:"websocket", "Sec-WebSocket-Version":"13", "Sec-WebSocket-Key":key
    }});
    upstream.on("error", close).once("response", close);
    upstream.once("upgrade", (response, socket, extra) => {
      if (closed) return socket.destroy();
      backend = socket;
      backend.on("error", close).once("close", close);
      if (response.statusCode !== 101 || response.headers["sec-websocket-accept"] !== accept) return close();
      clearTimeout(timeout);
      pending.delete(close);
      if (extra.length) client.write(extra);
      backend.write(data);
      client.pipe(backend).pipe(client);
    });
    upstream.end();
  }
}

export async function startGateway(directory, checkAdmission) {
  const accounts = accountConnections(checkAdmission);
  const pending = new Set(), servers = [];
  function reset() {
    accounts.apply([]);
    for (const close of pending) close();
  }
  function stop() {
    reset();
    for (const server of servers) {
      server.close();
      server.closeAllConnections();
    }
  }
  try {
    for (const protocol of protocols) {
      const server = createServer({headersTimeout:8000, maxHeaderSize:8192}, (_, res) => res.writeHead(404).end());
      const socketPath = directory + "/" + protocol + ".sock";
      server.on("upgrade", (req, client, head) => upgrade(protocol, socketPath, accounts, pending, req, client, head));
      servers.push(server);
      server.listen(protocol === "vless" ? 10086 : 10087, "127.0.0.1");
      await once(server, "listening");
    }
    return {apply:accounts.apply, report:accounts.report, reset, stop};
  } catch (error) {
    stop();
    throw error;
  }
}
