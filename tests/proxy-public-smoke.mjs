// Pipe full, temporary VLESS and VMess share links (one per line) on stdin inside
// the companion image. Set VPN_TEST_PUBLIC_HOST to the expected TLS endpoint.
import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {get} from "node:https";
import {setTimeout as delay} from "node:timers/promises";

const expectedHost = process.env.VPN_TEST_PUBLIC_HOST;
if (!expectedHost) throw Error("Set VPN_TEST_PUBLIC_HOST to the panel's configured proxy hostname.");
const url = new URL(process.env.VPN_TEST_DOWNLOAD_URL || "https://speed.cloudflare.com/__down?bytes=65536");
const expectedSize = Number(process.env.VPN_TEST_DOWNLOAD_BYTES || 65536);
if (url.protocol !== "https:" || url.username || url.password || !Number.isSafeInteger(expectedSize) ||
    expectedSize < 1 || expectedSize > 1048576) throw Error("Invalid HTTPS download fixture.");

let input = "";
for await (const chunk of process.stdin) {
  input += chunk;
  if (input.length > 65536) throw Error("Input exceeds the expected size for temporary share links.");
}
const links = input.trim().split(/\s+/);
if (links.length < 1 || links.length > 6) throw Error("Provide one to six share links on stdin.");

function parseLink(text) {
  try {
    let protocol, host, port, id, path, sni, wsHost, user;
    if (text.startsWith("vless://")) {
      const link = new URL(text);
      protocol = "vless";
      id = link.username;
      host = link.hostname;
      port = Number(link.port);
      const query = link.searchParams;
      if (query.get("security") !== "tls" || query.get("type") !== "ws" || query.get("encryption") !== "none") throw Error();
      sni = query.get("sni");
      wsHost = query.get("host");
      path = query.get("path");
      user = {id, encryption:"none"};
    } else if (text.startsWith("vmess://")) {
      const link = JSON.parse(Buffer.from(text.slice(8), "base64").toString("utf8"));
      protocol = "vmess";
      host = link.add;
      port = Number(link.port);
      id = link.id;
      if (link.tls !== "tls" || link.net !== "ws" || Number(link.aid) !== 0) throw Error();
      sni = link.sni;
      wsHost = link.host;
      path = link.path;
      user = {id, security:link.scy, alterId:0};
    } else throw Error();
    if (host !== expectedHost || sni !== host || wsHost !== host || port !== 443 ||
        path !== "/vpn/" + protocol || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) throw Error();
    const tlsSettings = {serverName:sni};
    if (process.env.NODE_EXTRA_CA_CERTS) tlsSettings.certificates = [{usage:"verify", certificateFile:process.env.NODE_EXTRA_CA_CERTS}];
    return {
      protocol, settings:{vnext:[{address:host, port, users:[user]}]},
      streamSettings:{network:"ws", security:"tls", tlsSettings, wsSettings:{host:wsHost, path}}
    };
  } catch {
    throw Error("A supplied link does not match the panel's public TLS/WebSocket settings.");
  }
}

const outbounds = links.map((link, index) => ({...parseLink(link), tag:"grant-" + index}));
const inbounds = outbounds.map((_out, index) => ({
  tag:"probe-" + index, listen:"127.0.0.1", port:11300 + index, protocol:"dokodemo-door",
  settings:{address:url.hostname, port:Number(url.port || 443), network:"tcp"}
}));
const config = {
  log:{loglevel:"none"}, inbounds, outbounds,
  routing:{rules:inbounds.map(({tag}, i) => ({type:"field", inboundTag:[tag], outboundTag:outbounds[i].tag}))}
};

function download(port) {
  return new Promise((resolve, reject) => {
    const req = get({
      hostname:"127.0.0.1", port, servername:url.hostname, headers:{host:url.host, connection:"close"},
      path:url.pathname + url.search, agent:false, signal:AbortSignal.timeout(20000)
    }, res => {
      let size = 0;
      res.on("data", chunk => {
        size += chunk.length;
        if (size > expectedSize) req.destroy(Error("The response exceeded the expected fixture size."));
      });
      res.on("error", reject);
      res.on("end", () => {
        if (res.statusCode === 200 && size === expectedSize) resolve(size);
        else reject(Error("The download fixture returned an unexpected status or byte count."));
      });
    });
    req.on("error", reject);
  });
}

let client;
let exit;
try {
  client = spawn("xray", ["run","-format","json","-c","stdin:"], {
    stdio:["pipe","ignore","ignore"]
  });
  exit = once(client, "exit");
  client.stdin.end(JSON.stringify(config));
  const results = await Promise.allSettled(inbounds.map(async ({port}, i) => {
    for (let attempt = 0; attempt < 30; attempt++) {
      if (client.exitCode !== null) throw Error("Local Xray client stopped.");
      const started = Date.now();
      try {
        const bytes = await download(port);
        return `Grant ${i+1} ${outbounds[i].protocol.toUpperCase()} passed, ${bytes} bytes in ${Date.now()-started} ms.`;
      } catch (error) {
        if (error.code !== "ECONNREFUSED" || attempt === 29) throw error;
        await delay(100);
      }
    }
  }));
  for (const [i, result] of results.entries()) {
    if (result.status === "fulfilled") console.log(result.value);
    else console.error(`Grant ${i+1} ${outbounds[i].protocol.toUpperCase()} failed its end-to-end TLS download.`);
  }
  assert.ok(results.every(result => result.status === "fulfilled"), "One or more proxy downloads failed.");
} finally {
  if (client && client.exitCode === null && client.signalCode === null) client.kill();
  if (exit) await exit;
}
