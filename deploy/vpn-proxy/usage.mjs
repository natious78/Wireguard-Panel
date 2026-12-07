import {readFile, rename, writeFile} from "node:fs/promises";
import {email} from "./config.mjs";

// statsquery returns protobuf JSON. int64 values may be quoted; never coerce them through a JS float.
function bytes(value) {
  if (value === undefined) return "0";
  if (typeof value !== "string" && !Number.isSafeInteger(value)) throw Error("Invalid Xray byte counter.");
  const decimal = String(value);
  if (!/^\d{1,20}$/.test(decimal)) throw Error("Invalid Xray byte counter.");
  return decimal;
}

export function usageSnapshot(stdout, grants, epoch, observedAt) {
  const {stat=[]} = JSON.parse(stdout,(key,value,context) =>
    key === "value" && typeof value === "number" ? context.source : value);
  if (!Array.isArray(stat)) throw Error("Invalid Xray statistics.");
  const byEmail = new Map(grants.map(grant => [email(grant), {grantId:grant.id,epoch,observedAt,rxBytes:"0",txBytes:"0"}]));
  for (const item of stat) {
    const [,user,direction] = /^user>>>([^>]+)>>>traffic>>>(uplink|downlink)$/.exec(item.name) ?? [];
    const sample = byEmail.get(user);
    if (sample) sample[direction === "uplink" ? "rxBytes" : "txBytes"] = bytes(item.value);
  }
  return [...byEmail.values()];
}

export async function usageJournal(path) {
  const pending = new Map();
  function append(samples) {
    for (const sample of samples) pending.set(sample.epoch + ":" + sample.grantId,sample);
  }
  try {
    append(JSON.parse(await readFile(path,"utf8")));
  } catch (error) {
    if (error.code !== "ENOENT") throw Error("Unable to read the proxy usage journal.");
  }
  let onDisk = pending.size > 0;
  async function save() {
    if (!pending.size && !onDisk) return;
    await writeFile(path + ".tmp",JSON.stringify([...pending.values()]),{mode:0o600});
    await rename(path + ".tmp",path);
    onDisk = pending.size > 0;
  }
  return {append,save,batch:()=>[...pending.values()].slice(0,10000),get moreUsage() { return pending.size>10000; },async acknowledge(batch) {
    for (const sample of batch) {
      const key = sample.epoch + ":" + sample.grantId;
      if (pending.get(key) === sample) pending.delete(key);
    }
    if (onDisk) await save();
  }};
}
