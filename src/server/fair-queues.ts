import { isIPv4 } from "node:net";
import { advancedShapingConflicts, enabledFastTrackRules } from "./bandwidth-service";
import { queueTargetsIp, simpleQueueState } from "./bandwidth";
import type { CreateRemoteSimpleQueue, RemoteSimpleQueue, RouterOsClient } from "./routeros";

export const pcqPair = "pcq-upload-default/pcq-download-default";
const owner = "wg-control:fair:";
export type SubscriberTargets = { id: string; targets: string[]; interfaces?:string[] };
export type FairCapacity = {uploadBps: string | null; downloadBps: string | null};
export type QueueInventory = Record<string, string>;

const prefixFor = (routerId: string) => owner + routerId + ":";
function isEnabled(value: unknown) { return !["1", "true", "yes"].includes(String(value)); }
export function verifyQueueTypes(types: Record<string,string>[]) {
  for (const [name, classifier] of [["pcq-upload-default","src-address"], ["pcq-download-default","dst-address"]]) {
    const row = types.find(type => type.name === name);
    if (!row || row.kind !== "pcq" || row["pcq-classifier"] !== classifier || !/^0(?:bps)?$/.test(row["pcq-rate"] ?? "")
      || Number(row["pcq-" + classifier + "-mask"]) !== 32) {
      throw new Error(name + " must be PCQ with rate 0, classifier " + classifier + " and IPv4 mask 32.");
    }
  }
}

function normalizedTarget(target:string) {
  return isIPv4(target) ? target + "/32" : target;
}

export function fairQueuePlan(routerId:string, subscribers: SubscriberTargets[], capacity: FairCapacity): CreateRemoteSimpleQueue[] {
  const members = subscribers.map(account => ({id:account.id, targets:[...new Set(account.targets.map(normalizedTarget))].sort()}))
    .filter(account => account.targets.length).sort((a,b) => a.id.localeCompare(b.id));
  const targets = members.flatMap(account => account.targets);
  if (!targets.length) return [];
  if (new Set(targets).size !== targets.length) throw new Error("Two accounts claim the same fair-sharing target.");
  const name = "wg-fair-" + routerId;
  const maxLimit = [capacity.uploadBps ?? "0", capacity.downloadBps ?? "0"].join("/");
  const base = {queue:pcqPair, maxLimit, disabled:false, priority:"8/8"};
  const root = {...base, parent:"none", limitAt:"0/0", name, target:targets.sort().join(","), comment:prefixFor(routerId) + "root"};
  // One PCQ bucket per source or destination address is already one share per subscriber
  // if each has exactly one host address. Multiple addresses must instead share one HTB leaf.
  if (members.every(account => account.targets.length === 1 && isIPv4(account.targets[0].replace(/\/32$/, "")))) return [root];
  const count = BigInt(members.length);
  const guaranteed = (bps: string | null) => bps ? (BigInt(bps) / count).toString() : "0";
  const limitAt = [guaranteed(capacity.uploadBps), guaranteed(capacity.downloadBps)].join("/");
  return [root, ...members.map(account => ({
    ...base, parent:name, limitAt, target:account.targets.join(","), name:"wg-share-" + account.id,
    comment:prefixFor(routerId) + account.id
  }))];
}

function signature(q: CreateRemoteSimpleQueue | RemoteSimpleQueue) {
  const base = simpleQueueState({
    ...q, burstLimit:q.burstLimit ?? "0/0", burstTime:q.burstTime ?? "0s/0s",
    burstThreshold:q.burstThreshold ?? "0/0", disabled:q.disabled ?? false,
    target:q.target.split(/[;,]/).map(s => normalizedTarget(s.trim())).join(",")
  });
  const limitAt = simpleQueueState({...base, maxLimit:q.limitAt ?? "0/0"}).maxLimit;
  return JSON.stringify({...base, parent:q.parent || "none", queue:q.queue ?? "", limitAt, priority:q.priority ?? "8/8",
    packetMarks:"packetMarks" in q ? q.packetMarks ?? "" : ""});
}

export async function syncFairQueues(
  client:RouterOsClient, routerId:string, subscribers:SubscriberTargets[], capacity:FairCapacity, previous:QueueInventory[],
  journal: (baseline:QueueInventory, intended:QueueInventory) => Promise<void>
): Promise<QueueInventory> {
  const desired = fairQueuePlan(routerId,subscribers,capacity);
  const queues = await client.getSimpleQueues();
  const owned = queues.filter(q => q.comment.startsWith(prefixFor(routerId)));
  const foreign = queues.filter(q => !owned.includes(q));
  const ownedNames = new Set(owned.map(q => q.name));
  const current = new Map(owned.map(q => [q.comment,q]));
  if (current.size !== owned.length || foreign.some(q => q.parent && ownedNames.has(q.parent))) {
    throw new Error("A duplicate fair-sharing queue or a foreign child requires review in RouterOS.");
  }
  const wants = new Map(desired.map(q => [q.comment,q]));
  for (const queue of owned) {
    const wanted = wants.get(queue.comment);
    const matchesDesired = wanted && signature(queue) === signature(wanted);
    if (queue.dynamic || !matchesDesired && !previous.some(snapshot => snapshot[queue.comment] === signature(queue))) {
      throw new Error("Review externally changed fair-sharing queue " + queue.name + " before reconciliation.");
    }
  }
  if (desired.length) {
    const [types, filters, trees] = await Promise.all([client.getQueueTypes(),client.getFilterRules(),client.getQueueTrees()]);
    verifyQueueTypes(types);
    const mangle = trees.some(tree => isEnabled(tree.disabled)) ? await client.getMangleRules() : [];
    const subscriberInterfaces = new Set(subscribers.flatMap(account => account.interfaces ?? []));
    if (foreign.some(queue => !queue.disabled && queue.target.split(/[;,]/).some(s => subscriberInterfaces.has(s.trim())))) {
      throw new Error("An existing simple queue already shapes a subscriber interface.");
    }
    if (trees.some(tree => isEnabled(tree.disabled) && (subscriberInterfaces.has(tree.parent) ||
      (tree.parent === "global" && tree["packet-mark"] === "no-mark")))) {
      throw new Error("An existing queue tree already shapes subscriber traffic.");
    }
    for (const target of desired[0].target.split(",")) {
      const ip = target.replace(/\/32$/, "");
      if (isIPv4(ip) && advancedShapingConflicts(ip,trees,mangle).length) throw new Error("A queue tree already shapes " + target + ".");
      if (enabledFastTrackRules(filters, isIPv4(ip) ? ip : undefined).length) {
        throw new Error("An enabled FastTrack rule can bypass fair sharing for " + target + ". Exclude subscriber traffic on the router.");
      }
      const conflict = foreign.find(q => !q.disabled && (q.target.split(/[;,]/).some(s => s.trim() === target || s.trim() === "0.0.0.0/0") || (isIPv4(ip) && queueTargetsIp(q,ip))));
      if (conflict) throw new Error("Fair-sharing target " + target + " overlaps existing queue " + conflict.name + ".");
    }
    if (desired.some(d => foreign.some(q => q.name === d.name))) throw new Error("A fair-sharing queue name is already in use.");
  }

  const baseline = Object.fromEntries(owned.map(q => [q.comment,signature(q)]));
  const intended = Object.fromEntries(desired.map(q => [q.comment,signature(q)]));
  if (owned.length === desired.length && desired.every(q => !current.get(q.comment)?.invalid && baseline[q.comment] === intended[q.comment])) {
    return baseline;
  }
  // Durable intent lets a restart distinguish our partially applied batch from an external edit.
  await journal(baseline,intended);
  // Remove leaves first; a root with any unmanaged children was rejected above.
  for (const q of [...owned].sort((a,b) => Number(a.parent === "none" || !a.parent) - Number(b.parent === "none" || !b.parent))) {
    if (!wants.has(q.comment)) await client.deleteSimpleQueue(q.id);
  }
  for (const q of desired) {
    const remote = current.get(q.comment);
    if (!remote) await client.createSimpleQueue(q);
    else if (signature(remote) !== signature(q)) await client.updateSimpleQueue(remote.id,q);
  }
  const verified = (await client.getSimpleQueues()).filter(q => q.comment.startsWith(prefixFor(routerId)));
  if (verified.length !== desired.length || desired.some(d => !verified.some(q => !q.invalid && q.comment === d.comment && signature(q) === signature(d)))) {
    throw new Error("RouterOS did not confirm the requested fair-sharing queues.");
  }
  return Object.fromEntries(verified.map(q => [q.comment,signature(q)]));
}
