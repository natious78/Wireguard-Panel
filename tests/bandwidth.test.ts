import { describe, expect, it } from "vitest";
import { desiredSimpleQueue, queueMatchesDesired, queueTargetsIp, type EffectiveBandwidthPolicy } from "@/server/bandwidth";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { applyPeerBandwidthRemote, deleteOwnedPeerQueueRemote, enabledFastTrackRules } from "@/server/bandwidth-service";

const limited: EffectiveBandwidthPolicy = {
  source: "peer", sourceName: "Peer override", downloadBps: 20_000_000n, uploadBps: 5_000_000n,
  burstDownloadBps: null, burstUploadBps: null, burstThresholdDownloadBps: null,
  burstThresholdUploadBps: null, burstTimeSeconds: null,
};

describe("RouterOS Simple Queue mapping", () => {
  it("writes RouterOS max-limit in upload/download order", () => {
    const desired = desiredSimpleQueue({ id: "3a62fc9b-152e-4be2-a55a-cddae6d5934e", name: "Example Peer", clientIp: "10.20.30.5" }, limited);
    expect(desired?.maxLimit).toBe("5000000/20000000");
    expect(desired?.target).toBe("10.20.30.5/32");
  });

  it("normalizes RouterOS rate suffixes during verification", () => {
    const desired = desiredSimpleQueue({ id: "3a62fc9b-152e-4be2-a55a-cddae6d5934e", name: "Example Peer", clientIp: "10.20.30.5" }, limited)!;
    expect(queueMatchesDesired({ id: "*1", ...desired, maxLimit: "5M/20M", dynamic: false, invalid: false }, desired)).toBe(true);
  });

  it("detects a non-owned queue whose target subnet contains the peer", () => {
    expect(queueTargetsIp({ id: "*1", name: "existing", target: "10.20.30.0/24", maxLimit: "1M/1M", burstLimit: "0/0", burstThreshold: "0/0", burstTime: "0s/0s", disabled: false, comment: "manual", dynamic: false, invalid: false }, "10.20.30.5")).toBe(true);
  });

  it("preserves unrelated queues and PCC rules while enforcing a single peer limit", async () => {
    const client = new MockRouterOsClient();
    const peer = {id: "74d08232-88fb-4f8c-985a-21735adef45d", name: "QA", clientIp: "10.20.30.5"};
    const other = desiredSimpleQueue({...peer, id:"other", clientIp:"10.20.30.8"}, limited)!;
    const otherId = await client.createSimpleQueue(other);
    client.getMangleRules = async () => [{"action":"mark-routing","new-routing-mark":"wan1","src-address":"10.20.30.0/24"}];
    client.getFilterRules = async () => [{"action":"fasttrack-connection","src-address":"!10.20.30.5/32","dst-address":"!10.20.30.5/32"}];
    try {
      const result = await applyPeerBandwidthRemote(client,peer,limited);
      expect(result.remote?.target).toBe("10.20.30.5/32");
      const getQueues = client.getSimpleQueues.bind(client);
      client.getSimpleQueues = async () => (await getQueues()).map(q => q.id === otherId ? {...q, parent:result.remote!.name} : q);
      await expect(deleteOwnedPeerQueueRemote(client,peer.id,peer.clientIp)).rejects.toThrow(/ownership or target changed/i);
      client.getSimpleQueues = getQueues;
      await client.updateSimpleQueue(result.remote!.id,{target:"10.20.30.0/24"});
      await expect(applyPeerBandwidthRemote(client,peer,limited,{force:true})).rejects.toThrow(/target changed/);
      await expect(deleteOwnedPeerQueueRemote(client,peer.id,peer.clientIp)).rejects.toThrow(/target changed/);
      expect((await client.getSimpleQueues()).find(q=>q.id===otherId)).toMatchObject(other);
      await client.deleteSimpleQueue(result.remote!.id);
    } finally { await client.deleteSimpleQueue(otherId); }
  });

  it("detects enabled FastTrack rules that can bypass Simple Queues",()=>{
    expect(enabledFastTrackRules([{ ".id":"*F1",chain:"forward",action:"fasttrack-connection",disabled:"no" }])).toHaveLength(1);
    expect(enabledFastTrackRules([{ ".id":"*F2",chain:"forward",action:"fasttrack-connection",disabled:"yes" }])).toHaveLength(0);
  });
});
