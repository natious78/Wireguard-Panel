import { describe, expect, it, vi } from "vitest";
import { fairQueuePlan, pcqPair, syncFairQueues, verifyQueueTypes, type QueueInventory } from "@/server/fair-queues";
import { MockRouterOsClient } from "@/server/routeros/mock-client";

const unlimited = {uploadBps:null,downloadBps:null};
const noJournal = async () => {};
describe("RouterOS subscriber fair sharing", () => {
  it("uses a single shared unthrottled PCQ for single-address accounts", () => {
    const plan = fairQueuePlan("r",[{id:"b",targets:["10.0.0.3/32"]},{id:"a",targets:["10.0.0.2"]}],unlimited);
    expect(plan).toHaveLength(1);
    expect(plan[0]).toMatchObject({queue:"pcq-upload-default/pcq-download-default", target:"10.0.0.2/32,10.0.0.3/32", maxLimit:"0/0"});
  });
  it("puts all protocols of a subscriber in one HTB leaf and lets each borrow the full configured link", () => {
    const plan = fairQueuePlan("r",[{id:"a",targets:["10.8.0.1","192.168.10.11","wg-ppp-one","192.168.10.11/32"]},
      {id:"b",targets:["192.168.10.12"]}],{uploadBps:"2000001",downloadBps:"6000000"});
    expect(plan).toHaveLength(3);
    expect(plan[1].target).toBe("10.8.0.1/32,192.168.10.11/32,wg-ppp-one");
    for (const leaf of plan.slice(1)) expect(leaf).toMatchObject({parent:plan[0].name,priority:"8/8",queue:pcqPair,limitAt:"1000000/3000000",maxLimit:"2000001/6000000"});
  });
  it("rejects duplicate account targets and modified factory classifiers",async () => {
    expect(() => fairQueuePlan("r",[{id:"a",targets:["10.0.0.2/32"]},{id:"b",targets:["10.0.0.2"]}],unlimited)).toThrow(/same/);
    const types = await new MockRouterOsClient().getQueueTypes();
    expect(() => verifyQueueTypes(types)).not.toThrow();
    expect(() => verifyQueueTypes(types.map(type => ({...type,"pcq-rate":"64000"})))).toThrow(/rate/);
    expect(() => verifyQueueTypes(types.map(type => ({...type,"pcq-classifier":"src-port"})))).toThrow(/classifier/);
  });
  it("reconciles retries and removes only dedicated owned queues",async () => {
    const client = new MockRouterOsClient();
    const id = "test-router";
    const accounts = [{id:"test-a",targets:["10.74.0.1","10.74.0.3"]},{id:"test-b",targets:["10.74.0.2"]}];
    const foreign = await client.createSimpleQueue({name:"operator-cap",target:"10.75.0.1",maxLimit:"5M/5M",comment:"operator"});
    let snapshots:QueueInventory[]=[];
    const journal = async (before:QueueInventory,after:QueueInventory) => {snapshots=[before,after];};
    const saved = await syncFairQueues(client,id,accounts,unlimited,snapshots,journal);
    expect(Object.keys(saved)).toHaveLength(3);
    const writes = vi.spyOn(client,"updateSimpleQueue");
    await syncFairQueues(client,id,accounts,unlimited,snapshots,journal);
    expect(writes).not.toHaveBeenCalled();
    await syncFairQueues(client,id,[],unlimited,snapshots,journal);
    expect((await client.getSimpleQueues()).some(q=>q.id===foreign)).toBe(true);
    await client.deleteSimpleQueue(foreign);
  });
  it("recovers a partial batch and refuses to overwrite an externally edited child",async () => {
    const client = new MockRouterOsClient();
    const id = "restart-test";
    const accounts = [{id:"restart-a",targets:["10.99.0.2","10.99.0.3"]},{id:"restart-b",targets:["10.99.0.4"]}];
    let snapshots:QueueInventory[]=[];
    const journal = async (before:QueueInventory,after:QueueInventory) => {snapshots=[before,after];};
    const original = client.createSimpleQueue.bind(client);
    const interrupted = vi.spyOn(client,"createSimpleQueue").mockImplementationOnce(original).mockRejectedValueOnce(Error("Connection interrupted"));
    await expect(syncFairQueues(client,id,accounts,unlimited,snapshots,journal)).rejects.toThrow(/interrupted/);
    interrupted.mockRestore();
    await syncFairQueues(client,id,accounts,unlimited,snapshots,journal);
    const child = (await client.getSimpleQueues()).find(q=>q.comment.endsWith("restart-a"))!;
    await client.updateSimpleQueue(child.id,{target:"10.99.0.99/32"});
    await expect(syncFairQueues(client,id,[],unlimited,snapshots,journal)).rejects.toThrow(/externally changed/);
    await client.updateSimpleQueue(child.id,{target:"10.99.0.2/32,10.99.0.3/32"});
    await syncFairQueues(client,id,[],unlimited,snapshots,journal);
  });
  it("blocks ambiguous ownership and FastTrack before queue mutation",async () => {
    const client = new MockRouterOsClient();
    const made = vi.spyOn(client,"createSimpleQueue");
    vi.spyOn(client,"getFilterRules").mockResolvedValue([{action:"fasttrack-connection",chain:"forward"}]);
    await expect(syncFairQueues(client,"r",[{id:"a",targets:["10.74.0.1"]}],unlimited,[],noJournal)).rejects.toThrow(/FastTrack/);
    expect(made).not.toHaveBeenCalled();
  });
});
