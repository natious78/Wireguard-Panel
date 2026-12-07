import { describe, expect, it, vi } from "vitest";
import { fairQueuePlan, pcqPair, syncFairQueues, verifyQueueTypes, type QueueInventory } from "@/server/fair-queues";
import { MockRouterOsClient } from "@/server/routeros/mock-client";
import { simpleQueueFingerprint } from "@/server/bandwidth";
import { unsupportedQueueOptions } from "@/server/routeros/simple-queue";

const unlimited = {uploadBps:null,downloadBps:null};
const noJournal = async () => {};
describe("RouterOS subscriber fair sharing", () => {
  it("preserves conditional and custom HTB settings on an existing queue",()=>{
    expect(unsupportedQueueOptions({time:"0s-1d,sun,mon,tue,wed,thu,fri,sat","bucket-size":"0.10/0.1","total-limit-at":"0"})).toEqual([]);
    expect(unsupportedQueueOptions({time:"8h-18h,mon",dst:"ether1","total-max-limit":"1M"})).toEqual(["time","dst","total-max-limit"]);
  });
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
  it("shares one fixed upload/download ceiling across a subscriber's WG, PPP and proxy targets", () => {
    const cap = {uploadBps:"3000000",downloadBps:"18000000"};
    const accounts = [{id:"finite",targets:["10.8.0.2","vpn-ppp","192.0.2.22"],cap},{id:"uncapped",targets:["10.8.0.4"]}];
    const plan = fairQueuePlan("r",accounts,unlimited);
    expect(plan).toHaveLength(2);
    expect(plan[0]).toMatchObject({parent:"none",queue:pcqPair,maxLimit:"3000000/18000000",target:"10.8.0.2/32,192.0.2.22/32,vpn-ppp"});
    expect(plan[1]).toMatchObject({maxLimit:"0/0",target:"10.8.0.4/32"});
    expect(() => fairQueuePlan("r",[...accounts,{id:"other",targets:["192.0.2.22/32"]}],unlimited)).toThrow(/same/);
  });
  it("retains a narrower WireGuard profile under the same aggregate cap and limits the remaining protocols together", () => {
    const cap = {uploadBps:"4000000",downloadBps:"8000000"};
    const peerLimit = {name:"old",comment:"old-peer",target:"10.62.0.1/32",maxLimit:"1M/2M",burstLimit:"0/0",
      burstThreshold:"0/0",burstTime:"0s/0s",disabled:false};
    const plan = fairQueuePlan("r",[{id:"a",targets:["10.62.0.1","ppp-a","10.62.0.8"],cap,peerLimit}],unlimited);
    expect(plan[0]).toMatchObject({name:"wg-cap-a",parent:"none",maxLimit:"4000000/8000000"});
    expect(plan[1]).toMatchObject({target:peerLimit.target,parent:plan[0].name,maxLimit:peerLimit.maxLimit});
    expect(plan[2]).toMatchObject({target:"10.62.0.8/32,ppp-a",parent:plan[0].name,maxLimit:plan[0].maxLimit});
  });
  it("requires a matching legacy fingerprint and creates the replacement before deleting a WG-only limit",async () => {
    const client = new MockRouterOsClient(), router="legacy-migration";
    const member = {id:"migrate",targets:["10.72.30.5","ppp-migrate"],cap:{uploadBps:"2000000",downloadBps:"3000000"}};
    const input = {name:"wg-only",comment:"wireguard-control:peer:migrate",target:"10.72.30.5/32",maxLimit:"1M/2M"};
    const id = await client.createSimpleQueue(input);
    const queue = (await client.getSimpleQueues()).find(q=>q.id===id)!;
    const proof = {id,comment:input.comment,fingerprint:simpleQueueFingerprint(queue)};
    await expect(syncFairQueues(client,router,[member],unlimited,[],noJournal,[{...proof,fingerprint:"stale"}])).rejects.toThrow(/externally changed/);
    const add=vi.spyOn(client,"createSimpleQueue");
    const remove=vi.spyOn(client,"deleteSimpleQueue");
    let snapshots:QueueInventory[]=[];
    const journal=async(before:QueueInventory,after:QueueInventory)=>{snapshots=[before,after];};
    await syncFairQueues(client,router,[member],unlimited,[],journal,[proof]);
    expect(add.mock.invocationCallOrder[0]).toBeLessThan(remove.mock.invocationCallOrder[0]);
    expect((await client.getSimpleQueues()).some(q=>q.id===id)).toBe(false);
    await syncFairQueues(client,router,[{...member,cap:{uploadBps:"10000000",downloadBps:"12000000"}}],unlimited,snapshots,journal);
    expect((await client.getSimpleQueues()).find(q=>q.name==="wg-cap-migrate")?.maxLimit).toBe("10000000/12000000");
    await syncFairQueues(client,router,[],unlimited,snapshots,journal);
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
