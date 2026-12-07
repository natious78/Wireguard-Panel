import {it,expect} from "vitest";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {usageSnapshot,usageJournal} from "../deploy/vpn-proxy/usage.mjs";

it("parses Xray protobuf counters exactly and ignores unattributed traffic",()=>{
  const text='{"stat":[{"name":"user>>>abc@wg.local>>>traffic>>>uplink","value":9007199254740993},{"name":"user>>>abc@wg.local>>>traffic>>>downlink","value":"34"},{"name":"user>>>def@wg.local>>>traffic>>>uplink","value":"300000"}]}';
  expect(usageSnapshot(text,[{id:"abc"}],"epoch","date")).toEqual([{grantId:"abc",epoch:"epoch",observedAt:"date",rxBytes:"9007199254740993",txBytes:"34"}]);
  expect(()=>usageSnapshot(text.replace('"34"','"-1"'),[{id:"abc"}],"epoch","date")).toThrow();
});
it("replays the latest unsent snapshot across companion restarts until acknowledged",async()=>{
  const dir=await mkdtemp(join(tmpdir(),"wg-stats-")), path=join(dir,"usage.json");
  try {
    const first=await usageJournal(path);
    const sample={grantId:"abc",epoch:"one",observedAt:"date",rxBytes:"12",txBytes:"34"};
    first.append([sample]);const old=first.batch();
    first.append([{...sample,rxBytes:"17"}]);await first.acknowledge(old);await first.save();
    const restarted=await usageJournal(path);
    restarted.append([{...sample,epoch:"two",rxBytes:"2"}]);
    expect(restarted.batch().map(s=>s.rxBytes)).toEqual(["17","2"]);
    await restarted.acknowledge(restarted.batch());
    expect((await usageJournal(path)).batch()).toEqual([]);
  } finally { await rm(dir,{recursive:true,force:true}); }
});
