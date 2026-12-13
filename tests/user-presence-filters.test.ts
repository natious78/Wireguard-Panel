import {describe,expect,it} from "vitest";
import {attentionList,labels,matchesFilter,userCounts,type UserFilter} from "@/components/user-presence-filters";
import type {UserPresence} from "@/server/user-presence";

const idle:UserPresence={
  id:"id",routerId:"r",router:"HQ",name:"User",status:"offline",activity:null,unreachable:false,
  partial:false,protocols:[],expiresAt:null,expiringSoon:false,nearQuota:false,quotaPercent:null
};
const filters=Object.keys(labels) as UserFilter[];

describe("dashboard user filters",()=>{
  it("counts a multi-protocol user once and keeps alerts independent",()=>{
    const users:UserPresence[]=[
      {...idle,status:"online",protocols:["vless","wireguard"],nearQuota:true,expiringSoon:true},
      {...idle,activity:"recent"}, {...idle,activity:"never"}, idle,
      {...idle,status:"unknown"}, {...idle,status:"unknown",unreachable:true},
      {...idle,status:"disabled"}, {...idle,status:"expired"}, {...idle,status:"quota"}
    ];
    const counts=userCounts(users);
    expect(counts.all).toBe(9);
    for(const filter of filters) {
      expect(counts[filter]).toBe(filter==="all"?9:1);
      expect(users.filter(u=>matchesFilter(u,filter))).toHaveLength(counts[filter]);
    }
    expect(users.filter(u=>matchesFilter(u,"offline"))).toEqual([idle]);
    for(const key of ["online","near","expiring"] as const) {
      expect(users.filter(u=>matchesFilter(u,key))).toEqual([users[0]]);
    }
  });

  it("keeps all summary counts valid for an empty dashboard",()=>{
    expect(Object.values(userCounts([])).every(n=>n===0)).toBe(true);
  });

  it("shows six priority accounts with one reason each, including the earliest expiries",()=>{
    const users:UserPresence[]=[
      {...idle,name:"B",nearQuota:true},
      {...idle,name:"C",nearQuota:true},
      {...idle,name:"A",nearQuota:true},
      {...idle,name:"Soon",expiresAt:"2026-07-14T01:00:00Z",expiringSoon:true,nearQuota:true},
      {...idle,name:"First",expiresAt:"2026-07-13T23:59:00Z",expiringSoon:true},
      {...idle,name:"Exhausted",status:"quota"},
      {...idle,name:"Past",status:"expired",expiresAt:"2026-07-12T00:00:00Z"}
    ];
    expect(attentionList(users).map(({user,reason})=>[user.name,reason])).toEqual([
      ["Past","expired"],["Exhausted","quota"],["First","expiring"],["Soon","expiring"],
      ["A","near"],["B","near"]
    ]);
    expect(userCounts(users).near).toBe(4);
  });
});
