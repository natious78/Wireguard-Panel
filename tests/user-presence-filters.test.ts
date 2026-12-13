import {describe,expect,it} from "vitest";
import {labels,matchesFilter,userCounts,type UserFilter} from "@/components/user-presence-filters";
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
});
