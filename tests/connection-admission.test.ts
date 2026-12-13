import { beforeEach, describe, expect, it, vi } from "vitest";
import { otherConnections } from "@/server/connection-admission";
import { normalizePeer } from "@/server/routeros/normalize";

const {query,getRouter,getPeers,listPppSessions,close,thresholds}=vi.hoisted(()=>({
  query:vi.fn(), getRouter:vi.fn(), getPeers:vi.fn(), listPppSessions:vi.fn(), close:vi.fn(), thresholds:vi.fn(),
}));
vi.mock("@/lib/db",()=>({query}));
vi.mock("@/server/router-repository",()=>({getRouter,clientForRouter:()=>({getPeers,listPppSessions,close})}));
vi.mock("@/server/settings",()=>({getStatusThresholds:thresholds}));

const key=(identity:string)=>({protocol:"wireguard",identity,interface_name:"office"});
const login={protocol:"sstp",identity:"managed",interface_name:null};
const s={name:"managed",service:"sstp"};
const peer=(identity:string,age?:string)=>normalizePeer({"public-key":identity,interface:"office","last-handshake":age});
const check=()=>otherConnections("router","account");

describe("live RouterOS admission checks for shared accounts",()=>{
  beforeEach(()=>{
    vi.resetAllMocks();
    getRouter.mockResolvedValue({enabled:true});
    getPeers.mockResolvedValue([]);
    listPppSessions.mockResolvedValue([]);
    thresholds.mockResolvedValue({onlineSeconds:60,recentSeconds:300});
  });
  it("avoids a router round trip for a proxy-only account",async()=>{
    query.mockResolvedValue({rows:[]});
    expect(await check()).toBe(0);
    expect(query).toHaveBeenCalledWith(expect.any(String),["router","account"]);
    expect(getRouter).not.toHaveBeenCalled();
  });
  it("counts recent keys and live PPP sessions, including duplicate logins awaiting removal",async()=>{
    query.mockResolvedValue({rows:[...["a","b","c","d","e","f"].map(key),login]});
    getPeers.mockResolvedValue([peer("a","4s"),peer("b","1m30s"),peer("c"),peer("d","never"),
      {...peer("e","10s"),disabled:true},peer("f","59s"),peer("other","1s")]);
    listPppSessions.mockResolvedValue([s,s,{...s,name:"other"}]);
    expect(await check()).toBe(4);
    expect(close).toHaveBeenCalledTimes(1);
    thresholds.mockResolvedValue({onlineSeconds:180,recentSeconds:900});
    expect(await check()).toBe(5);
  });
  it("rejects uncertain WG state and leaves unrelated PPP services untouched",async()=>{
    query.mockResolvedValue({rows:[key("a")]});
    for (const peers of [[],[peer("a","broken")],[peer("a"),peer("a")],[{...peer("a"),interfaceName:"moved"}]]) {
      getPeers.mockResolvedValue(peers);
      await expect(check()).rejects.toThrow(/verify/);
    }
    expect(listPppSessions).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledTimes(4);
  });
  it("rejects offline, ambiguous or unreadable PPP state",async()=>{
    query.mockResolvedValue({rows:[login]});
    getRouter.mockResolvedValueOnce({enabled:false});
    await expect(check()).rejects.toThrow(/verify/);
    for (const row of [{...s,service:"ovpn"},{...s,radius:"true"},{}]) {
      listPppSessions.mockResolvedValue([row]);
      await expect(check()).rejects.toThrow(/verify/);
    }
    listPppSessions.mockRejectedValue(new Error("unreachable"));
    await expect(check()).rejects.toThrow(/unreachable/);
    expect(getPeers).not.toHaveBeenCalled();
    expect(close).toHaveBeenCalledTimes(4);
  });
});
