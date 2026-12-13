import type {NextRequest} from "next/server";
import {z} from "zod";
import {requireUser} from "@/lib/auth";
import {validateCsrf} from "@/lib/csrf";
import {audit} from "@/lib/audit";
import {fail,handleApiError,ok} from "@/lib/api";
import {query} from "@/lib/db";
import {createPeer,PeerRequestConflict} from "@/server/peer-service";
import {addPppDevice,UnavailableServiceError} from "@/server/vpn-access";

const uuid=z.string().uuid();
const input=z.discriminatedUnion("protocol",[
  z.object({protocol:z.literal("wireguard"),name:z.string().trim().min(2).max(100),poolId:uuid,routerId:uuid,requestId:uuid}),
  z.object({protocol:z.literal("ppp"),grantId:uuid,routerId:uuid,requestId:uuid})
]);

export async function POST(req:NextRequest,{params}:{params:Promise<{id:string}>}) {
  const auth=await requireUser("peer:create");
  if (!auth.user) return fail(auth.error,auth.status);
  if (!await validateCsrf(req)) return fail("Refresh and try again.",403);
  try {
    const id=uuid.parse((await params).id);
    const device=input.parse(await req.json());
    const {routerId,requestId}=device;
    const account=(await query(`SELECT a.peer_id,p.blocked_reason FROM vpn_accounts a
      JOIN routers r ON r.id=a.router_id AND r.enabled
      JOIN vpn_account_policy_status p ON p.router_id=a.router_id AND p.account_id=a.id
      WHERE a.router_id=$1 AND a.id=$2`,[routerId,id])).rows[0];
    if (!account) return fail("Select an account on an enabled router.",404);
    if (account.blocked_reason) return fail("Resolve the account suspension first.",409);
    if (device.protocol==="ppp") {
      const result=await addPppDevice(routerId,id,device.grantId,requestId);
      await audit({user:auth.user,routerId,action:"account_login_created",result:"success",details:{accountId:id,grantId:result.id,slot:result.deviceSlot}});
      return ok(result);
    }
    if (!account.peer_id) return fail("Add WireGuard to this account first.",409);
    const pool=(await query("SELECT interface_id FROM wireguard_pools WHERE id=$1 AND router_id=$2 AND enabled",[device.poolId,routerId])).rows[0];
    if (!pool) return fail("Choose an enabled pool on this router.",409);
    const peer=await createPeer({parentPeerId:id,requestId,routerId,interfaceId:pool.interface_id,poolId:device.poolId,
      assignmentMode:"automatic",name:device.name,userId:auth.user.id,usePresharedKey:true});
    await audit({user:auth.user,routerId,peerId:peer.id,action:"account_device_created",result:"success",details:{accountId:id,clientIp:peer.clientIp}});
    return ok(peer);
  } catch(error) {
    if (error instanceof UnavailableServiceError || error instanceof PeerRequestConflict ||
      (error instanceof Error && error.message.startsWith("WireGuard device limit reached"))) return fail(error.message,409);
    return handleApiError(error);
  }
}
