import type { NextRequest } from "next/server";
import { z } from "zod";
import { requireUser } from "@/lib/auth";
import { validateCsrf } from "@/lib/csrf";
import { audit } from "@/lib/audit";
import { fail, ok, handleApiError } from "@/lib/api";
import { hashToken, opaqueToken } from "@/lib/security";
import { query, withTransaction } from "@/lib/db";
import { bandwidthBpsFromInput, peerCreateSchema, quotaBytesFromInput } from "@/lib/validation";
import { createPeer } from "@/server/peer-service";
import QRCode from "qrcode";
import {accountPolicyInput,reserveAccountPolicy} from "@/server/account-policy";
import { pppOptions, accessCredential, createGrants, grantInput, reconcilePpp, revokeGrant, UnavailableServiceError } from "@/server/vpn-access";

export async function POST(req: NextRequest) {
  const session = await requireUser("read");
  if (!session.user) return fail(session.error,session.status);
  if (!(await validateCsrf(req))) return fail("Refresh and try again.",403);
  try {
    const body = await req.json();
    const action = z.enum(["create","retry","revoke","reveal","pair"]).parse(body.action);
    const auth = await requireUser(({create:"peer:create",retry:"peer:create",revoke:"peer:delete",reveal:"peer:download_config",pair:"router:manage"} as const)[action]);
    if (!auth.user) return fail(auth.error,auth.status);
    let result: Record<string,unknown> = {};
    if (action === "pair") {
      const routerId = z.string().uuid().parse(body.routerId);
      const host = z.string().trim().toLowerCase().max(253).regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/).parse(body.host);
      const token = opaqueToken();
      await withTransaction(async db => {
        await db.query(`INSERT INTO vpn_agents(router_id,public_host,token_hash) VALUES($1,$2,$3)
          ON CONFLICT(router_id) DO UPDATE SET public_host=excluded.public_host,token_hash=excluded.token_hash,
          last_seen_at=NULL,last_problem=NULL,connection_version=0`,[routerId,host,hashToken(token)]);
        await db.query("UPDATE vpn_grants SET state=CASE WHEN state='active' THEN 'pending' ELSE state END, active_connections=NULL, connections_observed_at=NULL WHERE router_id=$1 AND protocol IN ('vless','vmess')", [routerId]);
      });
      result = {token};
    } else if (action === "create") {
      const account = grantInput.extend({protocols: grantInput.shape.protocols.min(0)}).parse(body);
      const wireguard = body.wireguard == null ? null : peerCreateSchema.parse({
        ...body.wireguard, routerId:account.routerId, name:account.name, requestId:account.requestId
      });
      if (!wireguard && !account.protocols.length) return fail("Select at least one service.", 422);
      if (!(await query("SELECT 1 FROM routers WHERE id=$1 AND enabled", [account.routerId])).rowCount) {
        return fail("Choose an enabled router before provisioning services.", 409);
      }
      const existing = (await query("SELECT name,router_id FROM vpn_accounts WHERE id=$1", [account.requestId])).rows;
      if (existing.some(row => row.router_id !== account.routerId || row.name !== account.name)
          || (body.existingAccount === true && !existing.length)) {
        return fail("The account changed. Reopen it under VPN access.", 409);
      }
      if(body.policy != null && body.existingAccount === true) return fail("Use the account policy editor to change existing limits.",422);
      const legacyRates=wireguard ? bandwidthBpsFromInput(wireguard) : null;
      const initial=accountPolicyInput.parse(body.policy ?? {
        quotaLimitBytes:wireguard ? quotaBytesFromInput(wireguard)?.toString() ?? null : null,
        quotaPeriod:wireguard?.quotaEnabled ? wireguard.quotaPeriod : null,
        expiresAt:wireguard?.expiresAt?.toISOString() ?? null,bandwidthMode:wireguard?.bandwidthMode==="profile"?"default":wireguard?.bandwidthMode??"default",
        downloadLimitBps:wireguard?.bandwidthMode==="custom"?legacyRates?.downloadLimitBps?.toString():null,
        uploadLimitBps:wireguard?.bandwidthMode==="custom"?legacyRates?.uploadLimitBps?.toString():null,
      });
      if(!existing.length) await reserveAccountPolicy(account.routerId,account.requestId,initial);
      if (account.protocols.length) result = await createGrants(account);
      if (wireguard) {
        const quotaBytes = quotaBytesFromInput(wireguard);
        const peer = await createPeer({...wireguard, ...bandwidthBpsFromInput(wireguard),
          quotaBytes, quotaPeriod:quotaBytes ? wireguard.quotaPeriod : null, userId:auth.user.id});
        await audit({user:auth.user,action:"peer_created",routerId:account.routerId,peerId:peer.id,result:"success",details:{name:account.name,clientIp:peer.clientIp}});
        result.peerId = peer.id;
      }
      result.accountId = account.requestId;
    } else {
      const id = z.string().uuid().parse(body.id);
      if (action === "reveal") {
        const credential = await accessCredential(id);
        result = {credential};
        if (/^(vless|vmess):\/\//.test(credential)) result.qr = await QRCode.toDataURL(credential,{width:320,margin:4});
      }
      if (action === "retry") await reconcilePpp(id);
      if (action === "revoke") await revokeGrant(id);
    }
    await audit({user:auth.user,action:"vpn_access_"+action,result:"success",details:{id:body.id,requestId:body.requestId,routerId:body.routerId}});
    return ok(result,{headers:{"Cache-Control":"private, no-store"}});
  } catch (error) {
    if (error instanceof UnavailableServiceError) return fail(error.message,409);
    return handleApiError(error);
  }
}

export async function GET(req: NextRequest) {
  const auth = await requireUser("peer:create");
  if (!auth.user) return fail(auth.error,auth.status);
  try {
    const id=z.string().uuid().parse(req.nextUrl.searchParams.get("router"));
    const [proxy, ppp] = await Promise.all([
      query("SELECT coalesce(last_seen_at>now()-interval '90 seconds',false) AS online,last_problem FROM vpn_agents WHERE router_id=$1",[id]),
      pppOptions(id).catch(()=>null)
    ]);
    return ok({services:[...(ppp?.services??[]),"vless","vmess"],profiles:ppp?.profiles??[],pppReachable:!!ppp,
      proxyStatus:proxy.rows[0]?.online ? "online" : proxy.rowCount ? "offline" : "unpaired",
      proxyProblem:proxy.rows[0]?.last_problem ?? null},{headers:{"Cache-Control":"no-store"}});
  }catch(error){return handleApiError(error);}
}
