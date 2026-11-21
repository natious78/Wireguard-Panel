# VPN access on RouterOS

Open **Peers → Create VPN user**, choose a router and select the services for the subscriber. WireGuard uses the selected interface and address pool. L2TP, SSTP and OpenVPN use the selected RouterOS PPP profile. VLESS and VMess use the paired Xray container. You can create PPP or proxy access on a router with no WireGuard pool by clearing WireGuard.

## Prepare PPP services

Enable the intended servers on the router and configure their authentication, addresses, server certificates and firewall rules. The panel discovers the enabled servers and available PPP profiles. Check that the profile assigns usable local and remote addresses. The panel creates a distinct login and password scoped to each selected PPP service. An L2TP/IPsec client also needs your server's IPsec settings. SSTP and OpenVPN clients need your server's TLS settings and any required client certificates. [RouterOS PPP guide](https://manual.mikrotik.com/docs/authentication-authorization-accounting/ppp-aaa/)

Under **VPN access**, show a credential after its status becomes active. If provisioning lost contact with RouterOS, use **Retry** on the existing entry. Revoking a PPP credential removes its owned secret and disconnects matching active PPP sessions.

## Upgrade an existing offline panel

Back up PostgreSQL and your existing application encryption key. For a deployment that already has `wg-app`, `wg-db`, `wg-app-env` and `wg-app-mounts`, upload the new panel archive as `wireguard-control-vpn-amd64.tar`. On RouterOS, extract it under a fresh root directory first. Adapt the veth, mount list and environment list if yours have different names.

```routeros
/container/add name=wg-app-next file=wireguard-control-vpn-amd64.tar interface=veth-mtwg envlists=wg-app-env mountlists=wg-app-mounts root-dir=wg-manager/images/app-vpn start-on-boot=no logging=yes
/container/print where name="wg-app-next"
```

When the new image shows **stopped**, stop the existing application. Wait for it to show **stopped**, then start the replacement. Keep the database running.

```routeros
/container/stop [find where name="wg-app"]
/container/print where name="wg-app"
```

```routeros
/container/start [find where name="wg-app-next"]
/tool/fetch url="http://192.168.230.2:2040/health" output=user
```

Allow time for migration and startup. After the health endpoint succeeds, sign in and check existing peers and **VPN access**. Set the old app's `start-on-boot=no` and the replacement's `start-on-boot=yes`. Keep the old image and backup until you verify the upgrade.

## Install the VLESS and VMess container

This example uses an x86_64 CHR, shared `veth-mtwg`, storage under `wg-manager/images`, and an existing TLS reverse proxy on the same veth as the panel. Use the [base deployment guide](MIKROTIK_CONTAINER.md) for the app and database. Upgrade the panel to a build containing the VPN access page and migration 006 first.

1. On the build workstation, export a single-platform image. Use `linux/arm64` for an ARM64 router.

   ```sh
   docker buildx build --platform linux/amd64 --provenance=false --output type=oci,dest=wg-vpn.oci -t wg-vpn:local deploy/vpn-proxy
   skopeo copy oci-archive:wg-vpn.oci docker-archive:wg-vpn-routeros.tar:wg-vpn:local
   ```

   Upload `wg-vpn-routeros.tar` to the router's Files root.

2. In **VPN access → Proxy container pairing**, select the router, enter the public TLS hostname, and generate a pairing token. Run these RouterOS commands one line at a time, substituting the token locally.

   ```routeros
   /container/envs/add list=wg-vpn-env key=PANEL_URL value="http://127.0.0.1:2040"
   /container/envs/add list=wg-vpn-env key=AGENT_TOKEN value="PASTE_PAIRING_TOKEN_HERE"
   /container/add name=wg-vpn file=wg-vpn-routeros.tar interface=veth-mtwg envlists=wg-vpn-env root-dir=wg-manager/images/vpn-agent start-on-boot=yes logging=yes
   /container/print where name="wg-vpn"
   ```

   After extraction shows **stopped**, run `/container/start [find where name="wg-vpn"]`. Open **VPN access** and check for **Container connected**. Use one running companion per paired router. When replacing a pairing token, update the container environment and restart the companion.

3. At the public TLS reverse proxy, preserve the WebSocket request paths and forward them to the two loopback listeners. The example below is for an existing Caddy site. Replace the hostname and retain the site's existing certificate, TLS and access-control settings.

   ```caddyfile
   vpn.example.com {
       handle /vpn/vless {
           reverse_proxy 127.0.0.1:10086
       }
       handle /vpn/vmess {
           reverse_proxy 127.0.0.1:10087
       }
       handle {
           reverse_proxy 127.0.0.1:2040
       }
   }
   ```

   Reload the proxy. The public hostname must resolve to the proxy, accept HTTPS on TCP 443 and serve a trusted certificate covering that hostname. Keep the Xray management listener on loopback. If the panel has a separate hostname, use your existing routing for the rest of the site.

4. Create a test subscriber with VLESS and VMess selected. After both entries become **active**, open **Show credential** and import each link into a compatible client. Test a connection through the public hostname, then revoke one service and verify that a new connection with that link fails while the other service still works.

## Status and limits

**Active** means the credential was provisioned. For PPP the panel verifies the secret on RouterOS. For the proxy the companion acknowledges the change after Xray accepts it. The agent checks in every five seconds. A new container starts with empty inbounds and reloads its users from the panel. If it loses panel contact for five minutes it stops the core.

WireGuard quotas, bandwidth settings, expiry and disable/delete actions apply to the WireGuard peer only. Revoke PPP and proxy services individually under **VPN access** when offboarding a subscriber. An already established proxy stream can outlive credential revocation. RouterOS PPP profiles control PPP addresses and rate limits.
