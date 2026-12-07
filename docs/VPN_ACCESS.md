# VPN access on RouterOS

Open **VPN access → Create account**, choose a router, and select any combination of WireGuard, L2TP, SSTP, OpenVPN, VLESS and VMess. For a VLESS-only or VMess-only account, select just that protocol. WireGuard requires an interface and address pool. PPP protocols require an enabled RouterOS server and profile. VLESS and VMess use the Xray companion.

Open an existing subscriber under **VPN access → subscriber name → Add services** to attach another protocol to the same account. Each credential has its own provisioning state. Adding a service preserves the subscriber's existing credentials. If a mixed request fails partway, open the account to see what was saved and retry the missing service.

You can save VLESS and VMess while the companion is offline or before pairing. The account shows **Waiting for proxy pairing** or **Waiting for proxy to reconnect**. After Xray acknowledges the credential, use **Show link and QR** to copy the import link or scan it from a V2Ray-compatible client.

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

This example uses an x86_64 CHR, shared `veth-mtwg`, storage under `wg-manager/images`, and an existing TLS reverse proxy on the same veth as the panel. Use the [base deployment guide](MIKROTIK_CONTAINER.md) for the app and database. For account policies, deploy the panel with migration 009 and the matching companion. Keep the existing pairing token, veth, egress addresses, and persistent mounts during upgrades.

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

## Set a subscriber speed limit

Open the account policy and set **Custom** upload and download speeds in Mbps. One RouterOS Simple Queue enforces each direction across every supported service on the account. For example, an account limited to 5 Mbps upload and 20 Mbps download shares those ceilings across its WireGuard, PPP and proxy sessions. A proxy-only or PPP-only account can use the same controls. Fixed caps work with unlimited-account sharing turned off.

**Inherited** follows the WireGuard policy profile where applicable, then the router and global defaults. **Unlimited** clears the account cap. A fixed cap requires distinct classifiable targets. The panel combines WireGuard IPv4 hosts, each eligible PPP server interface, and one reserved proxy egress IPv4 address for both VLESS and VMess. An incompatible PPP profile, routed WireGuard subnet, conflicting operator queue, or FastTrack rule can prevent enforcement. The account detail shows pending verification and errors. The worker retries after the configuration is corrected.

During an upgrade, the panel verifies the identity and recorded fingerprint of a legacy WireGuard queue before replacing it with account-wide shaping. The original queue stays in place until RouterOS confirms its replacement. A narrower effective WireGuard limit can remain as a child of the account queue. Review any reported mismatch directly on the router.

## Share bandwidth between unlimited accounts

Open the router detail page and enable **Unlimited account bandwidth → Share bandwidth between unlimited accounts**. Leave the combined ceiling unchecked for uncapped operation. The panel verifies the factory `pcq-upload-default` and `pcq-download-default` queue types, including their zero per-address rate and their source/destination IPv4 classifiers. It reconciles the queues every 30 seconds.

A group of single-address subscribers shares one PCQ. If a subscriber uses several addresses or PPP interfaces, the panel groups all that subscriber's targets under one HTB child with the same priority as its siblings. A configured aggregate ceiling gives each child an equal minimum share and lets busy children borrow spare bandwidth up to the whole link rate. In uncapped mode, queueing can only distribute congestion that reaches RouterOS. On a cloud server the provider may own the bottleneck. Use measured upload and download rates for the optional aggregate ceiling if you need to bring that bottleneck onto the router. [MikroTik queue reference](https://help.mikrotik.com/docs/spaces/ROS/pages/328088/Queues) · [RouterOS HTB](https://help.mikrotik.com/docs/spaces/ROS/pages/137986076/HTB%2BHierarchical%2BToken%2BBucket)

- **WireGuard** uses each peer's synchronized IPv4 host addresses. A site-to-site routed prefix or IPv6 requires separate classification.
- **VLESS and VMess** share one secondary IPv4 address per account subject to fixed-rate or fair-sharing queues. Reserve enough unused addresses in the companion's container subnet, exclude them from other pools and devices, and assign them as secondary addresses on its RouterOS veth. Preserve the existing primary address and gateway. Set `FAIR_EGRESS_IPS` in the companion environment to the reserved range (for example `192.0.2.100-192.0.2.159`) and restart the companion. All aliases must be routed and covered by the same egress NAT policy. Use the actual deployment subnet. The companion validates the aliases locally, and a credential stays pending until the router has verified its queue. A freed alias becomes reusable after the companion drains the old account and the router removes its queue target. [MikroTik container networking](https://help.mikrotik.com/docs/spaces/ROS/pages/84901929/Container)
- **PPP** uses one persistent RouterOS server interface binding per credential. Select a PPP profile with `only-one=yes` and an empty rate limit for account-wide speed control. Each login supports one active session. An existing dynamic session starts using the binding on its next connection. Quota-only PPP accounts also use a persistent binding so counters remain readable after disconnect. A quota-only account can keep its existing PPP profile rate limit.

Review **Last applied**, the verified unlimited-account count, and any warnings on the router detail page. Turning off fair sharing removes the unlimited group's queues. Fixed-rate accounts keep their queues. An in-use PPP binding is cleaned up after its session disconnects.

## Status and limits

**Active** means the credential was provisioned. For PPP the panel verifies the secret on RouterOS. For the proxy the companion acknowledges the change after Xray accepts it. The agent checks in every five seconds. The dashboard warns when an enabled, paired router misses its first check-in, goes 90 seconds without a check-in, or reports an Xray error. The warning refreshes every 30 seconds while the dashboard is visible. A new container starts with empty inbounds and reloads its users from the panel. If it loses panel contact for five minutes it stops the core.

Open **VPN access** to find subscribers by name, router, WireGuard IP or comment. Open an account to see its services, recorded upload and download, allowance, next reset, expiration, and bandwidth policy. Adding services to that account keeps its policy and current usage. Existing WireGuard totals and policies carry forward during migration. Historical PPP and proxy traffic from before the accounting upgrade cannot be reconstructed.

A quota counts upload plus download across the account's WireGuard, PPP and proxy credentials. Expiration and quota exhaustion suspend those services together. RouterOS changes and Xray acknowledgments are asynchronous. An unreachable router, missing counters or pending enforcement is visible on the account. Data transferred between readings may exceed a quota. Resetting current usage preserves the account's lifetime counters. Revoke a single credential to retire only that service.

The companion reports per-credential Xray counters. A policy suspension or revocation drains established proxy streams and may briefly reconnect other proxy clients. PPP readings come from RouterOS interface counters. Quota-controlled PPP requires a verified persistent server binding and a profile permitting one session per login. Unrestricted dynamic PPP sessions that start and finish between readings can go unmeasured.

A speed limit is a combined upload/download policy for the subscriber's service targets on that router. Unlimited subscribers join shared PCQ when the router has fair sharing enabled. Fixed-rate accounts receive their own queue even when shared PCQ is off. Check the account's verification status when a target or queue is unavailable.
