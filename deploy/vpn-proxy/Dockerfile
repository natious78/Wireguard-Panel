FROM ghcr.io/xtls/xray-core:26.11.9 AS xray
FROM node:24.21.0-bookworm-slim
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=xray /usr/local/share/xray/geoip.dat /usr/local/share/xray/geoip.dat
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray
WORKDIR /opt/agent
COPY agent.mjs config.mjs usage.mjs connections.mjs gateway.mjs ./
USER node
ENTRYPOINT ["node","agent.mjs"]
