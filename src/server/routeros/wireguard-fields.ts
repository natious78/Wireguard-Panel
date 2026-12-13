// The polling and sync paths must not transfer peer or interface private keys,
// even on routers whose existing API account can read sensitive fields.
export const wireguardInterfaceFields=".id,name,listen-port,mtu,public-key,running,disabled";
export const wireguardPeerFields=".id,interface,name,comment,public-key,allowed-address,endpoint-address,endpoint-port,persistent-keepalive,disabled,last-handshake,latest-handshake,rx,tx,rx-byte,tx-byte,rx-bytes,tx-bytes";
// Only for an explicit restoration request filtered by the peer's public key.
export const wireguardRestoreFields=".id,interface,public-key,allowed-address,private-key,preshared-key,client-address,client-dns,client-allowed-address,client-endpoint,client-keepalive,client-listen-port";
