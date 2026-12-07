export const extraProtocols = ["l2tp", "sstp", "ovpn", "vless", "vmess"] as const;
export type AccessProtocol = typeof extraProtocols[number];
export const protocolLabels = {wireguard: "WireGuard", l2tp: "L2TP", sstp: "SSTP", ovpn: "OpenVPN", vless: "VLESS", vmess: "VMess"};
export type PppService = "l2tp" | "sstp" | "ovpn";
export function isPpp(protocol: AccessProtocol): protocol is PppService {
  return protocol === "l2tp" || protocol === "sstp" || protocol === "ovpn";
}
export type PppSecret = {name: string; comment: string; service: PppService; profile: string; password: string; disabled?:boolean};
