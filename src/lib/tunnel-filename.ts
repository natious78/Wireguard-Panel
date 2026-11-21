/** A portable interface name (15 ASCII bytes) with a stable peer suffix. */
export function tunnelBasename(name: string, peerId: string) {
  const label = name.normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
    .toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 6).replace(/^-|-$/g, "") || "wg";
  return label + "-" + peerId.replace(/-/g, "").slice(0, 8);
}
