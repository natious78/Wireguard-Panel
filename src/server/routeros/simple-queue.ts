// Preserve operator-only classifiers and HTB settings that the account planner cannot reproduce.
export function unsupportedQueueOptions(row:Record<string,unknown>):string[] {
  const unexpected:string[]=[];
  const raw=(key:string)=>String(row[key] ?? "").trim();
  const days=["fri","mon","sat","sun","thu","tue","wed"];
  const schedule=raw("time");
  if (schedule) {
    const [range,...enabledDays]=schedule.split(",");
    if (range!=="0s-1d" || enabledDays.sort().join(",")!==days.join(",")) unexpected.push("time");
  }
  if (raw("dst") && raw("dst")!=="0.0.0.0/0") unexpected.push("dst");
  for (const key of ["total-limit-at","total-max-limit","total-burst-limit","total-burst-threshold"]) {
    if (raw(key) && !/^0(?:bps)?$/.test(raw(key))) unexpected.push(key);
  }
  if (raw("total-burst-time") && !["0","0s"].includes(raw("total-burst-time"))) unexpected.push("total-burst-time");
  if (raw("total-priority") && raw("total-priority")!=="8") unexpected.push("total-priority");
  if (raw("total-queue") && !["default-small","default"].includes(raw("total-queue"))) unexpected.push("total-queue");
  if (raw("total-bucket-size") && Number(raw("total-bucket-size"))!==0.1) unexpected.push("total-bucket-size");
  if (raw("bucket-size") && raw("bucket-size").split("/").some(part=>Number(part)!==0.1)) unexpected.push("bucket-size");
  return unexpected;
}
