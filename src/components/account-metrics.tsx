import Link from "next/link";
import type {LucideIcon} from "lucide-react";
type Card={label:string;value:number|string;note?:string;icon:LucideIcon;href:string;tone:"teal"|"blue"|"amber"|"red"};
export function AccountMetrics({cards}:{cards:Card[]}) {
  return <section className="account-metrics" aria-label="Overview metrics">{cards.map(({label,value,note,icon:Icon,href,tone})=><Link className={"account-metric tone-"+tone} href={href} key={label}>
    <span className="account-metric-label"><Icon aria-hidden/>{label}</span><strong>{typeof value==="number"?value.toLocaleString("en"):value}</strong>{note&&<small>{note}</small>}
  </Link>)}</section>;
}
