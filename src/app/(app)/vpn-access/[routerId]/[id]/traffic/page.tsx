import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { ArrowDown, ArrowLeft, ArrowUp, ArrowUpDown, CalendarRange, ChartNoAxesColumn, Info } from "lucide-react";
import { z } from "zod";
import { AccountRefresh } from "@/components/account-refresh";
import { TrafficDateFilter } from "@/components/traffic-date-filter";
import { requireUser } from "@/lib/auth";
import { query } from "@/lib/db";
import { displayDay, trafficRange, trafficSummary, utcDate, type RangeParams, type TrafficDay } from "@/lib/traffic-range";
import { accountUrl, getAccount } from "@/server/account-directory";
import { formatBytes as axisLabel } from "@/server/status";
import "./history.css";

export const metadata = { title: "Traffic history" };
type Params = RangeParams & { sort?: string; page?: string };
type Summary = ReturnType<typeof trafficSummary>;

// Keep the panel's binary scale, with enough precision to compare larger monthly totals.
function formatBytes(bytes: bigint) {
  const units = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
  let unit = 0, scale = 1n;
  while (unit < units.length - 1 && bytes >= scale * 1024n) {
    scale *= 1024n;
    unit++;
  }
  if (!unit) return bytes + " B";
  const hundredths = (bytes * 100n + scale / 2n) / scale;
  return (hundredths / 100n) + "." + String(hundredths % 100n).padStart(2, "0") + " " + units[unit];
}

export default async function TrafficHistory({ params, searchParams }: {
  params: Promise<{ routerId: string; id: string }>;
  searchParams: Promise<Params>;
}) {
  const { user } = await requireUser("traffic:view");
  if (!user) redirect("/login");
  const { routerId, id } = await params;
  if (![routerId, id].every(v => z.string().uuid().safeParse(v).success)) notFound();
  const account = await getAccount(routerId, id);
  if (!account) notFound();

  const today = utcDate(new Date());
  const input = await searchParams;
  const range = trafficRange(input, today);
  const from = range.from ?? (typeof input.from === "string" ? input.from : "");
  const to = range.to ?? (typeof input.to === "string" ? input.to : "");
  const back = accountUrl(routerId, id);
  const path = back + "/traffic";
  const report = range.days && trafficSummary(range, (await query<TrafficDay>(
    `SELECT usage_date::text AS date, rx_bytes::text AS upload, tx_bytes::text AS download,
       is_partial AS partial, is_legacy AS legacy
     FROM vpn_account_daily_usage
     WHERE router_id=$1 AND account_id=$2 AND usage_date BETWEEN $3::date AND $4::date AND sample_count>0
     ORDER BY usage_date`, [routerId, id, from, to])).rows);
  const missing = report ? report.days.length - report.measured : 0;
  const stale = to === today && (account.stale_protocols.length || account.unmeasured_protocols.length);
  return <div className="account-layout traffic-report">
    <Link className="account-back" href={back}><ArrowLeft aria-hidden/>Account details</Link>
    <header className="page-header account-header">
      <div>
        <h1 className="page-title">Traffic history</h1>
        <p className="page-subtitle"><strong>{account.name}</strong> · {account.router}{account.client_ip && " · " + account.client_ip}</p>
      </div>
      <AccountRefresh/>
    </header>
    <div className="card report-panel">
      <TrafficDateFilter key={from + ":" + to + ":" + today} path={path} from={from} to={to} today={today} error={range.error}/>
      {report && <>
        <div className="report-period">
          <h2>{displayDay(from)}{to !== from && " – " + displayDay(to)}</h2>
          <span>{range.days} {range.days === 1 ? "day" : "days"} · UTC{to === today && " · Today so far"}</span>
        </div>
        {report.measured === 0 ? <div className="acct-empty">
          <CalendarRange aria-hidden/><h3>No readings for these dates</h3>
          <span>Choose another range to see recorded usage.</span>
        </div> : <>
          <dl className="report-totals">
            <div><dt><ChartNoAxesColumn aria-hidden/>Total traffic</dt><dd>{formatBytes(report.total)}</dd></div>
            <div><dt><ArrowDown aria-hidden className="download"/>Download</dt><dd>{formatBytes(report.download)}</dd></div>
            <div><dt><ArrowUp aria-hidden className="upload"/>Upload</dt><dd>{formatBytes(report.upload)}</dd></div>
          </dl>
          {(missing > 0 || report.partial || report.legacy || !!stale) && <div className="report-note" role="status">
            <Info aria-hidden/><span>
              {missing > 0 && `Readings available for ${report.measured} of ${range.days} days. `}
              {report.legacy && "Older entries include only retained WireGuard samples and may undercount usage. "}
              {report.partial && "Some days have incomplete readings. "}
              {!!stale && "Some services are awaiting fresh readings."}
            </span>
          </div>}
          {report.total > 0n && report.days.length > 1 && <UsageChart report={report}/>}
        </>}
      </>}
    </div>
    {report && report.measured > 0 && <DailyTable report={report} input={input} base={path + "?from=" + from + "&to=" + to}/>}
  </div>;
}

function UsageChart({ report }: { report: Summary }) {
  const step = Math.ceil(report.days.length / 31);
  const columns = [];
  for (let i = 0; i < report.days.length; i += step) {
    const group = report.days.slice(i, i + step);
    const upload = group.reduce((sum, d) => sum + d.upload, 0n);
    const download = group.reduce((sum, d) => sum + d.download, 0n);
    const first = group[0].date;
    const last = group[group.length - 1].date;
    columns.push({
      label: displayDay(first, false), period: displayDay(first) + (first === last ? "" : " – " + displayDay(last)),
      measured: group.some(day => day.measured), partial: group.some(day => day.partial || !day.measured),
      upload, download, total: upload + download,
    });
  }
  const peak = Math.max(...columns.map(column => Number(column.total)));
  const scale = 1024 ** Math.floor(Math.log(peak) / Math.log(1024));
  const increment = Math.max(1, Math.ceil(peak / scale / 4 * 10) / 10 * scale);
  const height = (value: bigint) => Number(value) / (increment * 4) * 100 + "%";
  const labelStep = Math.ceil(columns.length / 8);
  return <figure className="report-chart" aria-label="Traffic by date">
    <figcaption>{step === 1 ? "Daily traffic" : "Traffic in " + step + "-day intervals"}
      <span><i className="download"/>Download<i className="upload"/>Upload</span>
    </figcaption>
    <div className="plot-area">
      {[4, 3, 2, 1, 0].map(tick => <div className="plot-gridline" key={tick} style={{ bottom: tick * 25 + "%" }}>
        <span>{tick ? axisLabel(Math.round(increment * tick)) : "0"}</span>
      </div>)}
      <div className="plot-columns">
        {columns.map((col, i) => <div key={col.period} className="plot-column" tabIndex={0} role="img"
          aria-label={col.period + (col.measured ? ", download " + formatBytes(col.download) + ", upload " + formatBytes(col.upload) + (col.partial ? ", partial" : "") : ", no readings")}>
          <div className="plot-stack" aria-hidden>
            {!col.measured ? <b>–</b> : <>
              <i className="upload" style={{ height: height(col.upload) }}/>
              <i className="download" style={{ height: height(col.download) }}/>
            </>}
          </div>
          {i % labelStep === 0 && <span className={"plot-label" + (i % (labelStep * 2) ? " hide-narrow" : "")}>{col.label}</span>}
          <div className={"plot-tip" + (i < columns.length / 3 ? " align-start" : i >= columns.length * 2 / 3 ? " align-end" : "")} aria-hidden>
            <strong>{col.period}</strong>
            {col.measured ? <><span>Download <b>{formatBytes(col.download)}</b></span><span>Upload <b>{formatBytes(col.upload)}</b></span>
              <span>Total <b>{formatBytes(col.total)}</b></span>{col.partial && "Partial readings"}</> : "No readings"}
          </div>
        </div>)}
      </div>
    </div>
  </figure>;
}

const fields = ["date", "download", "upload", "total"] as const;
function DailyTable({ report, input, base }: { report: Summary; input: Params; base: string }) {
  const sort = typeof input.sort === "string" ? input.sort : "";
  const field = fields.find(f => sort === f + "-asc" || sort === f + "-desc") ?? "date";
  const asc = sort === field + "-asc";
  const ordered = [...report.days].sort((a, b) => {
    if (field !== "date" && a.measured !== b.measured) return a.measured ? -1 : 1;
    const diff = field === "date" ? a.date.localeCompare(b.date) : Number(a[field] - b[field]);
    return (asc ? diff : -diff) || b.date.localeCompare(a.date);
  });
  const pages = Math.ceil(ordered.length / 14);
  const page = Math.min(pages, Math.max(1, Math.floor(Number(input.page)) || 1));
  const pageLink = (n: number) => base + "&sort=" + field + (asc ? "-asc" : "-desc") + "&page=" + n + "#daily";
  return <section className="card report-daily" id="daily">
    <div className="card-header"><h2>Daily breakdown</h2><span>UTC</span></div>
    <table aria-label="Daily breakdown">
      <thead><tr>{fields.map(f => {
        const Icon = field !== f ? ArrowUpDown : asc ? ArrowUp : ArrowDown;
        return <th scope="col" key={f} aria-sort={f !== field ? "none" : asc ? "ascending" : "descending"}>
          <Link href={base + "&sort=" + f + (field === f && !asc ? "-asc" : "-desc") + "#daily"} scroll={false}>
            {f[0].toUpperCase() + f.slice(1)}<Icon aria-hidden/>
          </Link>
        </th>;
      })}</tr></thead>
      <tbody>{ordered.slice((page - 1) * 14, page * 14).map(day => <tr key={day.date}>
        <th scope="row"><time dateTime={day.date}>{displayDay(day.date)}</time>
          {day.partial && day.measured && <small>Partial</small>}</th>
        {day.measured ? <>
          <td>{formatBytes(day.download)}</td><td>{formatBytes(day.upload)}</td><td><strong>{formatBytes(day.total)}</strong></td>
        </> : <td colSpan={3}>No readings</td>}
      </tr>)}</tbody>
    </table>
    {pages > 1 && <nav className="directory-pager" aria-label="Daily history pages">
      <span>Page {page} of {pages}</span>
      <div className="actions">
        {page > 1 && <Link className="button button-small" href={pageLink(page - 1)}>Previous</Link>}
        {page < pages && <Link className="button button-small" href={pageLink(page + 1)}>Next</Link>}
      </div>
    </nav>}
  </section>;
}
