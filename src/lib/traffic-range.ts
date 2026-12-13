const dayMs = 86_400_000;

export type RangeParams = { from?: string; to?: string };
export type TrafficDay = {
  date: string;
  upload: string;
  download: string;
  partial: boolean;
  legacy: boolean;
};

export function utcDate(date: Date) {
  return date.toISOString().slice(0, 10);
}

export function offsetDate(date: string, days: number) {
  return utcDate(new Date(Date.parse(date) + days * dayMs));
}

export function displayDay(date: string, withYear = true) {
  return new Date(date).toLocaleDateString("en-GB", {
    timeZone: "UTC", day: "numeric", month: "short", year: withYear ? "numeric" : undefined,
  });
}

function validDay(value: unknown): value is string {
  return typeof value === "string" && /^[1-9]\d{3}-\d{2}-\d{2}$/.test(value) &&
    Number.isFinite(Date.parse(value)) && utcDate(new Date(value)) === value;
}

export function trafficRange(params: RangeParams, today: string) {
  const { from, to } = params.from === undefined && params.to === undefined
    ? { from: offsetDate(today, -6), to: today }
    : params;
  if (!validDay(from) || !validDay(to)) return { error: "Choose a valid start and end date." } as const;
  if (from > to) return { error: "The start date must be on or before the end date." } as const;
  if (to > today) return { error: "Choose an end date no later than today (UTC)." } as const;
  const days = (Date.parse(to) - Date.parse(from)) / dayMs + 1;
  if (days > 3660) return { error: "Choose a range of up to 10 years." } as const;
  return { from, to, days } as const;
}

export function trafficSummary(range: { from: string; days: number }, rows: TrafficDay[]) {
  const indexed = new Map(rows.map(row => [row.date, row]));
  const days = Array.from({ length: range.days }, (_, i) => {
    const date = offsetDate(range.from, i);
    const row = indexed.get(date);
    const upload = BigInt(row?.upload ?? 0);
    const download = BigInt(row?.download ?? 0);
    return { date, upload, download, total: upload + download, measured: !!row, partial: !!row?.partial };
  });
  const upload = days.reduce((sum, day) => sum + day.upload, 0n);
  const download = days.reduce((sum, day) => sum + day.download, 0n);
  return {
    upload, download, total: upload + download, days,
    measured: rows.length, legacy: rows.some(row => row.legacy),
    partial: rows.some(row => row.partial && !row.legacy),
  };
}
