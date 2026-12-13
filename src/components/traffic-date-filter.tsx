"use client";

import { useState, useTransition, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { CalendarDays, LoaderCircle } from "lucide-react";
import { offsetDate, trafficRange } from "@/lib/traffic-range";

type Props = { path: string; from: string; to: string; today: string; error?: string };

export function TrafficDateFilter({ path, from, to, today, error }: Props) {
  const router = useRouter();
  const [pending, start] = useTransition();
  const [message, setMessage] = useState(error);
  const [dates, setDates] = useState({ from, to });
  const presets = [
    { label: "Today", from: today },
    { label: "Last 7 days", from: offsetDate(today, -6) },
    { label: "Last 30 days", from: offsetDate(today, -29) },
    { label: "This month", from: today.slice(0, 8) + "01" },
  ];
  function apply(next: typeof dates) {
    setDates(next);
    const range = trafficRange(next, today);
    setMessage(range.error);
    if (range.error) return;
    start(() => {
      if (!error && next.from === from && next.to === to) router.refresh();
      else router.push(path + "?" + new URLSearchParams(next).toString(), { scroll: false });
    });
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    apply(dates);
  }
  return <form className="traffic-filter" method="get" action={path} onSubmit={submit} aria-label="Filter traffic dates" aria-busy={pending}>
    <div className="traffic-presets">
      {presets.map(preset => <button key={preset.label} type="button" disabled={pending}
        aria-pressed={dates.from === preset.from && dates.to === today}
        onClick={() => apply({ from: preset.from, to: today })}>{preset.label}</button>)}
    </div>
    <div className="traffic-inputs">
      {(["from", "to"] as const).map(field => <label key={field}>
        {field === "from" ? "From" : "To"}
        <input type="date" name={field} required max={today} value={dates[field]} disabled={pending}
          aria-describedby={message ? "traffic-range-error" : undefined}
          onChange={event => {
            setDates({ ...dates, [field]: event.target.value });
            setMessage(undefined);
          }}/>
      </label>)}
      <button className="button button-primary" disabled={pending} type="submit">
        {pending ? <LoaderCircle aria-hidden className="spin"/> : <CalendarDays aria-hidden/>}
        {pending ? "Loading…" : "Apply"}
      </button>
    </div>
    {message && <p id="traffic-range-error" role="alert">{message}</p>}
  </form>;
}
