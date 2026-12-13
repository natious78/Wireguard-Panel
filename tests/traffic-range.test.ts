import { describe, expect, it } from "vitest";
import { offsetDate, trafficRange, trafficSummary, utcDate } from "@/lib/traffic-range";

describe("subscriber traffic dates", () => {
  const today = "2024-03-01";

  it("uses UTC for day boundaries and defaults to seven inclusive days", () => {
    expect(utcDate(new Date("2024-03-01T03:29:59+03:30"))).toBe("2024-02-29");
    expect(utcDate(new Date("2024-03-01T03:30:00+03:30"))).toBe(today);
    expect(trafficRange({}, today)).toEqual({ from: "2024-02-24", to: today, days: 7 });
    expect(trafficRange({ from: today, to: today }, today).days).toBe(1);
    expect(trafficRange({ from: "2024-02-28", to: today }, today).days).toBe(3);
  });

  it.each([
    { from: today },
    { to: today },
    { from: "2023-02-29", to: today },
    { from: "2024-02-30", to: today },
    { from: "2024-2-1", to: today },
    { from: today, to: "2024-02-29" },
    { from: today, to: "2024-03-02" },
  ])("rejects invalid dates or order in %j", (params) => {
    expect(trafficRange(params, today).error).toBeTruthy();
  });

  it("counts both endpoints against the range limit", () => {
    expect(trafficRange({ from: offsetDate(today, -3659), to: today }, today).days).toBe(3660);
    expect(trafficRange({ from: offsetDate(today, -3660), to: today }, today).error).toBeTruthy();
  });
});

describe("subscriber traffic totals", () => {
  const range = { from: "2024-02-28", days: 3 };
  const idle = { date: range.from, upload: "0", download: "0", partial: false, legacy: false };

  it("distinguishes idle days, missing readings and legacy WireGuard estimates", () => {
    const report = trafficSummary(range, [{ ...idle, date: "2024-03-01", partial: true, legacy: true }, idle]);
    expect(report).toMatchObject({ measured: 2, total: 0n, legacy: true, partial: false });
    expect(report.days).toMatchObject([
      { date: "2024-02-28", measured: true, total: 0n },
      { date: "2024-02-29", measured: false },
      { date: "2024-03-01", measured: true, partial: true },
    ]);
  });

  it("retains byte precision and flags contemporary gaps separately", () => {
    const report = trafficSummary(range, [
      { ...idle, upload: "9007199254740993", download: "2" },
      { ...idle, date: "2024-03-01", upload: "2", download: "9007199254740995", partial: true },
    ]);
    expect(report).toMatchObject({
      upload: 9007199254740995n, download: 9007199254740997n, total: 18014398509481992n,
      partial: true, legacy: false,
    });
  });
});
